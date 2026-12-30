from datetime import timedelta

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from app.api.dependencies import Actor, Config, Db, browser_mutation, unauthorized
from app.core.auth_errors import AuthError, invalid_credentials
from app.core.security import (
    ACCESS_SECONDS,
    COOKIE_NAME,
    COOKIE_PATH,
    PASSWORDS,
    audit,
    decrypt_secret,
    encrypt_secret,
    issue_credentials,
    now,
    replace_recovery_codes,
    revoke_family,
    revoke_other_families,
    token_hash,
    verify_factor,
    verify_totp,
    verify_user_password,
)
from app.db.tenant import set_identity
from app.models import AuthSession, RecoveryCode, User
from app.schemas.identity import (
    DisableMFAInput,
    FactorInput,
    GoogleInput,
    LoginInput,
    MFARecoveryOutput,
    MFASetupOutput,
    PasswordInput,
    RegisterInput,
    TokenOutput,
    UserOutput,
)
from app.services.auth import google
from app.services.auth.throttle import throttle
from app.services.organizations.core import create_organization

router = APIRouter(prefix="/auth", tags=["identity"])
mutating = [Depends(browser_mutation)]


def user_output(user: User) -> UserOutput:
    return UserOutput(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        mfa_enabled=bool(user.mfa_secret),
        created_at=user.created_at,
    )


def set_refresh(response: Response, refresh: str, record: AuthSession, secure: bool):
    response.set_cookie(
        COOKIE_NAME,
        refresh,
        max_age=max(0, int((record.refresh_expires_at - now()).total_seconds())),
        httponly=True,
        secure=secure,
        samesite="strict",
        path=COOKIE_PATH,
    )


def clear_refresh(response: Response, secure: bool):
    response.delete_cookie(
        COOKIE_NAME, path=COOKIE_PATH, httponly=True, secure=secure, samesite="strict"
    )


def credentials_response(
    response: Response, user: User, record: AuthSession, access: str, refresh: str, settings: Config
) -> TokenOutput:
    set_refresh(response, refresh, record, settings.environment == "production")
    return TokenOutput(
        access_token=access,
        expires_in=min(
            ACCESS_SECONDS, max(0, int((record.access_expires_at - now()).total_seconds()))
        ),
        user=user_output(user),
    )


def locked_user(db: Db, user_id):
    return db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


@router.post("/register", response_model=TokenOutput, status_code=201, dependencies=mutating)
def register(
    payload: RegisterInput, request: Request, response: Response, db: Db, settings: Config
):
    if not settings.registration_enabled:
        raise HTTPException(403, "Registration disabled")
    email = str(payload.email).casefold()
    if settings.google_client_id:
        raise AuthError(403, "google_required", "Use Google to verify your email and sign up.")
    if settings.public_lab and not email.endswith("@example.com"):
        raise HTTPException(422, "Use a fictional address ending in @example.com")
    throttle(request, db, settings, "register", email, limit=4, seconds=3600, ip_limit=20)
    user = User(
        email=email,
        full_name=payload.full_name,
        password_hash=PASSWORDS.hash(payload.password.get_secret_value()),
    )
    db.add(user)
    try:
        db.flush()
        set_identity(db, user.id, user.email)
        if payload.organization_name:
            create_organization(db, user, payload.organization_name)
        record, access, refresh = issue_credentials(db, user.id)
        audit(db, "user.registered", user.id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise AuthError(
            409, "registration_conflict", "Could not create account. Try signing in."
        ) from None
    return credentials_response(response, user, record, access, refresh, settings)


@router.post("/login", response_model=TokenOutput, dependencies=mutating)
def login(payload: LoginInput, request: Request, response: Response, db: Db, settings: Config):
    email = str(payload.email).casefold()
    throttle(request, db, settings, "login", email, limit=12, ip_limit=80)
    user = db.scalar(select(User).where(User.email == email).with_for_update())
    password = payload.password.get_secret_value()
    if not verify_user_password(user, password):
        raise invalid_credentials()
    assert user is not None
    if user.mfa_secret:
        if payload.code is None:
            raise AuthError(401, "mfa_required", "Enter your authenticator or recovery code")
        if not verify_factor(db, user, payload.code.get_secret_value(), settings):
            raise invalid_credentials()
    if PASSWORDS.check_needs_rehash(user.password_hash):
        user.password_hash = PASSWORDS.hash(password)
    record, access, refresh = issue_credentials(db, user.id)
    audit(db, "auth.login", user.id)
    db.commit()
    return credentials_response(response, user, record, access, refresh, settings)


@router.post("/refresh", response_model=TokenOutput, dependencies=mutating)
def refresh(request: Request, response: Response, db: Db, settings: Config):
    token = request.cookies.get(COOKIE_NAME, "")
    if not 30 <= len(token) <= 128:
        raise unauthorized()
    hashed = token_hash(token)
    throttle(request, db, settings, "refresh", hashed, limit=30, ip_limit=180)
    record = db.scalar(select(AuthSession).where(AuthSession.refresh_hash == hashed))
    if record is None:
        raise unauthorized()
    user = locked_user(db, record.user_id)
    record = db.scalar(
        select(AuthSession)
        .where(AuthSession.id == record.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if user is None or not user.active or record is None:
        raise unauthorized()
    # Retain rotated records until absolute expiry so reuse revokes the entire family.
    if record.rotated_at is not None and record.family_expires_at > now():
        revoke_family(db, record.family_id)
        audit(db, "auth.refresh_reuse", user.id)
        db.commit()
        raise unauthorized()
    if record.revoked_at is not None or record.refresh_expires_at <= now():
        raise unauthorized()
    record.rotated_at = now()
    new_session, access, new_refresh = issue_credentials(db, user.id, record)
    db.commit()
    return credentials_response(response, user, new_session, access, new_refresh, settings)


@router.post("/logout", status_code=204, dependencies=mutating)
def logout(request: Request, response: Response, db: Db, settings: Config):
    # With an access credential, revoke that session family even without a cookie.
    # A different user's cookie can occur when another browser tab signs in; never
    # revoke or clear an unrelated account's session as a side effect.
    cookie = request.cookies.get(COOKIE_NAME, "")
    cookie_record = None
    if 30 <= len(cookie) <= 128:
        cookie_record = db.scalar(
            select(AuthSession).where(AuthSession.refresh_hash == token_hash(cookie))
        )
    scheme, _, raw = request.headers.get("Authorization", "").partition(" ")
    record = cookie_record
    if scheme.lower() == "bearer" and 30 <= len(raw) <= 128:
        record = db.scalar(select(AuthSession).where(AuthSession.access_hash == token_hash(raw)))
        if record is None:
            raise unauthorized()
    if record is not None:
        locked_user(db, record.user_id)
        revoke_family(db, record.family_id)
        audit(db, "auth.logout", record.user_id)
        db.commit()
    if cookie_record is None or (
        record is not None and cookie_record.family_id == record.family_id
    ):
        clear_refresh(response, settings.environment == "production")


@router.get("/me", response_model=UserOutput)
def me(actor: Actor):
    return user_output(actor.user)


@router.post("/mfa/setup", response_model=MFASetupOutput, dependencies=mutating)
def mfa_setup(payload: PasswordInput, actor: Actor, request: Request, db: Db, settings: Config):
    throttle(request, db, settings, "mfa", str(actor.user.id), limit=15)
    user = locked_user(db, actor.user.id)
    if not verify_user_password(user, payload.password.get_secret_value()):
        raise invalid_credentials()
    assert user is not None
    if user.mfa_secret:
        raise AuthError(
            409, "mfa_already_enabled", "Multi-factor authentication is already enabled"
        )
    secret = pyotp.random_base32()
    expires = now() + timedelta(minutes=10)
    user.mfa_pending_secret = encrypt_secret(secret, settings)
    user.mfa_pending_expires_at = expires
    db.commit()
    return MFASetupOutput(
        secret=secret,
        provisioning_uri=pyotp.TOTP(secret).provisioning_uri(
            name=user.email, issuer_name="Hauzral CyberShield"
        ),
        expires_at=expires,
    )


@router.post("/mfa/verify", response_model=MFARecoveryOutput, dependencies=mutating)
def mfa_verify(payload: FactorInput, actor: Actor, request: Request, db: Db, settings: Config):
    throttle(request, db, settings, "mfa", str(actor.user.id), limit=15)
    user = locked_user(db, actor.user.id)
    if (
        user is None
        or user.mfa_secret
        or not user.mfa_pending_secret
        or (user.mfa_pending_expires_at is None or user.mfa_pending_expires_at <= now())
    ):
        raise AuthError(409, "mfa_setup_required", "Start a new authenticator setup")
    secret = decrypt_secret(user.mfa_pending_secret, settings)
    counter = verify_totp(secret, payload.code.get_secret_value(), None)
    if counter is None:
        raise invalid_credentials()
    user.mfa_secret = user.mfa_pending_secret
    user.mfa_pending_secret = None
    user.mfa_pending_expires_at = None
    user.mfa_last_counter = counter
    codes = replace_recovery_codes(db, user.id)
    revoke_other_families(db, user.id, actor.session.family_id)
    audit(db, "auth.mfa_enabled", user.id)
    db.commit()
    return MFARecoveryOutput(recovery_codes=codes)


@router.post("/mfa/disable", status_code=204, dependencies=mutating)
def mfa_disable(payload: DisableMFAInput, actor: Actor, request: Request, db: Db, settings: Config):
    throttle(request, db, settings, "mfa", str(actor.user.id), limit=15)
    user = locked_user(db, actor.user.id)
    if not verify_user_password(user, payload.password.get_secret_value()):
        raise invalid_credentials()
    assert user is not None
    if not verify_factor(db, user, payload.code.get_secret_value(), settings):
        raise invalid_credentials()
    user.mfa_secret = user.mfa_pending_secret = None
    user.mfa_pending_expires_at = user.mfa_last_counter = None
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    revoke_other_families(db, user.id, actor.session.family_id)
    audit(db, "auth.mfa_disabled", user.id)
    db.commit()


@router.post("/google/config", dependencies=mutating)
def google_config(response: Response, settings: Config):
    if not settings.google_client_id:
        return {"client_id": None}
    return google.challenge(response, settings)


@router.post("/google", response_model=TokenOutput, dependencies=mutating)
def google_login(
    payload: GoogleInput, request: Request, response: Response, db: Db, settings: Config
):
    cookie = request.cookies.get(google.COOKIE, "")
    throttle(request, db, settings, "google_start", cookie, limit=12, ip_limit=150)
    subject, email, name = google.identity(settings, payload.credential.get_secret_value(), cookie)
    throttle(request, db, settings, "google", subject, limit=12, ip_limit=150)
    user = db.scalar(select(User).where(User.google_subject == subject).with_for_update())
    if user is None:
        if not settings.registration_enabled:
            raise HTTPException(403)
        if db.scalar(select(User.id).where(User.email == email)):
            raise AuthError(409, "account_exists", "Use your existing password to sign in.")
        if not payload.password:
            raise AuthError(409, "google_setup", "Choose a new CyberShield password.")
        user = User(
            email=email,
            google_subject=subject,
            full_name=name,
            password_hash=PASSWORDS.hash(payload.password.get_secret_value()),
        )
        db.add(user)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise AuthError(
                409, "account_exists", "Account already exists. Sign in again."
            ) from None
        set_identity(db, user.id, email)
        audit(db, "user.registered", user.id)
    elif not user.active or user.email != email:
        raise invalid_credentials()
    if user.mfa_secret:
        if payload.code is None:
            raise AuthError(401, "mfa_required", "Enter your authenticator or recovery code")
        if not verify_factor(db, user, payload.code.get_secret_value(), settings):
            raise invalid_credentials()
    record, access, refresh = issue_credentials(db, user.id)
    audit(db, "auth.login", user.id)
    db.commit()
    response.delete_cookie(google.COOKIE, secure=True, httponly=True, samesite="strict")
    return credentials_response(response, user, record, access, refresh, settings)
