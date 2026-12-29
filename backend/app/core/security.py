from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest, digest
from secrets import token_hex, token_urlsafe
from uuid import UUID, uuid4

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AuthSession, IdentityAudit, RecoveryCode, User

PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
DUMMY_HASH = PASSWORDS.hash(token_urlsafe(32))
ACCESS_SECONDS = 900
REFRESH_SECONDS = 7 * 86400
FAMILY_SECONDS = 30 * 86400
COOKIE_NAME = "cs_refresh"
COOKIE_PATH = "/api/v1/auth"


def now() -> datetime:
    return datetime.now(UTC)


def token_hash(token: str) -> str:
    return sha256(token.encode()).hexdigest()


def new_token() -> str:
    return token_urlsafe(32)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return PASSWORDS.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def verify_user_password(user: User | None, password: str) -> bool:
    valid = verify_password(password, user.password_hash if user else DUMMY_HASH)
    return bool(user is not None and user.active and valid)


def key_for(settings: Settings) -> bytes:
    if not settings.auth_key:
        raise HTTPException(503, "Identity is not configured")
    return settings.auth_key.get_secret_value().encode()


def encrypt_secret(secret: str, settings: Settings) -> str:
    return Fernet(key_for(settings)).encrypt(secret.encode()).decode()


def decrypt_secret(secret: str, settings: Settings) -> str:
    try:
        return Fernet(key_for(settings)).decrypt(secret.encode()).decode()
    except (InvalidToken, ValueError, UnicodeError):
        raise HTTPException(503, "Identity is not configured") from None


def throttle_key(settings: Settings, scope: str, value: str) -> str:
    return digest(key_for(settings), f"{scope}:{value}".encode(), "sha256").hex()


def same_token(a: str, b: str) -> bool:
    return compare_digest(a.encode(), b.encode())


def verify_totp(secret: str, code: str, last_counter: int | None) -> int | None:
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    counter = int(now().timestamp()) // totp.interval
    for candidate in (counter, counter - 1, counter + 1):
        if (last_counter is None or candidate > last_counter) and compare_digest(
            totp.generate_otp(candidate), code
        ):
            return candidate
    return None


def verify_factor(session: Session, user: User, code: str, settings: Settings) -> bool:
    """Caller holds the user's row lock; prevents TOTP/recovery replay."""
    if not user.mfa_secret:
        return False
    counter = verify_totp(decrypt_secret(user.mfa_secret, settings), code, user.mfa_last_counter)
    if counter is not None:
        user.mfa_last_counter = counter
        return True
    normalized = code.lower().replace("-", "")
    if len(normalized) != 20 or any(ch not in "0123456789abcdef" for ch in normalized):
        return False
    recovery = session.scalar(
        select(RecoveryCode).where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == token_hash(normalized),
            RecoveryCode.used_at.is_(None),
        )
    )
    if recovery is not None:
        recovery.used_at = now()
        return True
    return False


def replace_recovery_codes(session: Session, user_id: UUID) -> list[str]:
    session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    raw = [token_hex(10) for _ in range(8)]
    session.add_all([RecoveryCode(user_id=user_id, code_hash=token_hash(code)) for code in raw])
    return ["-".join(code[i : i + 5] for i in range(0, len(code), 5)) for code in raw]


def issue_credentials(session: Session, user_id: UUID, previous: AuthSession | None = None):
    issued_at = now()
    access, refresh = new_token(), new_token()
    family_expires = (
        previous.family_expires_at if previous else (issued_at + timedelta(seconds=FAMILY_SECONDS))
    )
    refresh_expires = min(family_expires, issued_at + timedelta(seconds=REFRESH_SECONDS))
    access_expires = min(family_expires, issued_at + timedelta(seconds=ACCESS_SECONDS))
    record = AuthSession(
        user_id=user_id,
        family_id=previous.family_id if previous else uuid4(),
        access_hash=token_hash(access),
        refresh_hash=token_hash(refresh),
        access_expires_at=access_expires,
        refresh_expires_at=refresh_expires,
        family_expires_at=family_expires,
    )
    session.add(record)
    return record, access, refresh


def revoke_family(session: Session, family_id: UUID) -> None:
    session.execute(
        update(AuthSession)
        .where(AuthSession.family_id == family_id, AuthSession.revoked_at.is_(None))
        .values(revoked_at=now())
    )


def revoke_other_families(session: Session, user_id: UUID, keep: UUID):
    session.execute(
        update(AuthSession)
        .where(
            AuthSession.user_id == user_id,
            AuthSession.family_id != keep,
            AuthSession.revoked_at.is_(None),
        )
        .values(revoked_at=now())
    )


def audit(
    session: Session,
    action: str,
    actor_id: UUID | None = None,
    organization_id: UUID | None = None,
    subject_id: UUID | None = None,
):
    # Inline INSERT: tenant-scoped reads are allowed, but updates/deletes are not.
    session.execute(
        insert(IdentityAudit)
        .inline()
        .values(
            id=uuid4(),
            action=action,
            actor_id=actor_id,
            organization_id=organization_id,
            subject_id=subject_id,
            occurred_at=now(),
        )
    )
