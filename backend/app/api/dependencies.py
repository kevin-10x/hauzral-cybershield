from collections.abc import Iterator
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import now, token_hash
from app.db.tenant import runtime_role_is_safe, set_identity
from app.models import AuthSession, User

bearer = HTTPBearer(auto_error=False)


def config(request: Request) -> Settings:
    return request.app.state.settings


def identity_db(request: Request) -> Iterator[Session]:
    if request.app.state.engine is None or not request.app.state.settings.auth_key:
        raise HTTPException(503, "Identity service not configured")
    with Session(request.app.state.engine, expire_on_commit=False) as session:
        try:
            if not runtime_role_is_safe(session):
                raise HTTPException(503, "Restricted database role required")
        except SQLAlchemyError:
            raise HTTPException(503, "Identity service unavailable") from None
        yield session


Db = Annotated[Session, Depends(identity_db)]
Config = Annotated[Settings, Depends(config)]


@dataclass(frozen=True)
class Principal:
    user: User
    session: AuthSession


def unauthorized() -> HTTPException:
    return HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})


def principal(db: Db, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if credentials is None or not 30 <= len(credentials.credentials) <= 128:
        raise unauthorized()
    result = db.execute(
        select(AuthSession, User)
        .join(User, User.id == AuthSession.user_id)
        .where(
            AuthSession.access_hash == token_hash(credentials.credentials),
            AuthSession.revoked_at.is_(None),
            AuthSession.access_expires_at > now(),
            User.active.is_(True),
        )
    ).one_or_none()
    if result is None:
        raise unauthorized()
    auth_session, user = result
    set_identity(db, user.id, user.email)
    return Principal(user, auth_session)


Actor = Annotated[Principal, Depends(principal)]


def browser_mutation(
    request: Request,
    settings: Config,
    x_cs_request: Annotated[str | None, Header(alias="X-CS-Request")] = None,
) -> None:
    # A custom header is not CORS-safelisted. Browser clients cannot attach it
    # cross-origin without an approved preflight; reject explicit foreign Origins too.
    if x_cs_request != "1":
        raise HTTPException(403, "Request verification failed")
    origin = request.headers.get("Origin")
    if origin is not None and origin not in settings.browser_origins:
        raise HTTPException(403, "Request verification failed")
