import secrets

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Response
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request
from google.oauth2 import id_token
from pydantic import EmailStr, TypeAdapter, ValidationError
from requests.exceptions import RequestException

from app.core.auth_errors import AuthError, invalid_credentials
from app.core.security import key_for

COOKIE = "__Host-cs-google"


def challenge(response: Response, settings):
    nonce = secrets.token_urlsafe(32)
    value = Fernet(key_for(settings)).encrypt(("google:" + nonce).encode()).decode()
    response.set_cookie(COOKIE, value, secure=True, httponly=True, samesite="strict", max_age=600)
    return {"client_id": settings.google_client_id, "nonce": nonce}


def identity(settings, token: str, cookie: str):
    if not settings.google_client_id or not cookie:
        raise invalid_credentials()
    try:
        nonce = Fernet(key_for(settings)).decrypt(cookie.encode(), ttl=600)

        def fetch(*args, **kwargs):
            kwargs["timeout"] = 5
            return Request()(*args, **kwargs)

        claims = id_token.verify_oauth2_token(token, fetch, audience=settings.google_client_id)
        subject = claims["sub"]
        if (
            claims.get("email_verified") is not True
            or claims.get("aud") != settings.google_client_id
            or claims.get("azp", settings.google_client_id) != settings.google_client_id
            or not isinstance(subject, str)
            or not 1 <= len(subject) <= 255
            or not secrets.compare_digest(nonce, ("google:" + claims["nonce"]).encode())
        ):
            raise invalid_credentials()
        email = str(TypeAdapter(EmailStr).validate_python(claims["email"])).casefold()
        name = str(claims.get("name") or "").strip()[:120] or "CyberShield user"
        return subject, email, name
    except RequestException:
        raise AuthError(503, "google_unavailable", "Google is temporarily unavailable.") from None
    except (GoogleAuthError, ValueError, TypeError, KeyError, InvalidToken, ValidationError):
        raise invalid_credentials() from None
