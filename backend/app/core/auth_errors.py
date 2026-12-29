from fastapi import HTTPException


class AuthError(HTTPException):
    """Only these fixed codes/messages are exposed by the HTTP handler."""

    def __init__(self, status: int, code: str, message: str, headers=None):
        super().__init__(status, message, headers=headers)
        self.code = code
        self.message = message


def invalid_credentials():
    return AuthError(
        401,
        "invalid_credentials",
        "Invalid email, password or verification code",
        {"WWW-Authenticate": "Bearer"},
    )
