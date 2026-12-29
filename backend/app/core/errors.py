from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from app.core.auth_errors import AuthError


def error_response(
    request: Request, status: int, code: str, message: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": getattr(request.state, "request_id", None),
            }
        },
        headers=headers,
    )


async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
    if isinstance(exc, AuthError):
        return error_response(request, exc.status_code, exc.code, exc.message, exc.headers)
    messages = {
        400: "Invalid request",
        401: "Authentication required",
        403: "Access denied",
        404: "Resource not found",
        405: "Method not allowed",
        409: "Resource conflict",
        429: "Too many requests",
        503: "Service unavailable",
    }
    return error_response(
        request,
        exc.status_code,
        f"http_{exc.status_code}",
        messages.get(exc.status_code, "Request could not be completed"),
        exc.headers,
    )


async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Never echo request data or validation input values.
    return error_response(request, 422, "validation_error", "Request validation failed")
