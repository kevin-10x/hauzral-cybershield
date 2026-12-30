import logging
import time
from uuid import uuid4

from fastapi import Request, Response

from app.core.errors import error_response

logger = logging.getLogger("cybershield.http")


async def request_context(request: Request, call_next) -> Response:
    request_id = str(uuid4())
    request.state.request_id = request_id
    start = time.perf_counter()
    length = request.headers.get("content-length")
    try:
        body_length = int(length) if length is not None else 0
    except ValueError:
        body_length = -1
    if body_length < 0:
        response = error_response(request, 400, "invalid_request", "Invalid request")
    elif body_length > 65536:
        response = error_response(request, 413, "request_too_large", "Request body is too large")
    else:
        try:
            response = await call_next(request)
        except Exception:
            # Keep raw exception messages, credentials and request payloads out of logs.
            logger.error("Unhandled request failure", extra={"request_id": request_id})
            response = error_response(request, 500, "internal_error", "Internal server error")
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    if request.url.path not in {"/docs", "/docs/oauth2-redirect", "/redoc"}:
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
    route = getattr(request.scope.get("route"), "path", "<unmatched>")
    logger.info(
        "request_completed",
        extra={
            "request_id": request_id,
            "method": request.method,
            "route": route,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - start) * 1000, 2),
        },
    )
    return response


class AgentBodyLimitMiddleware:
    """Bound actual wire bytes for all routes, even without Content-Length."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        machine = scope["path"].startswith(("/api/v1/agents/", "/api/v1/network-sources/"))
        limit = 4096 if machine else 65536
        chunks = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            piece = message.get("body", b"")
            if len(chunks) + len(piece) > limit:
                response = error_response(
                    Request(scope), 413, "request_too_large", "Request body is too large"
                )
                await response(scope, receive, send)
                return
            chunks.extend(piece)
            if not message.get("more_body", False):
                break
        sent = False

        async def replay_receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)
