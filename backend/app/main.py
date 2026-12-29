from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.router import api_router
from app.core.config import Settings
from app.core.errors import http_error, validation_error
from app.core.logging import configure_logging
from app.core.middleware import AgentBodyLimitMiddleware, request_context
from app.db.session import build_engine


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or Settings()
    configure_logging(config.log_level)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.settings = config
        application.state.engine = build_engine(config)
        application.state.throttle_engine = build_engine(config) if config.auth_key else None
        try:
            yield
        finally:
            if application.state.engine is not None:
                application.state.engine.dispose()
            if application.state.throttle_engine is not None:
                application.state.throttle_engine.dispose()

    docs_enabled = config.environment != "production"
    application = FastAPI(
        title="Hauzral CyberShield API",
        version="0.23.0",
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
        lifespan=lifespan,
    )
    application.add_exception_handler(HTTPException, http_error)
    application.add_exception_handler(RequestValidationError, validation_error)
    if config.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=config.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Content-Type", "Authorization", "X-CS-Request"],
            expose_headers=["X-Request-ID"],
        )
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=config.trusted_hosts)
    application.add_middleware(AgentBodyLimitMiddleware)
    application.middleware("http")(request_context)
    application.include_router(api_router)
    return application


app = create_app()
