from fastapi import APIRouter, Request, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.session import database_status
from app.db.tenant import runtime_role_is_safe
from app.schemas.system import HealthResponse, ReadinessResponse

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse()


@router.get(
    "/ready", response_model=ReadinessResponse, responses={503: {"model": ReadinessResponse}}
)
def readiness(request: Request, response: Response) -> ReadinessResponse:
    db_status = database_status(request.app.state.engine)
    if db_status == "connected":
        try:
            with Session(request.app.state.engine) as db:
                if not runtime_role_is_safe(db):
                    db_status = "unavailable"
        except SQLAlchemyError:
            db_status = "unavailable"
    ready = db_status == "connected"
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return ReadinessResponse(status="ready" if ready else "not_ready", database=db_status)
