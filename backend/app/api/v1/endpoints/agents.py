import re
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.core.security import now, token_hash
from app.schemas.endpoints import (
    AgentCredential,
    EligiblePage,
    EndpointOutput,
    EndpointPage,
    EndpointRevoke,
    EndpointSummary,
    EnrollmentCreated,
    EnrollmentInput,
    EnrollmentIssue,
    EnrollmentOutput,
    EnrollmentPage,
    HeartbeatAck,
    HeartbeatInput,
)
from app.services.auth.throttle import throttle
from app.services.endpoints import core
from app.services.organizations.core import authorize

router = APIRouter(tags=["endpoint-management"])
machine = APIRouter(prefix="/agents", tags=["agent-protocol"])
BASE = "/organizations/{organization_id}/endpoints"
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=10000)]
Search = Annotated[str | None, Query(max_length=120)]
mutating = [Depends(browser_mutation)]


def lab_only(settings):
    if settings.environment == "production":
        raise HTTPException(503, "Endpoint enrollment and protocol are local development only")


@router.get(BASE, response_model=EndpointPage)
def agents(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "endpoints:read")
    return core.list_agents(db, organization_id, now(), search, limit, offset)


@router.get(BASE + "/summary", response_model=EndpointSummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "endpoints:read")
    return core.endpoint_summary(db, organization_id, now())


@router.get(BASE + "/eligible", response_model=EligiblePage)
def eligible(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "endpoints:manage")
    return core.list_eligible(db, organization_id, now(), search, limit, offset)


@router.get(BASE + "/enrollments", response_model=EnrollmentPage)
def enrollments(organization_id: UUID, actor: Actor, db: Db, limit: Limit = 25, offset: Offset = 0):
    authorize(db, actor.user, organization_id, "endpoints:read")
    return core.list_enrollments(db, organization_id, now(), limit, offset)


@router.post(
    BASE + "/enrollments", status_code=201, response_model=EnrollmentCreated, dependencies=mutating
)
def issue(organization_id: UUID, payload: EnrollmentIssue, actor: Actor, db: Db, settings: Config):
    lab_only(settings)
    authorize(db, actor.user, organization_id, "endpoints:manage", lock=True)
    result = core.issue(db, organization_id, actor.user.id, payload)
    db.commit()
    return result


@router.post(
    BASE + "/enrollments/{identifier}/revoke",
    response_model=EnrollmentOutput,
    dependencies=mutating,
)
def revoke_enrollment(
    organization_id: UUID, identifier: UUID, payload: EndpointRevoke, actor: Actor, db: Db
):
    authorize(db, actor.user, organization_id, "endpoints:manage", lock=True)
    result = core.revoke_enrollment(db, organization_id, actor.user.id, identifier, payload)
    db.commit()
    return result


@router.post(BASE + "/{identifier}/revoke", response_model=EndpointOutput, dependencies=mutating)
def revoke_agent(
    organization_id: UUID, identifier: UUID, payload: EndpointRevoke, actor: Actor, db: Db
):
    authorize(db, actor.user, organization_id, "endpoints:manage", lock=True)
    result = core.revoke_agent(db, organization_id, actor.user.id, identifier, payload)
    db.commit()
    return result


@machine.post("/enroll", status_code=201, response_model=AgentCredential)
def enroll(payload: EnrollmentInput, request: Request, db: Db, settings: Config):
    lab_only(settings)
    throttle(
        request,
        db,
        settings,
        "endpoint_enroll",
        token_hash(payload.enrollment_token.get_secret_value()),
        limit=10,
        seconds=300,
        ip_limit=120,
    )
    result = core.enroll(db, payload)
    db.commit()
    return result


@machine.post("/heartbeat", response_model=HeartbeatAck)
def heartbeat(
    payload: HeartbeatInput,
    request: Request,
    db: Db,
    settings: Config,
    authorization: Annotated[str | None, Header()] = None,
):
    lab_only(settings)
    valid = bool(authorization and re.fullmatch(r"Agent csa_[A-Za-z0-9_-]{43}", authorization))
    subject = token_hash(authorization[6:]) if valid else "invalid"
    throttle(
        request, db, settings, "endpoint_heartbeat", subject, limit=12, seconds=60, ip_limit=600
    )
    if not valid:
        raise core.denied()
    result = core.heartbeat(db, authorization[6:], payload.sequence)
    db.commit()
    return result
