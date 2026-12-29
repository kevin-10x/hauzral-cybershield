import re
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.api.v1.endpoints.agents import lab_only
from app.core.security import token_hash
from app.schemas.events import (
    EventAcknowledgement,
    EventBatch,
    EventPage,
    EventSummary,
    EventType,
    PurgeInput,
    PurgeResult,
    Severity,
)
from app.services.auth.throttle import throttle
from app.services.endpoints.core import denied
from app.services.events import core
from app.services.organizations.core import authorize

router = APIRouter(tags=["security-events"])
BASE = "/organizations/{organization_id}/events"


@router.post("/agents/events/batch", response_model=EventAcknowledgement)
def ingest(
    batch: EventBatch,
    request: Request,
    db: Db,
    settings: Config,
    authorization: Annotated[str | None, Header()] = None,
):
    lab_only(settings)
    valid = bool(authorization and re.fullmatch(r"Agent csa_[A-Za-z0-9_-]{43}", authorization))
    subject = token_hash(authorization[6:]) if valid else "invalid"
    throttle(request, db, settings, "event_ingest", subject, limit=6, seconds=60, ip_limit=120)
    if not valid:
        raise denied()
    result = core.ingest(db, authorization[6:], batch)
    db.commit()
    return result


@router.get(BASE, response_model=EventPage)
def events(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Annotated[str | None, Query(max_length=120)] = None,
    event_type: Annotated[EventType | None, Query()] = None,
    severity: Annotated[Severity | None, Query()] = None,
    asset_id: UUID | None = None,
    agent_id: UUID | None = None,
    hours: Annotated[Literal["24", "168", "720"] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
):
    authorize(db, actor.user, organization_id, "events:read")
    return core.event_page(
        db,
        organization_id,
        search,
        event_type,
        severity,
        asset_id,
        agent_id,
        int(hours) if hours else None,
        limit,
        offset,
    )


@router.get(BASE + "/summary", response_model=EventSummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "events:read")
    return core.summary(db, organization_id)


@router.post(
    BASE + "/retention/purge", response_model=PurgeResult, dependencies=[Depends(browser_mutation)]
)
def purge(organization_id: UUID, payload: PurgeInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "events:retain", lock=True)
    result = core.purge(db, organization_id, actor.user.id)
    db.commit()
    return result
