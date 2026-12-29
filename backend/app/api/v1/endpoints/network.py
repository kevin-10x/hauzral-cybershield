import re
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.core.security import token_hash
from app.schemas.endpoints import EligiblePage
from app.schemas.events import EventAcknowledgement, PurgeInput, PurgeResult, Severity
from app.schemas.network import (
    Direction,
    NetworkBatch,
    NetworkPage,
    NetworkSummary,
    NetworkType,
    SourceCreated,
    SourceIssue,
    SourceOutput,
    SourcePage,
    SourceRevoke,
    Transport,
)
from app.services.auth.throttle import throttle
from app.services.network import core
from app.services.organizations.core import authorize

router = APIRouter(tags=["network-security"])
BASE = "/organizations/{organization_id}/network"
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=10000)]
Search = Annotated[str | None, Query(max_length=120)]
mutating = [Depends(browser_mutation)]


def lab_only(settings):
    if settings.environment == "production":
        raise HTTPException(
            503, "Synthetic network source issuance and ingestion are local lab only"
        )


@router.post("/network-sources/events/batch", response_model=EventAcknowledgement)
def ingest(
    batch: NetworkBatch,
    request: Request,
    db: Db,
    settings: Config,
    authorization: Annotated[str | None, Header()] = None,
):
    lab_only(settings)
    valid = bool(authorization and re.fullmatch(r"Network csn_[A-Za-z0-9_-]{43}", authorization))
    subject = token_hash(authorization[8:]) if valid else "invalid"
    throttle(request, db, settings, "network_ingest", subject, limit=6, seconds=60, ip_limit=120)
    if not valid:
        raise core.denied()
    result = core.ingest(db, authorization[8:], batch)
    db.commit()
    return result


@router.get(BASE + "/eligible", response_model=EligiblePage)
def eligible(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "network:manage")
    return core.eligible(db, organization_id, search, limit, offset)


@router.get(BASE + "/sources", response_model=SourcePage)
def sources(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "network:read")
    return core.list_sources(db, organization_id, search, limit, offset)


@router.post(
    BASE + "/sources", status_code=201, response_model=SourceCreated, dependencies=mutating
)
def issue(organization_id: UUID, payload: SourceIssue, actor: Actor, db: Db, settings: Config):
    authorize(db, actor.user, organization_id, "network:manage", lock=True)
    lab_only(settings)
    result = core.issue(db, organization_id, actor.user.id, payload)
    db.commit()
    return result


@router.post(
    BASE + "/sources/{source_id}/revoke", response_model=SourceOutput, dependencies=mutating
)
def revoke(organization_id: UUID, source_id: UUID, payload: SourceRevoke, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "network:manage", lock=True)
    result = core.revoke(db, organization_id, actor.user.id, source_id, payload)
    db.commit()
    return result


@router.get(BASE + "/events", response_model=NetworkPage)
def events(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    event_type: NetworkType | None = None,
    transport: Transport | None = None,
    direction: Direction | None = None,
    severity: Severity | None = None,
    source_id: UUID | None = None,
    hours: Literal["24", "168", "720"] | None = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "network:read")
    return core.event_page(
        db,
        organization_id,
        search,
        event_type,
        transport,
        direction,
        severity,
        source_id,
        int(hours) if hours else None,
        limit,
        offset,
    )


@router.get(BASE + "/summary", response_model=NetworkSummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "network:read")
    return core.summary(db, organization_id)


@router.post(BASE + "/retention/purge", response_model=PurgeResult, dependencies=mutating)
def purge(organization_id: UUID, payload: PurgeInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "network:retain", lock=True)
    result = core.purge(db, organization_id, actor.user.id)
    db.commit()
    return result
