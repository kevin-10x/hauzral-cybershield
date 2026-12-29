from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.schemas.intelligence import (
    CatalogEntry,
    EvaluateInput,
    EvaluationOutput,
    FixtureType,
    IndicatorHistory,
    IndicatorInput,
    IndicatorOutput,
    IntelligenceSummary,
    MatchOutput,
    MatchPage,
    SourceFamily,
)
from app.services.auth.throttle import throttle
from app.services.intelligence import core
from app.services.organizations.core import authorize

router = APIRouter(tags=["synthetic-threat-intelligence"])
BASE = "/organizations/{organization_id}/intelligence"
mutating = [Depends(browser_mutation)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=1000)]
Search = Annotated[str | None, Query(max_length=120)]


def lab_only(settings):
    if settings.environment == "production":
        raise HTTPException(
            503, "Synthetic intelligence publication and matching are local lab only"
        )


@router.get(BASE + "/catalog", response_model=list[CatalogEntry])
def catalog(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "intelligence:read")
    return core.catalog()


@router.get(BASE + "/indicators", response_model=list[IndicatorOutput])
def indicators(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "intelligence:read")
    return core.indicators(db, organization_id)


@router.post(
    BASE + "/indicators/{fixture_type}", response_model=IndicatorOutput, dependencies=mutating
)
def publish(
    organization_id: UUID,
    fixture_type: FixtureType,
    payload: IndicatorInput,
    actor: Actor,
    db: Db,
    settings: Config,
    request: Request,
):
    lab_only(settings)
    authorize(db, actor.user, organization_id, "intelligence:manage", lock=True)
    throttle(
        request,
        db,
        settings,
        "intelligence_publish",
        str(organization_id),
        limit=12,
        seconds=60,
        ip_limit=60,
    )
    result = core.publish(db, organization_id, actor.user.id, fixture_type, payload)
    db.commit()
    return result


@router.get(BASE + "/indicators/{fixture_type}/history", response_model=IndicatorHistory)
def history(organization_id: UUID, fixture_type: FixtureType, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "intelligence:read")
    return core.history(db, organization_id, fixture_type)


@router.post(BASE + "/evaluate", response_model=EvaluationOutput, dependencies=mutating)
def evaluate(
    organization_id: UUID,
    payload: EvaluateInput,
    actor: Actor,
    db: Db,
    settings: Config,
    request: Request,
):
    lab_only(settings)
    authorize(db, actor.user, organization_id, "intelligence:evaluate", lock=True)
    throttle(
        request,
        db,
        settings,
        "intelligence_evaluate",
        str(organization_id),
        limit=6,
        seconds=60,
        ip_limit=60,
    )
    result = core.evaluate(db, organization_id, actor.user.id)
    db.commit()
    return result


@router.get(BASE + "/summary", response_model=IntelligenceSummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "intelligence:read")
    return core.summary(db, organization_id)


@router.get(BASE + "/matches", response_model=MatchPage)
def matches(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    fixture_type: FixtureType | None = None,
    source_family: SourceFamily | None = None,
    severity: Literal["info", "warning"] | None = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "intelligence:read")
    return core.matches(
        db, organization_id, search, fixture_type, source_family, severity, limit, offset
    )


@router.get(BASE + "/matches/{match_id}", response_model=MatchOutput)
def detail(organization_id: UUID, match_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "intelligence:read")
    return core.detail(db, organization_id, match_id)


class FeedItem(IndicatorInput):
    fixture_type: FixtureType


@router.post(BASE + "/feed", dependencies=mutating, response_model=list[IndicatorOutput])
def feed(
    organization_id: UUID,
    payload: Annotated[list[FeedItem], Body(min_length=1, max_length=6)],
    actor: Actor,
    db: Db,
    settings: Config,
    request: Request,
):
    lab_only(settings)
    authorize(db, actor.user, organization_id, "intelligence:manage", lock=True)
    throttle(
        request,
        db,
        settings,
        "intelligence_publish",
        str(organization_id),
        limit=12,
        seconds=60,
        ip_limit=60,
    )
    if len({item.fixture_type for item in payload}) != len(payload):
        raise HTTPException(422, "Duplicate fixture")
    result = [
        core.publish(db, organization_id, actor.user.id, item.fixture_type, item)
        for item in payload
    ]
    db.commit()
    return result
