from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.api.v1.endpoints.agents import lab_only
from app.schemas.detections import (
    AlertDetail,
    AlertOutput,
    AlertPage,
    AlertState,
    AlertSummary,
    EvaluationResult,
    Priority,
    RuleHistory,
    RuleInput,
    RuleOutput,
    RulePage,
    RuleUpdate,
    TransitionInput,
)
from app.services.auth.throttle import throttle
from app.services.detections import core
from app.services.organizations.core import authorize

router = APIRouter(tags=["synthetic-detections"])
ORG = "/organizations/{organization_id}"
RULES = ORG + "/detections/rules"
ALERTS = ORG + "/alerts"
mutating = [Depends(browser_mutation)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=1000)]


@router.get(RULES, response_model=RulePage)
def rules(organization_id: UUID, actor: Actor, db: Db, limit: Limit = 25, offset: Offset = 0):
    authorize(db, actor.user, organization_id, "detections:read")
    return core.rules(db, organization_id, limit, offset)


@router.post(RULES, response_model=RuleOutput, status_code=201, dependencies=mutating)
def create_rule(organization_id: UUID, payload: RuleInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "detections:manage", lock=True)
    result = core.create_rule(db, organization_id, actor.user.id, payload)
    db.commit()
    return result


@router.patch(RULES + "/{rule_id}", response_model=RuleOutput, dependencies=mutating)
def revise(organization_id: UUID, rule_id: UUID, payload: RuleUpdate, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "detections:manage", lock=True)
    result = core.update_rule(db, organization_id, rule_id, actor.user.id, payload)
    db.commit()
    return result


@router.get(RULES + "/{rule_id}/history", response_model=RuleHistory)
def history(organization_id: UUID, rule_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "detections:read")
    return core.history(db, organization_id, rule_id)


@router.post(ORG + "/detections/evaluate", response_model=EvaluationResult, dependencies=mutating)
def evaluate(organization_id: UUID, actor: Actor, db: Db, request: Request, settings: Config):
    lab_only(settings)
    authorize(db, actor.user, organization_id, "detections:evaluate", lock=True)
    throttle(
        request,
        db,
        settings,
        "detection_evaluate",
        str(organization_id),
        limit=6,
        seconds=60,
        ip_limit=60,
    )
    result = core.evaluate(db, organization_id, actor.user.id)
    db.commit()
    return result


@router.get(ALERTS, response_model=AlertPage)
def alerts(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Annotated[str | None, Query(max_length=120)] = None,
    state: AlertState | None = None,
    severity: Priority | None = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "detections:read")
    return core.alerts(db, organization_id, search, state, severity, limit, offset)


@router.get(ALERTS + "/summary", response_model=AlertSummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "detections:read")
    return core.summary(db, organization_id)


@router.get(ALERTS + "/{alert_id}", response_model=AlertDetail)
def detail(organization_id: UUID, alert_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "detections:read")
    return core.detail(db, organization_id, alert_id)


@router.post(ALERTS + "/{alert_id}/transition", response_model=AlertOutput, dependencies=mutating)
def transition(
    organization_id: UUID, alert_id: UUID, payload: TransitionInput, actor: Actor, db: Db
):
    authorize(db, actor.user, organization_id, "alerts:triage", lock=True)
    result = core.transition(db, organization_id, alert_id, actor.user.id, payload)
    db.commit()
    return result
