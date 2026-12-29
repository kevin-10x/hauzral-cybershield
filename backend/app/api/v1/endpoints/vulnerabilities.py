from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.schemas.endpoints import EligiblePage
from app.schemas.events import PurgeInput
from app.schemas.vulnerabilities import (
    AssessmentInput,
    AssessmentPage,
    AssessmentReceipt,
    CatalogEntry,
    FindingDetail,
    FindingPage,
    FixtureType,
    RemediationInput,
    RemediationState,
    RetentionResult,
    Severity,
    VulnerabilitySummary,
)
from app.services.auth.throttle import throttle
from app.services.organizations.core import authorize
from app.services.vulnerabilities import core

router = APIRouter(tags=["vulnerability-management"])
BASE = "/organizations/{organization_id}/vulnerabilities"
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=1000)]
Search = Annotated[str | None, Query(max_length=120)]
mutating = [Depends(browser_mutation)]


def lab_only(settings):
    if settings.environment == "production":
        raise HTTPException(
            503, "Synthetic assessments and remediation tracking are local lab only"
        )


@router.get(BASE + "/catalog", response_model=list[CatalogEntry])
def catalog(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "vulnerabilities:read")
    return core.catalog()


@router.get(BASE + "/eligible", response_model=EligiblePage)
def eligible(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "vulnerabilities:manage")
    return core.eligible(db, organization_id, search, limit, offset)


@router.get(BASE + "/assessments", response_model=AssessmentPage)
def assessments(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "vulnerabilities:read")
    return core.assessments(db, organization_id, search, limit, offset)


@router.post(BASE + "/assessments", response_model=AssessmentReceipt, dependencies=mutating)
def record(
    organization_id: UUID,
    payload: AssessmentInput,
    actor: Actor,
    db: Db,
    request: Request,
    settings: Config,
):
    lab_only(settings)
    authorize(db, actor.user, organization_id, "vulnerabilities:manage", lock=True)
    throttle(
        request,
        db,
        settings,
        "vulnerability_record",
        str(organization_id),
        limit=12,
        seconds=60,
        ip_limit=60,
    )
    result = core.record(db, organization_id, actor.user.id, payload)
    db.commit()
    return result


@router.get(BASE + "/summary", response_model=VulnerabilitySummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "vulnerabilities:read")
    return core.summary(db, organization_id)


@router.get(BASE + "/findings", response_model=FindingPage)
def findings(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Search = None,
    fixture_type: FixtureType | None = None,
    severity: Severity | None = None,
    state: RemediationState | None = None,
    assessment_id: UUID | None = None,
    overdue: bool | None = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "vulnerabilities:read")
    return core.findings(
        db,
        organization_id,
        search,
        fixture_type,
        severity,
        state,
        assessment_id,
        overdue,
        limit,
        offset,
    )


@router.get(BASE + "/findings/{finding_id}", response_model=FindingDetail)
def detail(organization_id: UUID, finding_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "vulnerabilities:read")
    return core.detail(db, organization_id, finding_id)


@router.post(
    BASE + "/findings/{finding_id}/transition", response_model=FindingDetail, dependencies=mutating
)
def transition(
    organization_id: UUID,
    finding_id: UUID,
    payload: RemediationInput,
    actor: Actor,
    db: Db,
    settings: Config,
):
    lab_only(settings)
    permission = (
        "vulnerabilities:manage" if payload.action == "close" else "vulnerabilities:remediate"
    )
    authorize(db, actor.user, organization_id, permission, lock=True)
    result = core.transition(db, organization_id, actor.user.id, finding_id, payload)
    db.commit()
    return result


@router.post(BASE + "/retention/purge", response_model=RetentionResult, dependencies=mutating)
def purge(organization_id: UUID, payload: PurgeInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "vulnerabilities:retain", lock=True)
    result = core.purge(db, organization_id, actor.user.id)
    db.commit()
    return result
