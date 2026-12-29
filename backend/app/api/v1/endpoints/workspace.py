from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import Actor, Db, browser_mutation
from app.core.security import now
from app.schemas.workspace import (
    AlertsAvailable,
    AuditPage,
    DashboardSummary,
    EndpointAvailable,
    EventsAvailable,
    InventoryAvailable,
    InventoryRestricted,
    MemberPreferencesInput,
    MemberPreferencesOutput,
    OrganizationSettingsInput,
    OrganizationSettingsOutput,
    TelemetryStatus,
    WindowDays,
)
from app.services.assets.core import inventory_summary
from app.services.detections.core import summary as alert_summary
from app.services.endpoints.core import endpoint_summary
from app.services.events.core import summary as event_summary
from app.services.intelligence.core import match_count as intelligence_count
from app.services.network.core import stored_count as network_count
from app.services.organizations.core import authorize, permissions
from app.services.vulnerabilities.core import unresolved_count as vulnerability_count
from app.services.workspace.core import (
    audit_page,
    identity_activity,
    identity_posture,
    member_preferences,
    organization_settings,
    update_preferences,
    update_settings,
    window_start,
)

router = APIRouter(prefix="/organizations", tags=["command-center"])
mutating = [Depends(browser_mutation)]


@router.get("/{organization_id}/dashboard/summary", response_model=DashboardSummary)
def dashboard(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    window_days: Annotated[Literal["7", "30", "90"] | None, Query()] = None,
):
    org, member = authorize(db, actor.user, organization_id, "dashboard:read")
    allowed = permissions(db, member.role_name)
    settings = organization_settings(db, org.id)
    days = cast(WindowDays, int(window_days)) if window_days else settings.dashboard_window_days
    as_of = now()
    detections = alert_summary(db, org.id) if "detections:read" in allowed else None
    return DashboardSummary(
        organization_id=org.id,
        organization_name=org.name,
        generated_at=as_of,
        timezone=settings.timezone,
        window_days=days,
        window_start=window_start(as_of, settings.timezone, days),
        telemetry=TelemetryStatus(
            intelligence=EventsAvailable(count=intelligence_count(db, org.id))
            if "intelligence:read" in allowed
            else InventoryRestricted(),
            vulnerabilities=EventsAvailable(count=vulnerability_count(db, org.id))
            if "vulnerabilities:read" in allowed
            else InventoryRestricted(),
            network=EventsAvailable(count=network_count(db, org.id))
            if "network:read" in allowed
            else InventoryRestricted(),
            threats=AlertsAvailable(count=detections.open + detections.acknowledged)
            if detections is not None
            else InventoryRestricted(),
            events=EventsAvailable(count=event_summary(db, org.id).stored)
            if "events:read" in allowed
            else InventoryRestricted(),
            endpoints=EndpointAvailable(count=endpoint_summary(db, org.id, as_of).online)
            if "endpoints:read" in allowed
            else InventoryRestricted(),
            assets=InventoryAvailable(count=inventory_summary(db, org.id, as_of).registered)
            if "inventory:read" in allowed
            else InventoryRestricted(),
        ),
        posture=identity_posture(db, org.id, as_of) if "posture:read" in allowed else None,
        activity=identity_activity(db, org.id, as_of, settings.timezone, days)
        if "audit:read" in allowed
        else None,
    )


@router.get("/{organization_id}/audit-events", response_model=AuditPage)
def activity(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    window_days: Annotated[Literal["7", "30", "90"] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
):
    org, _ = authorize(db, actor.user, organization_id, "audit:read")
    settings = organization_settings(db, org.id)
    as_of = now()
    return audit_page(
        db,
        org.id,
        as_of,
        window_start(
            as_of,
            settings.timezone,
            int(window_days) if window_days else settings.dashboard_window_days,
        ),
        limit,
        offset,
    )


@router.get("/{organization_id}/settings", response_model=OrganizationSettingsOutput)
def get_settings(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "settings:read")
    return organization_settings(db, organization_id)


@router.patch(
    "/{organization_id}/settings", response_model=OrganizationSettingsOutput, dependencies=mutating
)
def patch_settings(organization_id: UUID, payload: OrganizationSettingsInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "settings:manage", lock=True)
    result = update_settings(db, organization_id, actor.user.id, payload)
    db.commit()
    return result


@router.get("/{organization_id}/preferences/me", response_model=MemberPreferencesOutput)
def get_preferences(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "settings:read")
    return member_preferences(db, organization_id, actor.user.id)


@router.patch(
    "/{organization_id}/preferences/me",
    response_model=MemberPreferencesOutput,
    dependencies=mutating,
)
def patch_preferences(organization_id: UUID, payload: MemberPreferencesInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "settings:read", lock=True)
    result = update_preferences(db, organization_id, actor.user.id, payload)
    db.commit()
    return result
