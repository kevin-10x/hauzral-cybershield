from datetime import date, datetime
from typing import Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, field_validator

from app.schemas.identity import StrictModel

WindowDays = Literal[7, 30, 90]
Theme = Literal["dark", "light", "system"]


class OrganizationSettingsOutput(BaseModel):
    organization_id: UUID
    timezone: str
    dashboard_window_days: WindowDays
    version: int
    updated_at: datetime | None


class OrganizationSettingsInput(StrictModel):
    timezone: str = Field(min_length=1, max_length=100)
    dashboard_window_days: WindowDays
    expected_version: int = Field(ge=0, le=2147483646)

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            raise ValueError("Choose a supported IANA time zone") from None
        return value


class MemberPreferencesOutput(BaseModel):
    organization_id: UUID
    user_id: UUID
    theme: Theme
    in_app_notifications: bool
    email_digest: bool
    version: int
    updated_at: datetime | None
    notification_delivery_enabled: Literal[False] = False


class MemberPreferencesInput(StrictModel):
    theme: Theme
    in_app_notifications: bool = Field(strict=True)
    email_digest: bool = Field(strict=True)
    expected_version: int = Field(ge=0, le=2147483646)


class IdentityPosture(BaseModel):
    total_members: int
    active_members: int
    mfa_enabled_members: int
    mfa_coverage_percent: float | None
    privileged_members: int
    privileged_without_mfa: int
    pending_invitations: int


class ActivityEvent(BaseModel):
    id: UUID
    action: str
    actor_name: str | None
    occurred_at: datetime


class ActivityPoint(BaseModel):
    day: date
    count: int


class IdentityActivity(BaseModel):
    event_count: int
    series: list[ActivityPoint]
    recent: list[ActivityEvent]


class TelemetryModule(BaseModel):
    status: Literal["not_connected"] = "not_connected"
    count: None = None


class InventoryAvailable(BaseModel):
    status: Literal["inventory_only"] = "inventory_only"
    count: int = Field(ge=0)


class InventoryRestricted(BaseModel):
    status: Literal["restricted"] = "restricted"
    count: None = None


class EndpointAvailable(BaseModel):
    status: Literal["heartbeat_only"] = "heartbeat_only"
    count: int = Field(ge=0)


class EventsAvailable(BaseModel):
    status: Literal["synthetic_only"] = "synthetic_only"
    count: int = Field(ge=0)


class AlertsAvailable(BaseModel):
    status: Literal["synthetic_alerts"] = "synthetic_alerts"
    count: int = Field(ge=0)


class TelemetryStatus(BaseModel):
    assets: InventoryAvailable | InventoryRestricted = Field(default_factory=InventoryRestricted)
    endpoints: EndpointAvailable | InventoryRestricted = Field(default_factory=InventoryRestricted)
    events: EventsAvailable | InventoryRestricted = Field(default_factory=InventoryRestricted)
    network: EventsAvailable | InventoryRestricted = Field(default_factory=InventoryRestricted)
    threats: AlertsAvailable | InventoryRestricted = Field(default_factory=InventoryRestricted)
    intelligence: EventsAvailable | InventoryRestricted = Field(default_factory=InventoryRestricted)
    incidents: TelemetryModule = Field(default_factory=TelemetryModule)
    vulnerabilities: EventsAvailable | InventoryRestricted = Field(
        default_factory=InventoryRestricted
    )


class DashboardSummary(BaseModel):
    organization_id: UUID
    organization_name: str
    generated_at: datetime
    timezone: str
    window_days: WindowDays
    window_start: datetime
    posture: IdentityPosture | None
    activity: IdentityActivity | None
    telemetry: TelemetryStatus = Field(default_factory=TelemetryStatus)


class AuditPage(BaseModel):
    items: list[ActivityEvent]
    offset: int
    has_more: bool
