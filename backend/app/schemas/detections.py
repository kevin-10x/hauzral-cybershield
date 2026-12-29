from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from app.schemas.assets import safe_text
from app.schemas.events import EventType, Severity
from app.schemas.identity import StrictModel

Priority = Literal["low", "medium", "high"]
AlertState = Literal["open", "acknowledged", "resolved"]


class RuleInput(StrictModel):
    name: str = Field(min_length=2, max_length=100)
    event_type: EventType | None = None
    event_severity: Severity | None = None
    window_minutes: int = Field(strict=True)
    threshold: int = Field(strict=True, ge=1, le=20)
    alert_severity: Priority
    enabled: bool = Field(strict=True)

    @field_validator("name")
    @classmethod
    def name_safe(cls, value):
        return safe_text(value)

    @field_validator("window_minutes")
    @classmethod
    def supported_window(cls, value):
        if value not in (5, 15, 60):
            raise ValueError("Choose a 5, 15 or 60-minute window")
        return value

    @model_validator(mode="after")
    def valid_predicate(self):
        if self.event_type is None and self.event_severity is None:
            raise ValueError("Choose at least one event type or severity")
        if self.event_type and self.event_severity:
            expected = "info" if self.event_type.endswith("_passed") else "warning"
            if self.event_severity != expected:
                raise ValueError("Event type and severity are incompatible")
        return self


class RuleUpdate(RuleInput):
    expected_version: int = Field(strict=True, ge=1, le=20)


class RuleOutput(RuleInput):
    id: UUID
    organization_id: UUID
    revision: int
    created_by: UUID
    created_at: datetime
    synthetic: Literal[True] = True


class RulePage(BaseModel):
    items: list[RuleOutput]
    offset: int
    has_more: bool


class RuleHistory(BaseModel):
    rule_id: UUID
    organization_id: UUID
    current_version: int
    revisions: list[RuleOutput]


class EvaluationResult(BaseModel):
    organization_id: UUID
    evaluated_at: datetime
    range_start: datetime
    enabled_rules: int
    scanned_events: int
    matched_windows: int
    existing_alerts: int
    created_alerts: int
    more_pending: bool
    quota_reached: bool


class AlertOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    rule_id: UUID
    rule_version: int
    rule_name: str
    severity: Priority
    threshold: int
    bucket_start: datetime
    bucket_end: datetime
    matched_count: int
    created_at: datetime
    evaluated_by: UUID
    state: AlertState
    version: int
    acknowledged_at: datetime | None
    acknowledged_by: UUID | None
    resolved_at: datetime | None
    resolved_by: UUID | None
    synthetic: Literal[True] = True


class EvidenceOutput(BaseModel):
    event_id: UUID
    agent_id: UUID
    event_type: EventType
    severity: Severity
    received_at: datetime
    retained: bool


class AlertDetail(AlertOutput):
    evidence: list[EvidenceOutput]


class AlertPage(BaseModel):
    items: list[AlertOutput]
    offset: int
    has_more: bool


class AlertSummary(BaseModel):
    organization_id: UUID
    generated_at: datetime
    total: int
    open: int
    acknowledged: int
    resolved: int
    high_unresolved: int
    enabled_rules: int
    alert_limit: Literal[1000] = 1000
    rule_limit: Literal[25] = 25


class TransitionInput(StrictModel):
    action: Literal["acknowledge", "resolve"]
    expected_version: int = Field(strict=True, ge=1, le=3)
