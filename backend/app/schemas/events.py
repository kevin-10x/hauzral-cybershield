from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import UUID4, BaseModel, Field, field_validator

from app.schemas.identity import StrictModel

EventType = Literal[
    "authentication_test_passed",
    "authentication_test_failed",
    "integrity_test_passed",
    "integrity_test_failed",
    "policy_test_passed",
    "policy_test_failed",
]
Severity = Literal["info", "warning"]


class EventInput(StrictModel):
    event_id: UUID4
    event_type: EventType


class EventBatch(StrictModel):
    synthetic: bool = Field(strict=True)
    events: list[EventInput] = Field(min_length=1, max_length=20)

    @field_validator("synthetic")
    @classmethod
    def synthetic_only(cls, value):
        if not value:
            raise ValueError("Only explicitly synthetic lab events are accepted")
        return value

    @field_validator("events")
    @classmethod
    def unique_ids(cls, value):
        if len({event.event_id for event in value}) != len(value):
            raise ValueError("Event IDs must be unique within a batch")
        return value


class EventAcknowledgement(BaseModel):
    accepted: int
    duplicates: int
    received_at: datetime


class EventOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    agent_id: UUID
    client_event_id: UUID
    event_type: EventType
    severity: Severity
    received_at: datetime
    synthetic: Literal[True] = True


class EventPage(BaseModel):
    items: list[EventOutput]
    offset: int
    has_more: bool


class EventSummary(BaseModel):
    organization_id: UUID
    generated_at: datetime
    stored: int
    info: int
    warning: int
    last_24h: int
    purge_eligible: int
    retention_days: Literal[30] = 30
    storage_limit: Literal[10000] = 10000


class PurgeInput(StrictModel):
    confirm: bool = Field(strict=True)

    @field_validator("confirm")
    @classmethod
    def confirmed(cls, value):
        if not value:
            raise ValueError("Explicit confirmation is required")
        return value


class PurgeResult(BaseModel):
    organization_id: UUID
    deleted: int
    remaining: int
    cutoff: datetime
