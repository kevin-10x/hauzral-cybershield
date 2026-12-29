from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.schemas.identity import StrictModel

FixtureType = Literal[
    "lab_auth_review",
    "lab_integrity_review",
    "lab_endpoint_policy_review",
    "lab_network_policy_review",
    "lab_dns_review",
    "lab_tls_review",
]
SourceKind = Literal["lab_catalog", "lab_review"]
IndicatorStatus = Literal["active", "expired", "disabled", "superseded"]
SourceFamily = Literal["endpoint", "network"]


class CatalogEntry(BaseModel):
    fixture_type: FixtureType
    title: str
    source_family: SourceFamily
    event_type: str
    severity: Literal["info", "warning"]


class IndicatorInput(StrictModel):
    expected_revision: int = Field(strict=True, ge=0, le=9)
    source_kind: SourceKind
    source_reference: str = Field(pattern=r"^LAB-[A-Z0-9][A-Z0-9-]{0,55}$", max_length=60)
    enabled: bool = Field(strict=True)
    valid_days: int = Field(strict=True)
    synthetic: Literal[True]

    @field_validator("synthetic", mode="before")
    @classmethod
    def synthetic_confirmed(cls, value):
        if value is not True:
            raise ValueError("Confirm invented indicators only")
        return value

    @field_validator("valid_days")
    @classmethod
    def allowed_validity(cls, value):
        if value not in (1, 7, 14, 30):
            raise ValueError("Choose 1, 7, 14 or 30 days")
        return value


class EvaluateInput(StrictModel):
    confirm: Literal[True]

    @field_validator("confirm", mode="before")
    @classmethod
    def confirmed(cls, value):
        if value is not True:
            raise ValueError("Explicit synthetic matching confirmation required")
        return value


class IndicatorOutput(CatalogEntry):
    id: UUID
    organization_id: UUID
    revision: int
    source_kind: SourceKind
    source_reference: str
    enabled: bool
    valid_days: int
    created_by: UUID
    created_at: datetime
    expires_at: datetime
    status: IndicatorStatus
    synthetic: Literal[True] = True


class IndicatorHistory(BaseModel):
    organization_id: UUID
    fixture_type: FixtureType
    revisions: list[IndicatorOutput]


class MatchOutput(CatalogEntry):
    id: UUID
    organization_id: UUID
    indicator_id: UUID
    indicator_revision: int
    source_kind: SourceKind
    source_reference: str
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    source_id: UUID
    event_id: UUID
    received_at: datetime
    matched_at: datetime
    matched_by: UUID
    retained: bool
    synthetic: Literal[True] = True


class MatchPage(BaseModel):
    items: list[MatchOutput]
    offset: int
    has_more: bool


class IntelligenceSummary(BaseModel):
    organization_id: UUID
    generated_at: datetime
    indicators: int
    active: int
    expired: int
    disabled: int
    matches: int
    endpoint_matches: int
    network_matches: int
    warning_matches: int
    revision_limit: Literal[10] = 10
    match_limit: Literal[1000] = 1000
    run_limit: Literal[100] = 100
    live_feeds: Literal[False] = False


class EvaluationOutput(BaseModel):
    organization_id: UUID
    evaluated_at: datetime
    range_start: datetime
    active_indicators: int
    eligible_events: int
    existing_matches: int
    created_matches: int
    remaining_candidates: int
    quota_reached: bool
