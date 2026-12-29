from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.schemas.assets import VersionInput, safe_text
from app.schemas.identity import StrictModel

FixtureType = Literal[
    "backup_validation_fixture",
    "patch_review_fixture",
    "mfa_review_fixture",
    "logging_review_fixture",
    "configuration_review_fixture",
    "documentation_fixture",
]
Severity = Literal["critical", "high", "medium", "low"]
RemediationState = Literal["open", "in_progress", "remediated", "closed"]


class AssessmentInput(VersionInput):
    asset_id: UUID
    authorization_id: UUID
    synthetic: Literal[True]
    consent_confirmed: Literal[True]
    findings: list[FixtureType] = Field(min_length=1, max_length=6)

    @field_validator("synthetic", "consent_confirmed", mode="before")
    @classmethod
    def confirmed(cls, value):
        if value is not True:
            raise ValueError("Explicit synthetic fixture consent is required")
        return value

    @field_validator("findings")
    @classmethod
    def unique(cls, value):
        if len(set(value)) != len(value):
            raise ValueError("Select unique fixture types")
        return value


class CatalogEntry(BaseModel):
    fixture_type: FixtureType
    title: str
    severity: Severity
    target_days: int
    guidance: str


class AssessmentOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    evidence_reference: str
    created_by: UUID
    created_at: datetime
    finding_count: int
    closed_count: int
    authorization_current: bool
    synthetic: Literal[True] = True


class AssessmentReceipt(BaseModel):
    assessment: AssessmentOutput
    duplicate: bool


class AssessmentPage(BaseModel):
    items: list[AssessmentOutput]
    offset: int
    has_more: bool


class FindingOutput(BaseModel):
    id: UUID
    organization_id: UUID
    assessment_id: UUID
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    fixture_type: FixtureType
    title: str
    severity: Severity
    guidance: str
    due_at: datetime
    created_at: datetime
    version: int
    state: RemediationState
    overdue: bool
    authorization_current: bool
    synthetic: Literal[True] = True


class RevisionOutput(BaseModel):
    revision: int
    state: RemediationState
    recorded_by: UUID
    recorded_at: datetime
    note: str


class FindingDetail(FindingOutput):
    history: list[RevisionOutput]


class FindingPage(BaseModel):
    items: list[FindingOutput]
    offset: int
    has_more: bool


class RemediationInput(StrictModel):
    action: Literal["start", "record_remediated", "close"]
    expected_version: int = Field(strict=True, ge=1, le=4)
    note: str = Field(min_length=3, max_length=250)

    @field_validator("note")
    @classmethod
    def plain_note(cls, value):
        return safe_text(value)


class VulnerabilitySummary(BaseModel):
    organization_id: UUID
    generated_at: datetime
    assessments: int
    total: int
    open: int
    in_progress: int
    remediated: int
    closed: int
    overdue: int
    critical: int
    high: int
    medium: int
    low: int
    purge_eligible: int
    assessment_limit: Literal[250] = 250
    finding_limit: Literal[1000] = 1000
    retention_days: Literal[90] = 90
    live_assessment: Literal[False] = False


class RetentionResult(BaseModel):
    organization_id: UUID
    deleted_assessments: int
    deleted_findings: int
    cutoff: datetime
