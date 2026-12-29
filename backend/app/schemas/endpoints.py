import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, SecretStr, field_validator

from app.schemas.assets import VersionInput, safe_text
from app.schemas.identity import StrictModel

Platform = Literal["linux", "windows", "macos", "other"]
EndpointStatus = Literal[
    "online", "offline", "never_seen", "revoked", "credential_expired", "authorization_invalid"
]
EnrollmentStatus = Literal["pending", "consumed", "revoked", "expired", "authorization_invalid"]


class EnrollmentIssue(VersionInput):
    asset_id: UUID
    authorization_id: UUID
    consent_confirmed: bool = Field(strict=True)

    @field_validator("consent_confirmed")
    @classmethod
    def consent(cls, value: bool):
        if not value:
            raise ValueError("Confirm local permission")
        return value


class EndpointRevoke(VersionInput):
    reason: str = Field(min_length=3, max_length=250)

    @field_validator("reason")
    @classmethod
    def plain_reason(cls, value: str):
        return safe_text(value)


class EnrollmentInput(StrictModel):
    enrollment_token: SecretStr = Field(min_length=47, max_length=47)
    consent: bool = Field(strict=True)
    platform: Platform
    agent_version: str = Field(
        min_length=5,
        max_length=32,
        pattern=r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(?:-[A-Za-z0-9.-]{1,10})?$",
    )

    @field_validator("enrollment_token")
    @classmethod
    def token_format(cls, value: SecretStr):
        if not re.fullmatch(r"cse_[A-Za-z0-9_-]{43}", value.get_secret_value()):
            raise ValueError("Invalid enrollment token")
        return value

    @field_validator("consent")
    @classmethod
    def explicit_consent(cls, value: bool):
        if not value:
            raise ValueError("Local consent required")
        return value


class HeartbeatInput(StrictModel):
    sequence: int = Field(strict=True, ge=1, le=9223372036854775807)


class EnrollmentOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    issued_by: UUID
    issued_at: datetime
    expires_at: datetime
    consumed_at: datetime | None
    revoked_at: datetime | None
    revoked_by: UUID | None
    revocation_reason: str | None
    version: int
    status: EnrollmentStatus


class EnrollmentCreated(EnrollmentOutput):
    enrollment_token: str


class EnrollmentPage(BaseModel):
    items: list[EnrollmentOutput]
    offset: int
    has_more: bool


class EndpointOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    enrollment_id: UUID
    enrolled_at: datetime
    credential_expires_at: datetime
    agent_version: str
    platform: Platform
    last_seen: datetime | None
    last_sequence: int
    revoked_at: datetime | None
    revoked_by: UUID | None
    revocation_reason: str | None
    version: int
    status: EndpointStatus


class EndpointPage(BaseModel):
    items: list[EndpointOutput]
    offset: int
    has_more: bool


class EndpointSummary(BaseModel):
    organization_id: UUID
    generated_at: datetime
    enrolled: int
    online: int
    offline: int
    never_seen: int
    authorization_invalid: int
    credential_expired: int
    revoked: int
    pending_enrollments: int
    online_window_seconds: Literal[120] = 120


class EligibleApproval(BaseModel):
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    evidence_reference: str
    expires_at: datetime


class EligiblePage(BaseModel):
    items: list[EligibleApproval]
    offset: int
    has_more: bool


class AgentCredential(BaseModel):
    agent_id: UUID
    credential: str
    expires_at: datetime
    heartbeat_interval_seconds: Literal[30] = 30


class HeartbeatAck(BaseModel):
    agent_id: UUID
    sequence: int
    received_at: datetime
