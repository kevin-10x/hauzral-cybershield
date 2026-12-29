from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import UUID4, BaseModel, Field, field_validator, model_validator

from app.schemas.assets import VersionInput, safe_text
from app.schemas.endpoints import EndpointRevoke
from app.schemas.events import Severity
from app.schemas.identity import StrictModel

NetworkType = Literal["flow_sample", "dns_sample", "tls_sample", "policy_test_failed"]
Transport = Literal["tcp", "udp", "icmp"]
Direction = Literal["ingress", "egress", "internal"]
SourceStatus = Literal["ready", "revoked", "credential_expired", "authorization_invalid"]


class SourceIssue(VersionInput):
    name: str = Field(min_length=2, max_length=100)
    asset_id: UUID
    authorization_id: UUID
    consent_confirmed: bool = Field(strict=True)

    @field_validator("name")
    @classmethod
    def plain_name(cls, value):
        return safe_text(value)

    @field_validator("consent_confirmed")
    @classmethod
    def confirmed(cls, value):
        if not value:
            raise ValueError("Confirm documented permission for synthetic fixture ingestion")
        return value


class SourceRevoke(EndpointRevoke):
    pass


class SourceOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    asset_version: int
    authorization_id: UUID
    name: str
    issued_by: UUID
    issued_at: datetime
    credential_expires_at: datetime
    revoked_at: datetime | None
    revoked_by: UUID | None
    revocation_reason: str | None
    version: int
    status: SourceStatus
    mode: Literal["synthetic_fixture"] = "synthetic_fixture"


class SourceCreated(SourceOutput):
    credential: str


class SourcePage(BaseModel):
    items: list[SourceOutput]
    offset: int
    has_more: bool


class NetworkInput(StrictModel):
    event_id: UUID4
    event_type: NetworkType
    transport: Transport
    direction: Direction
    sample_count: int = Field(strict=True, ge=1, le=1000)

    @model_validator(mode="after")
    def compatible(self):
        if self.event_type == "dns_sample" and self.transport not in ("tcp", "udp"):
            raise ValueError("DNS fixture transport must be TCP or UDP")
        if self.event_type == "tls_sample" and self.transport != "tcp":
            raise ValueError("TLS fixture transport must be TCP")
        return self


class NetworkBatch(StrictModel):
    synthetic: Literal[True]
    events: list[NetworkInput] = Field(min_length=1, max_length=20)

    @field_validator("synthetic", mode="before")
    @classmethod
    def explicit_synthetic(cls, value):
        if value is not True:
            raise ValueError("Only explicitly synthetic lab fixtures are accepted")
        return value

    @field_validator("events")
    @classmethod
    def unique_ids(cls, value):
        if len({event.event_id for event in value}) != len(value):
            raise ValueError("Event IDs must be unique within a batch")
        return value


class NetworkOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_name: str
    source_id: UUID
    source_name: str
    client_event_id: UUID
    event_type: NetworkType
    transport: Transport
    direction: Direction
    severity: Severity
    sample_count: int
    received_at: datetime
    synthetic: Literal[True] = True


class NetworkPage(BaseModel):
    items: list[NetworkOutput]
    offset: int
    has_more: bool


class NetworkSummary(BaseModel):
    organization_id: UUID
    generated_at: datetime
    sources: int
    ready_sources: int
    stored: int
    last_24h: int
    warning: int
    tcp: int
    udp: int
    icmp: int
    synthetic_samples: int
    purge_eligible: int
    storage_limit: Literal[10000] = 10000
    source_limit: Literal[100] = 100
    retention_days: Literal[30] = 30
    live_capture: Literal[False] = False
