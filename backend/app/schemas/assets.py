import ipaddress
import re
from datetime import UTC
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, BaseModel, Field, field_validator

from app.schemas.identity import StrictModel

AssetCategory = Literal[
    "workstation", "server", "mobile", "network_device", "cloud_service", "application", "other"
]
AssetEnvironment = Literal["production", "staging", "development", "test", "other"]
AssetState = Literal["registered", "archived"]
AuthorizationScope = Literal[
    "inventory_review",
    "endpoint_telemetry",
    "passive_network_monitoring",
    "vulnerability_assessment",
]
AuthorizationStatus = Literal["active", "scheduled", "expired", "revoked", "superseded", "archived"]
AssetAuthorizationStatus = Literal["documented", "scheduled", "none", "archived"]


# The DB driver can return equivalent timestamps in its configured timezone.
# Normalize aware response values so create, list and detail use UTC consistently.
UtcDateTime = Annotated[AwareDatetime, AfterValidator(lambda value: value.astimezone(UTC))]


def safe_text(value: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Use plain single-line text")
    return value


class AssetInput(StrictModel):
    name: str = Field(min_length=2, max_length=120)
    category: AssetCategory
    environment: AssetEnvironment
    owner_reference: str = Field(min_length=2, max_length=120)
    hostname: str | None = Field(default=None, min_length=1, max_length=253)
    ip_address: str | None = Field(default=None, min_length=1, max_length=45)

    @field_validator("name", "owner_reference")
    @classmethod
    def plain_text(cls, value: str) -> str:
        return safe_text(value)

    @field_validator("hostname")
    @classmethod
    def single_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower().removesuffix(".")
        labels = normalized.split(".")
        if (
            not normalized
            or all(label.isdigit() for label in labels)
            or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
            )
        ):
            raise ValueError("Enter a single ASCII hostname, not a URL, wildcard, IP range or port")
        return normalized

    @field_validator("ip_address")
    @classmethod
    def single_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if "%" in value:
            raise ValueError("IPv6 zone identifiers are not supported")
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("Enter one IPv4 or IPv6 address, not a network range") from None
        if address.is_multicast or address.is_unspecified or str(address) == "255.255.255.255":
            raise ValueError("Enter a single host address, not a broadcast or multicast target")
        return str(address)


class VersionInput(StrictModel):
    expected_version: int = Field(strict=True, ge=1, le=2147483646)


class AssetUpdate(AssetInput, VersionInput):
    pass


class AuthorizationInput(VersionInput):
    scope: AuthorizationScope
    purpose: str = Field(min_length=5, max_length=250)
    evidence_reference: str = Field(
        min_length=2, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    )
    valid_from: AwareDatetime | None = None
    expires_at: AwareDatetime
    attested: bool = Field(strict=True)

    @field_validator("attested")
    @classmethod
    def require_attestation(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Confirm documented permission")
        return value

    @field_validator("purpose")
    @classmethod
    def plain_purpose(cls, value: str) -> str:
        return safe_text(value)


class AuthorizationRevoke(VersionInput):
    reason: str = Field(min_length=3, max_length=250)

    @field_validator("reason")
    @classmethod
    def plain_reason(cls, value: str) -> str:
        return safe_text(value)


class AssetOutput(BaseModel):
    id: UUID
    organization_id: UUID
    name: str
    category: AssetCategory
    environment: AssetEnvironment
    owner_reference: str
    hostname: str | None
    ip_address: str | None
    state: AssetState
    version: int
    created_by: UUID
    created_at: UtcDateTime
    updated_at: UtcDateTime
    archived_at: UtcDateTime | None
    authorization_status: AssetAuthorizationStatus
    monitoring_status: Literal["not_connected"] = "not_connected"


class AssetPage(BaseModel):
    items: list[AssetOutput]
    offset: int
    has_more: bool


class InventorySummary(BaseModel):
    organization_id: UUID
    generated_at: UtcDateTime
    registered: int
    documented: int
    archived: int
    monitoring_status: Literal["not_connected"] = "not_connected"


class AuthorizationOutput(BaseModel):
    id: UUID
    organization_id: UUID
    asset_id: UUID
    asset_version: int
    asset_name: str
    target_hostname: str | None
    target_ip_address: str | None
    scope: AuthorizationScope
    purpose: str
    evidence_reference: str
    approved_by: UUID
    valid_from: UtcDateTime
    expires_at: UtcDateTime
    created_at: UtcDateTime
    version: int
    revoked_at: UtcDateTime | None
    revoked_by: UUID | None
    revocation_reason: str | None
    status: AuthorizationStatus


class AuthorizationPage(BaseModel):
    items: list[AuthorizationOutput]
    offset: int
    has_more: bool
