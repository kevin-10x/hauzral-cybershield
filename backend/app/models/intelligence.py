from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# Fixed fictional codes, not real IP/domain/hash indicators. Each maps to one
# previously authenticated synthetic event type in a single source family.
CATALOG = {
    "lab_auth_review": (
        "Authentication failure fixture",
        "endpoint",
        "authentication_test_failed",
        "warning",
    ),
    "lab_integrity_review": (
        "Integrity failure fixture",
        "endpoint",
        "integrity_test_failed",
        "warning",
    ),
    "lab_endpoint_policy_review": (
        "Endpoint policy fixture",
        "endpoint",
        "policy_test_failed",
        "warning",
    ),
    "lab_network_policy_review": (
        "Network policy fixture",
        "network",
        "policy_test_failed",
        "warning",
    ),
    "lab_dns_review": ("DNS metadata fixture", "network", "dns_sample", "info"),
    "lab_tls_review": ("TLS metadata fixture", "network", "tls_sample", "info"),
}
REVISION_LIMIT = 10
MATCH_LIMIT = 1000
RUN_LIMIT = 100
KINDS_SQL = ", ".join(f"'{kind}'" for kind in CATALOG)


class IntelligenceIndicator(Base):
    __tablename__ = "intelligence_indicators"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "fixture_type", "revision", name="uq_intelligence_kind_revision"
        ),
        UniqueConstraint("organization_id", "fixture_type", "id", name="uq_intelligence_kind_id"),
        CheckConstraint(f"fixture_type IN ({KINDS_SQL})", name="fixture_type"),
        CheckConstraint(
            "revision BETWEEN 1 AND 10 AND (revision < 10 OR NOT enabled)", name="revision"
        ),
        CheckConstraint("valid_days IN (1,7,14,30)", name="valid_days"),
        CheckConstraint(
            "expires_at = created_at + valid_days * interval '24 hours'", name="expiry"
        ),
        CheckConstraint("source_kind IN ('lab_catalog','lab_review')", name="source_kind"),
        CheckConstraint(
            "source_reference ~ '^LAB-[A-Z0-9][A-Z0-9-]{0,55}$'", name="source_reference"
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    fixture_type: Mapped[str] = mapped_column(String(40))
    revision: Mapped[int] = mapped_column(Integer)
    source_kind: Mapped[str] = mapped_column(String(16))
    source_reference: Mapped[str] = mapped_column(String(60))
    enabled: Mapped[bool] = mapped_column(Boolean)
    valid_days: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IntelligenceMatch(Base):
    __tablename__ = "intelligence_matches"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "fixture_type", "event_id", name="uq_intelligence_event_match"
        ),
        ForeignKeyConstraint(
            ["organization_id", "fixture_type", "indicator_id"],
            [
                "intelligence_indicators.organization_id",
                "intelligence_indicators.fixture_type",
                "intelligence_indicators.id",
            ],
        ),
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "authorization_id"],
            [
                "asset_authorizations.organization_id",
                "asset_authorizations.asset_id",
                "asset_authorizations.id",
            ],
        ),
        CheckConstraint("asset_version >= 1", name="asset_version"),
        CheckConstraint(
            "received_at <= matched_at AND received_at >= matched_at - interval '24 hours'",
            name="window",
        ),
        Index("ix_intelligence_matches_org_matched", "organization_id", "matched_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    fixture_type: Mapped[str] = mapped_column(String(40))
    indicator_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    asset_version: Mapped[int] = mapped_column(Integer)
    authorization_id: Mapped[UUID] = mapped_column()
    source_id: Mapped[UUID] = mapped_column()
    event_id: Mapped[UUID] = mapped_column()
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    matched_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
