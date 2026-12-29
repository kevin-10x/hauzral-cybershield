from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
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

SOURCE_LIMIT = 100
EVENT_LIMIT = 10_000
RETENTION_DAYS = 30


class NetworkSource(Base):
    __tablename__ = "network_sources"
    __table_args__ = (
        UniqueConstraint("organization_id", "asset_id", "id"),
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "authorization_id"],
            [
                "asset_authorizations.organization_id",
                "asset_authorizations.asset_id",
                "asset_authorizations.id",
            ],
            ondelete="CASCADE",
        ),
        CheckConstraint("asset_version >= 1 AND version IN (1,2)", name="versions"),
        CheckConstraint(
            "credential_expires_at > issued_at AND credential_expires_at <= issued_at + "
            "interval '168 hours'",
            name="expiry",
        ),
        CheckConstraint(
            "(version = 1 AND revoked_at IS NULL AND revoked_by IS NULL AND "
            "revocation_reason IS NULL) OR (version = 2 AND revoked_at IS NOT NULL AND "
            "revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)",
            name="revocation",
        ),
        Index("ix_network_sources_org_issued", "organization_id", "issued_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    authorization_id: Mapped[UUID] = mapped_column()
    asset_version: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(100))
    credential_hash: Mapped[str] = mapped_column(String(64), unique=True)
    issued_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    credential_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    revocation_reason: Mapped[str | None] = mapped_column(String(250))
    version: Mapped[int] = mapped_column(Integer, default=1)


class NetworkEvent(Base):
    __tablename__ = "network_events"
    __table_args__ = (
        UniqueConstraint("source_id", "client_event_id"),
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "source_id"],
            ["network_sources.organization_id", "network_sources.asset_id", "network_sources.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "event_type IN ('flow_sample','dns_sample','tls_sample','policy_test_failed')",
            name="type",
        ),
        CheckConstraint("transport IN ('tcp','udp','icmp')", name="transport"),
        CheckConstraint("direction IN ('ingress','egress','internal')", name="direction"),
        CheckConstraint(
            "event_type NOT IN ('dns_sample','tls_sample') OR (event_type = 'dns_sample' "
            "AND transport IN ('tcp','udp')) OR (event_type = 'tls_sample' AND transport = "
            "'tcp')",
            name="compatible",
        ),
        CheckConstraint(
            "(event_type = 'policy_test_failed' AND severity = 'warning') OR (event_type "
            "<> 'policy_test_failed' AND severity = 'info')",
            name="severity",
        ),
        CheckConstraint("sample_count BETWEEN 1 AND 1000", name="sample_count"),
        Index("ix_network_events_org_received", "organization_id", "received_at", "id"),
        Index(
            "ix_network_events_org_source_received", "organization_id", "source_id", "received_at"
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    source_id: Mapped[UUID] = mapped_column()
    client_event_id: Mapped[UUID] = mapped_column()
    event_type: Mapped[str] = mapped_column(String(24))
    transport: Mapped[str] = mapped_column(String(4))
    direction: Mapped[str] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(10))
    sample_count: Mapped[int] = mapped_column(Integer)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class NetworkUsage(Base):
    __tablename__ = "network_event_usage"
    __table_args__ = (CheckConstraint("stored_count BETWEEN 0 AND 10000", name="quota"),)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    stored_count: Mapped[int] = mapped_column(Integer)
