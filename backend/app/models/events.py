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

EVENT_TYPES = (
    "authentication_test_passed",
    "authentication_test_failed",
    "integrity_test_passed",
    "integrity_test_failed",
    "policy_test_passed",
    "policy_test_failed",
)
EVENT_LIMIT = 10_000
RETENTION_DAYS = 30


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "agent_id"],
            ["endpoint_agents.organization_id", "endpoint_agents.asset_id", "endpoint_agents.id"],
            ondelete="CASCADE",
        ),
        UniqueConstraint("agent_id", "client_event_id"),
        CheckConstraint(
            "event_type IN (" + ", ".join(f"'{kind}'" for kind in EVENT_TYPES) + ")",
            name="event_type",
        ),
        CheckConstraint(
            "(RIGHT(event_type, 7) = '_passed' AND severity = 'info') OR "
            "(RIGHT(event_type, 7) = '_failed' AND severity = 'warning')",
            name="severity",
        ),
        Index("ix_security_events_org_received", "organization_id", "received_at", "id"),
        Index(
            "ix_security_events_org_type_received", "organization_id", "event_type", "received_at"
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    agent_id: Mapped[UUID] = mapped_column()
    client_event_id: Mapped[UUID] = mapped_column()
    event_type: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(10))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EventUsage(Base):
    __tablename__ = "security_event_usage"
    __table_args__ = (
        CheckConstraint(f"stored_count >= 0 AND stored_count <= {EVENT_LIMIT}", name="quota"),
    )
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    stored_count: Mapped[int] = mapped_column(Integer)
