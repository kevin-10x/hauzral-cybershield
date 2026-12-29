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
from app.models.events import EVENT_TYPES

RULE_LIMIT = 25
REVISION_LIMIT = 20
ALERT_LIMIT = 1000
RUN_LIMIT = 50
TYPES_SQL = ", ".join(f"'{kind}'" for kind in EVENT_TYPES)


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        CheckConstraint("current_version BETWEEN 1 AND 20", name="version"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    created_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    current_version: Mapped[int] = mapped_column(Integer)


class DetectionRevision(Base):
    __tablename__ = "detection_rule_revisions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "rule_id"],
            ["detection_rules.organization_id", "detection_rules.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("revision BETWEEN 1 AND 20", name="revision"),
        CheckConstraint("window_minutes IN (5,15,60)", name="window"),
        CheckConstraint("threshold BETWEEN 1 AND 20", name="threshold"),
        CheckConstraint(f"event_type IS NULL OR event_type IN ({TYPES_SQL})", name="event_type"),
        CheckConstraint(
            "event_severity IS NULL OR event_severity IN ('info','warning')", name="event_severity"
        ),
        CheckConstraint("event_type IS NOT NULL OR event_severity IS NOT NULL", name="predicate"),
        CheckConstraint(
            "event_type IS NULL OR event_severity IS NULL OR "
            "(RIGHT(event_type, 7) = '_passed' AND event_severity = 'info') OR "
            "(RIGHT(event_type, 7) = '_failed' AND event_severity = 'warning')",
            name="compatible",
        ),
        CheckConstraint("alert_severity IN ('low','medium','high')", name="alert_severity"),
    )
    organization_id: Mapped[UUID] = mapped_column(primary_key=True)
    rule_id: Mapped[UUID] = mapped_column(primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    event_type: Mapped[str | None] = mapped_column(String(40))
    event_severity: Mapped[str | None] = mapped_column(String(10))
    window_minutes: Mapped[int] = mapped_column(Integer)
    threshold: Mapped[int] = mapped_column(Integer)
    alert_severity: Mapped[str] = mapped_column(String(10))
    enabled: Mapped[bool] = mapped_column(Boolean)
    created_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "rule_id", "rule_version"],
            [
                "detection_rule_revisions.organization_id",
                "detection_rule_revisions.rule_id",
                "detection_rule_revisions.revision",
            ],
        ),
        ForeignKeyConstraint(
            ["organization_id", "asset_id"], ["assets.organization_id", "assets.id"]
        ),
        UniqueConstraint("organization_id", "asset_id", "id"),
        UniqueConstraint(
            "organization_id",
            "rule_id",
            "rule_version",
            "asset_id",
            "bucket_start",
            name="uq_security_alerts_window",
        ),
        CheckConstraint("bucket_end > bucket_start", name="window"),
        CheckConstraint("matched_count BETWEEN 1 AND 10000", name="count"),
        CheckConstraint("version BETWEEN 1 AND 3", name="version"),
        CheckConstraint(
            "(state = 'open' AND version = 1 AND acknowledged_at IS NULL "
            "AND acknowledged_by IS NULL AND resolved_at IS NULL AND resolved_by IS NULL) OR "
            "(state = 'acknowledged' AND version = 2 AND acknowledged_at IS NOT NULL "
            "AND acknowledged_by IS NOT NULL AND resolved_at IS NULL AND resolved_by IS NULL) OR "
            "(state = 'resolved' AND version = 3 AND acknowledged_at IS NOT NULL "
            "AND acknowledged_by IS NOT NULL AND resolved_at IS NOT NULL "
            "AND resolved_by IS NOT NULL)",
            name="state",
        ),
        CheckConstraint(
            "(acknowledged_at IS NULL OR acknowledged_at >= created_at) AND "
            "(resolved_at IS NULL OR resolved_at >= acknowledged_at)",
            name="chronology",
        ),
        Index("ix_security_alerts_org_created", "organization_id", "created_at", "id"),
        Index("ix_security_alerts_org_state", "organization_id", "state"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    rule_id: Mapped[UUID] = mapped_column()
    rule_version: Mapped[int] = mapped_column(Integer)
    bucket_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    bucket_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    matched_count: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evaluated_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    state: Mapped[str] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(Integer)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))


class AlertEvidence(Base):
    __tablename__ = "alert_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "alert_id"],
            ["security_alerts.organization_id", "security_alerts.asset_id", "security_alerts.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(f"event_type IN ({TYPES_SQL})", name="event_type"),
        CheckConstraint(
            "(RIGHT(event_type, 7) = '_passed' AND severity = 'info') OR "
            "(RIGHT(event_type, 7) = '_failed' AND severity = 'warning')",
            name="severity",
        ),
    )
    alert_id: Mapped[UUID] = mapped_column(primary_key=True)
    event_id: Mapped[UUID] = mapped_column(primary_key=True)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    agent_id: Mapped[UUID] = mapped_column()
    event_type: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(10))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
