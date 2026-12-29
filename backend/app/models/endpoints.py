from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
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


class EnrollmentToken(Base):
    __tablename__ = "endpoint_enrollments"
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
        ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "expires_at > issued_at AND asset_version >= 1 AND version >= 1", name="validity"
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)",
            name="revocation",
        ),
        CheckConstraint("consumed_at IS NULL OR revoked_at IS NULL", name="terminal_state"),
        Index(
            "ix_endpoint_enrollments_org_asset_issued", "organization_id", "asset_id", "issued_at"
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    authorization_id: Mapped[UUID] = mapped_column()
    asset_version: Mapped[int] = mapped_column(Integer)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    issued_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    revocation_reason: Mapped[str | None] = mapped_column(String(250))
    version: Mapped[int] = mapped_column(Integer, server_default="1")


class EndpointAgent(Base):
    __tablename__ = "endpoint_agents"
    __table_args__ = (
        UniqueConstraint("organization_id", "asset_id", "id"),
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "enrollment_id"],
            [
                "endpoint_enrollments.organization_id",
                "endpoint_enrollments.asset_id",
                "endpoint_enrollments.id",
            ],
            ondelete="CASCADE",
        ),
        CheckConstraint("platform IN ('linux','windows','macos','other')", name="platform"),
        CheckConstraint(
            "credential_expires_at > enrolled_at AND version >= 1 AND last_sequence >= 0",
            name="validity",
        ),
        CheckConstraint(
            "(last_seen IS NULL AND last_sequence = 0) OR "
            "(last_seen IS NOT NULL AND last_sequence > 0)",
            name="heartbeat",
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)",
            name="revocation",
        ),
        Index(
            "ix_endpoint_agents_org_asset_enrolled", "organization_id", "asset_id", "enrolled_at"
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    enrollment_id: Mapped[UUID] = mapped_column(unique=True)
    credential_hash: Mapped[str] = mapped_column(String(64), unique=True)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    credential_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    agent_version: Mapped[str] = mapped_column(String(32))
    platform: Mapped[str] = mapped_column(String(10))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_sequence: Mapped[int] = mapped_column(BigInteger, server_default="0")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    revocation_reason: Mapped[str | None] = mapped_column(String(250))
    version: Mapped[int] = mapped_column(Integer, server_default="1")
