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
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        CheckConstraint(
            "category IN ('workstation','server','mobile','network_device',"
            "'cloud_service','application','other')",
            name="category",
        ),
        CheckConstraint(
            "environment IN ('production','staging','development','test','other')",
            name="environment",
        ),
        CheckConstraint("state IN ('registered','archived')", name="state"),
        CheckConstraint(
            "(state = 'archived') = (archived_at IS NOT NULL)", name="archive_consistency"
        ),
        CheckConstraint("version >= 1", name="version"),
        Index("ix_assets_org_state_created", "organization_id", "state", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE")
    )
    name: Mapped[str] = mapped_column(String(120))
    category: Mapped[str] = mapped_column(String(30))
    environment: Mapped[str] = mapped_column(String(20))
    owner_reference: Mapped[str] = mapped_column(String(120))
    hostname: Mapped[str | None] = mapped_column(String(253))
    ip_address: Mapped[str | None] = mapped_column(String(45))
    state: Mapped[str] = mapped_column(String(12), server_default="registered")
    version: Mapped[int] = mapped_column(Integer, server_default="1")
    created_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AssetAuthorization(Base):
    __tablename__ = "asset_authorizations"
    __table_args__ = (
        UniqueConstraint("organization_id", "asset_id", "id"),
        ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "scope IN ('inventory_review','endpoint_telemetry',"
            "'passive_network_monitoring','vulnerability_assessment')",
            name="scope",
        ),
        CheckConstraint("expires_at > valid_from", name="interval"),
        CheckConstraint("asset_version >= 1 AND version >= 1", name="versions"),
        CheckConstraint(
            "(revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)",
            name="revocation_consistency",
        ),
        Index(
            "ix_asset_authorizations_org_asset_created",
            "organization_id",
            "asset_id",
            "created_at",
            "id",
        ),
        Index(
            "ix_asset_authorizations_validity",
            "organization_id",
            "asset_id",
            "asset_version",
            "expires_at",
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    asset_version: Mapped[int] = mapped_column(Integer)
    asset_name: Mapped[str] = mapped_column(String(120))
    target_hostname: Mapped[str | None] = mapped_column(String(253))
    target_ip_address: Mapped[str | None] = mapped_column(String(45))
    scope: Mapped[str] = mapped_column(String(32))
    purpose: Mapped[str] = mapped_column(String(250))
    evidence_reference: Mapped[str] = mapped_column(String(100))
    approved_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    version: Mapped[int] = mapped_column(Integer, server_default="1")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    revocation_reason: Mapped[str | None] = mapped_column(String(250))
