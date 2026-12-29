from sqlalchemy import (
    UUID,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Table,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB

from app.db.base import Base

journal = Table(
    "operations_journal",
    Base.metadata,
    Column("organization_id", UUID, ForeignKey("organizations.id"), primary_key=True),
    Column("record_id", UUID, primary_key=True),
    Column("version", Integer, primary_key=True),
    Column("actor_id", UUID, ForeignKey("users.id"), nullable=False),
    Column("action", String(40), nullable=False),
    Column("data", JSONB, nullable=False),
    Column("at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint("version between 1 and 200", name="version"),
)
