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

ASSESSMENT_LIMIT = 250
FINDING_LIMIT = 1000
RETENTION_DAYS = 90

# Deliberately fixed synthetic controls, not discovered vulnerabilities or CVSS scores.
# Code: title, severity, planning target (days), defensive lab guidance.
CATALOG = {
    "backup_validation_fixture": (
        "Backup recovery validation",
        "critical",
        7,
        "Record a synthetic recovery validation and review the lab backup plan.",
    ),
    "patch_review_fixture": (
        "Component update review",
        "high",
        14,
        "Record the approved update review and a fictional verification outcome.",
    ),
    "mfa_review_fixture": (
        "Multifactor authentication review",
        "high",
        14,
        "Document the intended MFA policy and the synthetic review result.",
    ),
    "logging_review_fixture": (
        "Audit logging review",
        "medium",
        30,
        "Record the intended audit coverage and a lab validation receipt.",
    ),
    "configuration_review_fixture": (
        "Configuration baseline review",
        "medium",
        30,
        "Document the approved defensive baseline and fictional review outcome.",
    ),
    "documentation_fixture": (
        "Asset documentation review",
        "low",
        90,
        "Record updated synthetic inventory documentation and review it.",
    ),
}
STATES = ("open", "in_progress", "remediated", "closed")
SEVERITY_SQL = " OR ".join(
    f"(fixture_type = '{kind}' AND severity = '{entry[1]}')" for kind, entry in CATALOG.items()
)


class VulnerabilityAssessment(Base):
    __tablename__ = "vulnerability_assessments"
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        UniqueConstraint(
            "organization_id",
            "asset_id",
            "authorization_id",
            name="uq_vulnerability_assessment_scope",
        ),
        ForeignKeyConstraint(
            ["organization_id", "asset_id", "authorization_id"],
            [
                "asset_authorizations.organization_id",
                "asset_authorizations.asset_id",
                "asset_authorizations.id",
            ],
            ondelete="CASCADE",
        ),
        CheckConstraint("asset_version >= 1", name="asset_version"),
        Index("ix_vulnerability_assessments_org_created", "organization_id", "created_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    asset_id: Mapped[UUID] = mapped_column()
    authorization_id: Mapped[UUID] = mapped_column()
    asset_version: Mapped[int] = mapped_column(Integer)
    created_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"
    __table_args__ = (
        UniqueConstraint("organization_id", "id"),
        UniqueConstraint(
            "organization_id",
            "assessment_id",
            "fixture_type",
            name="uq_vulnerability_finding_fixture",
        ),
        ForeignKeyConstraint(
            ["organization_id", "assessment_id"],
            ["vulnerability_assessments.organization_id", "vulnerability_assessments.id"],
            ondelete="CASCADE",
        ),
        # The current revision must exist by commit. Deferral allows atomic root+history inserts.
        ForeignKeyConstraint(
            ["organization_id", "id", "version"],
            [
                "vulnerability_remediation_revisions.organization_id",
                "vulnerability_remediation_revisions.finding_id",
                "vulnerability_remediation_revisions.revision",
            ],
            name="fk_vulnerability_findings_current_revision",
            use_alter=True,
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint(SEVERITY_SQL, name="severity_fixture"),
        CheckConstraint("version BETWEEN 1 AND 4", name="version"),
        Index("ix_vulnerability_findings_org_due", "organization_id", "due_at", "id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column()
    assessment_id: Mapped[UUID] = mapped_column()
    fixture_type: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(10))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer)


class RemediationRevision(Base):
    __tablename__ = "vulnerability_remediation_revisions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "finding_id"],
            ["vulnerability_findings.organization_id", "vulnerability_findings.id"],
            ondelete="CASCADE",
        ),
        CheckConstraint("revision BETWEEN 1 AND 4", name="revision"),
        CheckConstraint("length(note) BETWEEN 3 AND 250", name="note_length"),
    )
    organization_id: Mapped[UUID] = mapped_column(primary_key=True)
    finding_id: Mapped[UUID] = mapped_column(primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    recorded_by: Mapped[UUID] = mapped_column(ForeignKey("users.id"))
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    note: Mapped[str] = mapped_column(String(250))
