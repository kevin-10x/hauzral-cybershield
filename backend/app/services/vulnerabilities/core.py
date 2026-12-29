from datetime import timedelta
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, delete, func, or_, select

from app.core.auth_errors import AuthError
from app.core.security import audit
from app.models import (
    Asset,
    AssetAuthorization,
    RemediationRevision,
    VulnerabilityAssessment,
    VulnerabilityFinding,
)
from app.models.vulnerabilities import (
    ASSESSMENT_LIMIT,
    CATALOG,
    FINDING_LIMIT,
    RETENTION_DAYS,
    STATES,
)
from app.schemas.endpoints import EligibleApproval, EligiblePage
from app.schemas.vulnerabilities import (
    AssessmentOutput,
    AssessmentPage,
    AssessmentReceipt,
    CatalogEntry,
    FindingDetail,
    FindingOutput,
    FindingPage,
    RetentionResult,
    RevisionOutput,
    VulnerabilitySummary,
)
from app.services.endpoints.core import approval_join
from app.services.events.core import db_now

A = VulnerabilityAssessment
F = VulnerabilityFinding
R = RemediationRevision


def catalog():
    return [
        CatalogEntry(
            fixture_type=kind,
            title=entry[0],
            severity=entry[1],
            target_days=entry[2],
            guidance=entry[3],
        )
        for kind, entry in CATALOG.items()
    ]


def scope_valid(as_of):
    return and_(
        Asset.state == "registered",
        Asset.environment.in_(("test", "development")),
        Asset.version == AssetAuthorization.asset_version,
        AssetAuthorization.scope == "vulnerability_assessment",
        AssetAuthorization.revoked_at.is_(None),
        AssetAuthorization.valid_from <= as_of,
        AssetAuthorization.expires_at > as_of,
        AssetAuthorization.target_hostname.is_not_distinct_from(Asset.hostname),
        AssetAuthorization.target_ip_address.is_not_distinct_from(Asset.ip_address),
        (Asset.hostname.is_not(None) | Asset.ip_address.is_not(None)),
    )


def eligible(db, org_id, search, limit, offset):
    used = (
        select(A.id)
        .where(
            A.organization_id == AssetAuthorization.organization_id,
            A.asset_id == AssetAuthorization.asset_id,
            A.authorization_id == AssetAuthorization.id,
        )
        .correlate(AssetAuthorization)
        .exists()
    )
    q = (
        select(
            Asset.id,
            Asset.name,
            Asset.version,
            AssetAuthorization.id,
            AssetAuthorization.evidence_reference,
            AssetAuthorization.expires_at,
        )
        .join(AssetAuthorization, approval_join())
        .where(Asset.organization_id == org_id, scope_valid(db_now(db)), ~used)
    )
    if search:
        q = q.where(Asset.name.icontains(search, autoescape=True))
    rows = db.execute(
        q.order_by(Asset.name, Asset.id, AssetAuthorization.id).offset(offset).limit(limit + 1)
    ).all()
    return EligiblePage(
        items=[
            EligibleApproval(
                asset_id=r[0],
                asset_name=r[1],
                asset_version=r[2],
                authorization_id=r[3],
                evidence_reference=r[4],
                expires_at=r[5],
            )
            for r in rows[:limit]
        ],
        offset=offset,
        has_more=len(rows) > limit,
    )


def assessment_join(query, org_id, as_of):
    return (
        query.join(Asset, and_(Asset.organization_id == A.organization_id, Asset.id == A.asset_id))
        .join(
            AssetAuthorization, and_(approval_join(), AssetAuthorization.id == A.authorization_id)
        )
        .where(A.organization_id == org_id)
    )


def assessment_query(org_id, as_of):
    total = (
        select(func.count())
        .select_from(F)
        .where(F.organization_id == A.organization_id, F.assessment_id == A.id)
        .correlate(A)
        .scalar_subquery()
    )
    closed = (
        select(func.count())
        .select_from(F)
        .where(F.organization_id == A.organization_id, F.assessment_id == A.id, F.version == 4)
        .correlate(A)
        .scalar_subquery()
    )
    return assessment_join(
        select(
            A,
            AssetAuthorization.asset_name,
            AssetAuthorization.evidence_reference,
            and_(scope_valid(as_of), A.asset_version == Asset.version).label(
                "authorization_current"
            ),
            total,
            closed,
        ),
        org_id,
        as_of,
    )


def assessment_output(row, name, reference, current, count, closed):
    return AssessmentOutput(
        id=row.id,
        organization_id=row.organization_id,
        asset_id=row.asset_id,
        asset_name=name,
        asset_version=row.asset_version,
        authorization_id=row.authorization_id,
        evidence_reference=reference,
        created_by=row.created_by,
        created_at=row.created_at,
        finding_count=count,
        closed_count=closed,
        authorization_current=current,
    )


def assessment_detail(db, org_id, assessment_id):
    row = db.execute(
        assessment_query(org_id, db_now(db)).where(A.id == assessment_id)
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "Assessment not found")
    return assessment_output(*row)


def assessments(db, org_id, search, limit, offset):
    q = assessment_query(org_id, db_now(db))
    if search:
        q = q.where(
            AssetAuthorization.asset_name.icontains(search, autoescape=True)
            | AssetAuthorization.evidence_reference.icontains(search, autoescape=True)
        )
    rows = db.execute(
        q.order_by(A.created_at.desc(), A.id.desc()).offset(offset).limit(limit + 1)
    ).all()
    return AssessmentPage(
        items=[assessment_output(*r) for r in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def count_assessments(db, org_id):
    return db.scalar(select(func.count()).select_from(A).where(A.organization_id == org_id))


def count_findings(db, org_id):
    return db.scalar(select(func.count()).select_from(F).where(F.organization_id == org_id))


def add_revision(db, f, actor_id, at, note):
    db.add(
        R(
            organization_id=f.organization_id,
            finding_id=f.id,
            revision=f.version,
            recorded_by=actor_id,
            recorded_at=at,
            note=note,
        )
    )
    db.flush()


def record(db, org_id, actor_id, payload):
    # Caller holds organization lock; scope changes, quota checks and retries serialize.
    as_of = db_now(db)
    approval = db.execute(
        select(Asset, AssetAuthorization)
        .join(AssetAuthorization, approval_join())
        .where(
            Asset.organization_id == org_id,
            Asset.id == payload.asset_id,
            AssetAuthorization.id == payload.authorization_id,
            scope_valid(as_of),
        )
    ).one_or_none()
    if approval is None or approval[0].version != payload.expected_version:
        raise AuthError(
            409,
            "vulnerability_scope_invalid",
            "A current authorized lab asset revision is required.",
        )
    asset, p = approval
    existing = db.scalar(
        select(A).where(
            A.organization_id == org_id, A.asset_id == asset.id, A.authorization_id == p.id
        )
    )
    if existing is not None:
        prior = set(
            db.scalars(
                select(F.fixture_type).where(
                    F.organization_id == org_id, F.assessment_id == existing.id
                )
            )
        )
        if prior != set(payload.findings):
            raise AuthError(
                409,
                "assessment_conflict",
                "This approval already has a different recorded assessment. "
                "Use a new documented approval for another assessment.",
            )
        return AssessmentReceipt(
            assessment=assessment_detail(db, org_id, existing.id), duplicate=True
        )
    if (
        count_assessments(db, org_id) >= ASSESSMENT_LIMIT
        or count_findings(db, org_id) + len(payload.findings) > FINDING_LIMIT
    ):
        raise AuthError(
            409,
            "vulnerability_quota",
            "Assessment or finding storage capacity reached. Review retention.",
        )
    row = A(
        organization_id=org_id,
        asset_id=asset.id,
        authorization_id=p.id,
        asset_version=asset.version,
        created_by=actor_id,
        created_at=as_of,
    )
    db.add(row)
    db.flush()
    for kind in sorted(payload.findings):
        _, severity, days, _ = CATALOG[kind]
        f = F(
            organization_id=org_id,
            assessment_id=row.id,
            fixture_type=kind,
            severity=severity,
            due_at=as_of + timedelta(days=days),
            version=1,
        )
        db.add(f)
        db.flush()
        add_revision(db, f, actor_id, as_of, "Synthetic assessment recorded.")
    audit(db, "vulnerabilities.assessment_recorded", actor_id, org_id, row.id)
    return AssessmentReceipt(assessment=assessment_detail(db, org_id, row.id), duplicate=False)


def finding_query(org_id, as_of):
    return assessment_join(
        select(
            F,
            A,
            AssetAuthorization.asset_name,
            and_(scope_valid(as_of), A.asset_version == Asset.version).label(
                "authorization_current"
            ),
        ).join(A, and_(A.organization_id == F.organization_id, A.id == F.assessment_id)),
        org_id,
        as_of,
    )


def finding_output(f, row, name, current, as_of):
    title, _, _, guidance = CATALOG[f.fixture_type]
    return FindingOutput(
        id=f.id,
        organization_id=f.organization_id,
        assessment_id=row.id,
        asset_id=row.asset_id,
        asset_name=name,
        asset_version=row.asset_version,
        authorization_id=row.authorization_id,
        fixture_type=f.fixture_type,
        title=title,
        severity=f.severity,
        guidance=guidance,
        due_at=f.due_at,
        created_at=row.created_at,
        version=f.version,
        state=STATES[f.version - 1],
        overdue=f.version != 4 and f.due_at < as_of,
        authorization_current=current,
    )


def findings(
    db, org_id, search, fixture_type, severity, state, assessment_id, overdue, limit, offset
):
    as_of = db_now(db)
    q = finding_query(org_id, as_of)
    if search:
        matched = [k for k, v in CATALOG.items() if search.casefold() in v[0].casefold()]
        q = q.where(
            or_(
                AssetAuthorization.asset_name.icontains(search, autoescape=True),
                F.fixture_type.in_(matched),
            )
        )
    if fixture_type:
        q = q.where(F.fixture_type == fixture_type)
    if severity:
        q = q.where(F.severity == severity)
    if state:
        q = q.where(F.version == STATES.index(state) + 1)
    if assessment_id:
        q = q.where(F.assessment_id == assessment_id)
    if overdue is not None:
        condition = and_(F.version != 4, F.due_at < as_of)
        q = q.where(condition if overdue else ~condition)
    rows = db.execute(q.order_by(F.due_at, F.id).offset(offset).limit(limit + 1)).all()
    return FindingPage(
        items=[finding_output(*r, as_of) for r in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def load_finding(db, org_id, finding_id, as_of):
    row = db.execute(finding_query(org_id, as_of).where(F.id == finding_id)).one_or_none()
    if row is None:
        raise HTTPException(404, "Finding not found")
    return row


def detail(db, org_id, finding_id):
    as_of = db_now(db)
    row = load_finding(db, org_id, finding_id, as_of)
    revisions = db.scalars(
        select(R)
        .where(R.organization_id == org_id, R.finding_id == finding_id)
        .order_by(R.revision)
    ).all()
    return FindingDetail(
        **finding_output(*row, as_of).model_dump(),
        history=[
            RevisionOutput(
                revision=r.revision,
                state=STATES[r.revision - 1],
                recorded_by=r.recorded_by,
                recorded_at=r.recorded_at,
                note=r.note,
            )
            for r in revisions
        ],
    )


def transition(db, org_id, actor_id, finding_id, payload):
    # Administrative fixture tracking, not a new assessment or actual re-test.
    as_of = db_now(db)
    row = load_finding(db, org_id, finding_id, as_of)
    f = row[0]
    requested = {"start": 1, "record_remediated": 2, "close": 3}[payload.action]
    if payload.expected_version != f.version or requested != f.version:
        raise AuthError(
            409, "remediation_conflict", "Finding changed or transition is not allowed. Refresh."
        )
    f.version += 1
    db.flush()
    add_revision(db, f, actor_id, as_of, payload.note)
    audit(db, "vulnerabilities." + payload.action, actor_id, org_id, f.id)
    return detail(db, org_id, f.id)


def purge_filter(as_of):
    expired = (
        select(AssetAuthorization.id)
        .where(
            AssetAuthorization.organization_id == A.organization_id,
            AssetAuthorization.asset_id == A.asset_id,
            AssetAuthorization.id == A.authorization_id,
            AssetAuthorization.expires_at <= as_of,
        )
        .correlate(A)
        .exists()
    )
    any_finding = (
        select(F.id)
        .where(F.organization_id == A.organization_id, F.assessment_id == A.id)
        .correlate(A)
        .exists()
    )
    not_eligible = (
        select(F.id)
        .join(
            R,
            and_(
                R.organization_id == F.organization_id,
                R.finding_id == F.id,
                R.revision == F.version,
            ),
        )
        .where(
            F.organization_id == A.organization_id,
            F.assessment_id == A.id,
            or_(F.version != 4, R.recorded_at > as_of - timedelta(days=RETENTION_DAYS)),
        )
        .correlate(A)
        .exists()
    )
    return and_(expired, any_finding, ~not_eligible)


def summary(db, org_id):
    as_of = db_now(db)
    by_status = db.execute(
        select(
            func.count(),
            *(func.count().filter(F.version == v) for v in range(1, 5)),
            func.count().filter(F.version != 4, F.due_at < as_of),
            *(
                func.count().filter(F.version != 4, F.severity == s)
                for s in ("critical", "high", "medium", "low")
            ),
        )
        .select_from(F)
        .where(F.organization_id == org_id)
    ).one()
    count, open_count, progress, remediated, closed, overdue, critical, high, medium, low = (
        by_status
    )
    eligible_count = db.scalar(
        select(func.count()).select_from(A).where(A.organization_id == org_id, purge_filter(as_of))
    )
    return VulnerabilitySummary(
        organization_id=org_id,
        generated_at=as_of,
        assessments=count_assessments(db, org_id),
        total=count,
        open=open_count,
        in_progress=progress,
        remediated=remediated,
        closed=closed,
        overdue=overdue,
        critical=critical,
        high=high,
        medium=medium,
        low=low,
        purge_eligible=eligible_count,
    )


def unresolved_count(db, org_id):
    return db.scalar(
        select(func.count()).select_from(F).where(F.organization_id == org_id, F.version != 4)
    )


def purge(db, org_id: UUID, actor_id: UUID):
    as_of = db_now(db)
    ids = list(db.scalars(select(A.id).where(A.organization_id == org_id, purge_filter(as_of))))
    finding_count = db.scalar(
        select(func.count())
        .select_from(F)
        .where(F.organization_id == org_id, F.assessment_id.in_(ids))
    )
    if ids:
        deleted = db.execute(
            delete(A)
            .where(A.organization_id == org_id, A.id.in_(ids), purge_filter(as_of))
            .execution_options(synchronize_session=False)
        ).rowcount
        if deleted != len(ids):
            raise AuthError(409, "retention_conflict", "Assessment retention eligibility changed.")
        audit(db, "vulnerabilities.retention_purged", actor_id, org_id)
    return RetentionResult(
        organization_id=org_id,
        deleted_assessments=len(ids),
        deleted_findings=finding_count,
        cutoff=as_of - timedelta(days=RETENTION_DAYS),
    )
