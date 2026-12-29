"""Bounded, manual correlation of fixed fictional types with retained lab records."""

from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import and_, func, or_, select

from app.core.auth_errors import AuthError
from app.core.security import audit
from app.models import (
    Asset,
    AssetAuthorization,
    EndpointAgent,
    EnrollmentToken,
    IntelligenceIndicator,
    IntelligenceMatch,
    NetworkEvent,
    NetworkSource,
    SecurityEvent,
)
from app.models.intelligence import CATALOG, MATCH_LIMIT, REVISION_LIMIT, RUN_LIMIT
from app.schemas.intelligence import (
    CatalogEntry,
    EvaluationOutput,
    IndicatorHistory,
    IndicatorOutput,
    IntelligenceSummary,
    MatchOutput,
    MatchPage,
)
from app.services.endpoints.core import scope_valid as endpoint_scope
from app.services.events.core import db_now
from app.services.network.core import scope_valid as network_scope

Indicator = IntelligenceIndicator
M = IntelligenceMatch


def catalog_entry(kind):
    title, source_family, event_type, severity = CATALOG[kind]
    return CatalogEntry(
        fixture_type=kind,
        title=title,
        source_family=source_family,
        event_type=event_type,
        severity=severity,
    )


def catalog():
    return [catalog_entry(kind) for kind in CATALOG]


def current_rows(db, org_id):
    # At most six kinds and ten immutable revisions each.
    latest = (
        select(Indicator.fixture_type, func.max(Indicator.revision).label("revision"))
        .where(Indicator.organization_id == org_id)
        .group_by(Indicator.fixture_type)
        .subquery()
    )
    return list(
        db.scalars(
            select(Indicator)
            .join(
                latest,
                and_(
                    Indicator.fixture_type == latest.c.fixture_type,
                    Indicator.revision == latest.c.revision,
                ),
            )
            .where(Indicator.organization_id == org_id)
            .order_by(Indicator.fixture_type)
        )
    )


def indicator_output(row, as_of, superseded=False):
    status = (
        "superseded"
        if superseded
        else "disabled"
        if not row.enabled
        else "expired"
        if row.expires_at <= as_of
        else "active"
    )
    return IndicatorOutput(
        **catalog_entry(row.fixture_type).model_dump(),
        id=row.id,
        organization_id=row.organization_id,
        revision=row.revision,
        source_kind=row.source_kind,
        source_reference=row.source_reference,
        enabled=row.enabled,
        valid_days=row.valid_days,
        created_by=row.created_by,
        created_at=row.created_at,
        expires_at=row.expires_at,
        status=status,
    )


def indicators(db, org_id):
    as_of = db_now(db)
    return [indicator_output(row, as_of) for row in current_rows(db, org_id)]


def history(db, org_id, kind):
    as_of = db_now(db)
    rows = list(
        db.scalars(
            select(Indicator)
            .where(Indicator.organization_id == org_id, Indicator.fixture_type == kind)
            .order_by(Indicator.revision.desc())
        )
    )
    if not rows:
        raise HTTPException(404, "Indicator not found")
    return IndicatorHistory(
        organization_id=org_id,
        fixture_type=kind,
        revisions=[indicator_output(row, as_of, index > 0) for index, row in enumerate(rows)],
    )


def publish(db, org_id, actor_id, kind, payload):
    # Organization lock is acquired by the route and shared with all scope changes.
    prior = db.scalar(
        select(Indicator)
        .where(Indicator.organization_id == org_id, Indicator.fixture_type == kind)
        .order_by(Indicator.revision.desc())
        .limit(1)
    )
    version = prior.revision if prior else 0
    if payload.expected_revision != version or version >= REVISION_LIMIT:
        raise AuthError(
            409, "indicator_conflict", "Indicator revision changed or limit reached. Reload."
        )
    if version == REVISION_LIMIT - 1 and payload.enabled:
        raise AuthError(
            409, "indicator_final_revision", "Final revision is reserved for disabling."
        )
    as_of = db_now(db)
    row = Indicator(
        organization_id=org_id,
        fixture_type=kind,
        revision=version + 1,
        source_kind=payload.source_kind,
        source_reference=payload.source_reference,
        enabled=payload.enabled,
        valid_days=payload.valid_days,
        created_by=actor_id,
        created_at=as_of,
        expires_at=as_of + timedelta(days=payload.valid_days),
    )
    db.add(row)
    db.flush()
    audit(db, "intelligence.indicator_published", actor_id, org_id, row.id)
    return indicator_output(row, as_of)


def eligible_query(org_id, indicator, as_of):
    """Only exact previously authenticated events with current lab scope."""
    _, family, kind, severity = CATALOG[indicator.fixture_type]
    if family == "endpoint":
        event = SecurityEvent
        source = EndpointAgent
        source_id = event.agent_id
        q = (
            select(
                event.id.label("event_id"),
                event.asset_id,
                source.id.label("source_id"),
                AssetAuthorization.id.label("authorization_id"),
                Asset.version.label("asset_version"),
                event.received_at,
            )
            .select_from(event)
            .join(
                source,
                and_(
                    source.organization_id == event.organization_id,
                    source.asset_id == event.asset_id,
                    source.id == source_id,
                ),
            )
            .join(
                EnrollmentToken,
                and_(
                    EnrollmentToken.organization_id == source.organization_id,
                    EnrollmentToken.asset_id == source.asset_id,
                    EnrollmentToken.id == source.enrollment_id,
                ),
            )
            .join(
                Asset,
                and_(Asset.organization_id == event.organization_id, Asset.id == event.asset_id),
            )
            .join(
                AssetAuthorization,
                and_(
                    AssetAuthorization.organization_id == Asset.organization_id,
                    AssetAuthorization.asset_id == Asset.id,
                    AssetAuthorization.id == EnrollmentToken.authorization_id,
                ),
            )
            .where(
                endpoint_scope(as_of),
                EnrollmentToken.asset_version == Asset.version,
                EnrollmentToken.revoked_at.is_(None),
                EnrollmentToken.consumed_at.is_not(None),
            )
        )
    else:
        event = NetworkEvent
        source = NetworkSource
        source_id = event.source_id
        q = (
            select(
                event.id.label("event_id"),
                event.asset_id,
                source.id.label("source_id"),
                AssetAuthorization.id.label("authorization_id"),
                Asset.version.label("asset_version"),
                event.received_at,
            )
            .select_from(event)
            .join(
                source,
                and_(
                    source.organization_id == event.organization_id,
                    source.asset_id == event.asset_id,
                    source.id == source_id,
                ),
            )
            .join(
                Asset,
                and_(Asset.organization_id == event.organization_id, Asset.id == event.asset_id),
            )
            .join(
                AssetAuthorization,
                and_(
                    AssetAuthorization.organization_id == Asset.organization_id,
                    AssetAuthorization.asset_id == Asset.id,
                    AssetAuthorization.id == source.authorization_id,
                ),
            )
            .where(network_scope(as_of), source.asset_version == Asset.version)
        )
    return q.where(
        event.organization_id == org_id,
        event.event_type == kind,
        event.severity == severity,
        event.received_at >= as_of - timedelta(hours=24),
        event.received_at <= as_of,
        Asset.environment.in_(("test", "development")),
        source.revoked_at.is_(None),
        source.credential_expires_at > as_of,
    ).subquery()


def match_count(db, org_id):
    return db.scalar(select(func.count()).select_from(M).where(M.organization_id == org_id))


def evaluate(db, org_id, actor_id):
    as_of = db_now(db)
    active = [row for row in current_rows(db, org_id) if row.enabled and row.expires_at > as_of]
    stored = match_count(db, org_id)
    capacity = min(RUN_LIMIT, MATCH_LIMIT - stored)
    eligible = existing = created = remaining = 0
    # Deterministic kind order and oldest event first; only bounded new evidence materialized.
    for indicator in active:
        q = eligible_query(org_id, indicator, as_of)
        total = db.scalar(select(func.count()).select_from(q))
        seen = (
            select(M.id)
            .where(
                M.organization_id == org_id,
                M.fixture_type == indicator.fixture_type,
                M.event_id == q.c.event_id,
            )
            .correlate(q)
            .exists()
        )
        pending = select(q).where(~seen)
        count = db.scalar(select(func.count()).select_from(pending.subquery()))
        eligible += total
        existing += total - count
        rows = db.execute(
            pending.order_by(q.c.received_at, q.c.event_id).limit(max(0, capacity - created))
        ).all()
        for row in rows:
            db.add(
                M(
                    organization_id=org_id,
                    fixture_type=indicator.fixture_type,
                    indicator_id=indicator.id,
                    asset_id=row.asset_id,
                    asset_version=row.asset_version,
                    authorization_id=row.authorization_id,
                    source_id=row.source_id,
                    event_id=row.event_id,
                    received_at=row.received_at,
                    matched_at=as_of,
                    matched_by=actor_id,
                )
            )
        db.flush()
        created += len(rows)
        remaining += count - len(rows)
    audit(db, "intelligence.match_evaluated", actor_id, org_id, None)
    return EvaluationOutput(
        organization_id=org_id,
        evaluated_at=as_of,
        range_start=as_of - timedelta(hours=24),
        active_indicators=len(active),
        eligible_events=eligible,
        existing_matches=existing,
        created_matches=created,
        remaining_candidates=remaining,
        quota_reached=stored + created >= MATCH_LIMIT,
    )


def match_query(org_id):
    # Exact source family is intrinsic to the immutable catalog code.
    endpoint = (
        select(SecurityEvent.id)
        .where(
            SecurityEvent.organization_id == M.organization_id,
            SecurityEvent.asset_id == M.asset_id,
            SecurityEvent.agent_id == M.source_id,
            SecurityEvent.id == M.event_id,
        )
        .correlate(M)
        .exists()
    )
    network = (
        select(NetworkEvent.id)
        .where(
            NetworkEvent.organization_id == M.organization_id,
            NetworkEvent.asset_id == M.asset_id,
            NetworkEvent.source_id == M.source_id,
            NetworkEvent.id == M.event_id,
        )
        .correlate(M)
        .exists()
    )
    endpoint_kinds = [kind for kind, item in CATALOG.items() if item[1] == "endpoint"]
    return (
        select(
            M,
            Indicator,
            AssetAuthorization.asset_name,
            or_(
                and_(M.fixture_type.in_(endpoint_kinds), endpoint),
                and_(M.fixture_type.not_in(endpoint_kinds), network),
            ).label("retained"),
        )
        .join(
            Indicator,
            and_(
                Indicator.organization_id == M.organization_id,
                Indicator.fixture_type == M.fixture_type,
                Indicator.id == M.indicator_id,
            ),
        )
        .join(
            AssetAuthorization,
            and_(
                AssetAuthorization.organization_id == M.organization_id,
                AssetAuthorization.asset_id == M.asset_id,
                AssetAuthorization.id == M.authorization_id,
            ),
        )
        .where(M.organization_id == org_id)
    )


def match_output(row, indicator, asset_name, retained):
    return MatchOutput(
        **catalog_entry(row.fixture_type).model_dump(),
        id=row.id,
        organization_id=row.organization_id,
        indicator_id=indicator.id,
        indicator_revision=indicator.revision,
        source_kind=indicator.source_kind,
        source_reference=indicator.source_reference,
        asset_id=row.asset_id,
        asset_name=asset_name,
        asset_version=row.asset_version,
        authorization_id=row.authorization_id,
        source_id=row.source_id,
        event_id=row.event_id,
        received_at=row.received_at,
        matched_at=row.matched_at,
        matched_by=row.matched_by,
        retained=retained,
    )


def matches(db, org_id, search, fixture_type, source_family, severity, limit, offset):
    q = match_query(org_id)
    if search:
        kinds = [kind for kind, item in CATALOG.items() if search.casefold() in item[0].casefold()]
        q = q.where(
            or_(
                AssetAuthorization.asset_name.icontains(search, autoescape=True),
                Indicator.source_reference.icontains(search, autoescape=True),
                M.fixture_type.in_(kinds),
            )
        )
    if fixture_type:
        q = q.where(M.fixture_type == fixture_type)
    if source_family:
        q = q.where(M.fixture_type.in_([k for k, v in CATALOG.items() if v[1] == source_family]))
    if severity:
        q = q.where(M.fixture_type.in_([k for k, v in CATALOG.items() if v[3] == severity]))
    rows = db.execute(
        q.order_by(M.matched_at.desc(), M.id.desc()).offset(offset).limit(limit + 1)
    ).all()
    return MatchPage(
        items=[match_output(*r) for r in rows[:limit]], offset=offset, has_more=len(rows) > limit
    )


def detail(db, org_id, match_id):
    row = db.execute(match_query(org_id).where(M.id == match_id)).one_or_none()
    if row is None:
        raise HTTPException(404, "Intelligence match not found")
    return match_output(*row)


def summary(db, org_id):
    as_of = db_now(db)
    statuses = [indicator_output(i, as_of).status for i in current_rows(db, org_id)]
    endpoint_kinds = [kind for kind, entry in CATALOG.items() if entry[1] == "endpoint"]
    warning_kinds = [kind for kind, entry in CATALOG.items() if entry[3] == "warning"]
    total, endpoint, warning = db.execute(
        select(
            func.count(),
            func.count().filter(M.fixture_type.in_(endpoint_kinds)),
            func.count().filter(M.fixture_type.in_(warning_kinds)),
        ).where(M.organization_id == org_id)
    ).one()
    return IntelligenceSummary(
        organization_id=org_id,
        generated_at=as_of,
        indicators=len(statuses),
        active=statuses.count("active"),
        expired=statuses.count("expired"),
        disabled=statuses.count("disabled"),
        matches=total,
        endpoint_matches=endpoint,
        network_matches=total - endpoint,
        warning_matches=warning,
    )
