from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, func, or_, select

from app.core.auth_errors import AuthError
from app.core.security import audit
from app.models import (
    AlertEvidence,
    Asset,
    DetectionRevision,
    DetectionRule,
    SecurityAlert,
    SecurityEvent,
)
from app.models.detections import ALERT_LIMIT, REVISION_LIMIT, RULE_LIMIT, RUN_LIMIT
from app.models.events import EVENT_LIMIT
from app.schemas.detections import (
    AlertDetail,
    AlertOutput,
    AlertPage,
    AlertSummary,
    EvaluationResult,
    EvidenceOutput,
    RuleHistory,
    RuleInput,
    RuleOutput,
    RulePage,
)
from app.services.events.core import db_now


def conflict():
    return AuthError(409, "detection_conflict", "Record changed. Refresh and try again.")


def revision_output(row):
    return RuleOutput(
        **{key: getattr(row, key) for key in RuleInput.model_fields},
        id=row.rule_id,
        organization_id=row.organization_id,
        revision=row.revision,
        created_by=row.created_by,
        created_at=row.created_at.astimezone(UTC),
    )


def current_rules(org_id):
    return (
        select(DetectionRevision)
        .join(
            DetectionRule,
            and_(
                DetectionRule.organization_id == DetectionRevision.organization_id,
                DetectionRule.id == DetectionRevision.rule_id,
                DetectionRule.current_version == DetectionRevision.revision,
            ),
        )
        .where(DetectionRule.organization_id == org_id)
    )


def rules(db, org_id, limit, offset):
    rows = db.scalars(
        current_rules(org_id)
        .order_by(DetectionRevision.created_at.desc(), DetectionRevision.rule_id)
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return RulePage(
        items=[revision_output(row) for row in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def get_rule(db, org_id, rule_id):
    root = db.scalar(
        select(DetectionRule).where(
            DetectionRule.organization_id == org_id, DetectionRule.id == rule_id
        )
    )
    if root is None:
        raise HTTPException(404, "Rule not found")
    return root


def history(db, org_id, rule_id):
    root = get_rule(db, org_id, rule_id)
    rows = db.scalars(
        select(DetectionRevision)
        .where(DetectionRevision.organization_id == org_id, DetectionRevision.rule_id == root.id)
        .order_by(DetectionRevision.revision.desc())
        .limit(REVISION_LIMIT)
    ).all()
    return RuleHistory(
        rule_id=root.id,
        organization_id=org_id,
        current_version=root.current_version,
        revisions=[revision_output(row) for row in rows],
    )


def add_revision(db, root, actor_id, payload, as_of):
    row = DetectionRevision(
        organization_id=root.organization_id,
        rule_id=root.id,
        revision=root.current_version,
        created_by=actor_id,
        created_at=as_of,
        **{key: getattr(payload, key) for key in RuleInput.model_fields},
    )
    db.add(row)
    db.flush()
    return row


def create_rule(db, org_id, actor_id, payload):
    count = db.scalar(
        select(func.count())
        .select_from(DetectionRule)
        .where(DetectionRule.organization_id == org_id)
    )
    if count >= RULE_LIMIT:
        raise AuthError(409, "rule_quota", "Rule limit reached; edit or disable an existing rule.")
    as_of = db_now(db)
    root = DetectionRule(
        organization_id=org_id, created_by=actor_id, created_at=as_of, current_version=1
    )
    db.add(root)
    db.flush()
    row = add_revision(db, root, actor_id, payload, as_of)
    audit(db, "detections.rule_created", actor_id, org_id, root.id)
    return revision_output(row)


def update_rule(db, org_id, rule_id, actor_id, payload):
    root = get_rule(db, org_id, rule_id)
    if root.current_version != payload.expected_version:
        raise conflict()
    current = db.get(DetectionRevision, (org_id, root.id, root.current_version))
    if all(getattr(current, key) == getattr(payload, key) for key in RuleInput.model_fields):
        return revision_output(current)
    if root.current_version >= REVISION_LIMIT:
        # Preserve a last revision for disabling a rule instead of leaving it permanently enabled.
        raise AuthError(409, "revision_quota", "Rule revision limit reached.")
    if root.current_version == REVISION_LIMIT - 1 and payload.enabled:
        raise AuthError(409, "revision_quota", "Final revision is reserved for disabling the rule.")
    root.current_version += 1
    db.flush()
    row = add_revision(db, root, actor_id, payload, db_now(db))
    audit(db, "detections.rule_revised", actor_id, org_id, root.id)
    return revision_output(row)


def bucket_start(received_at, minutes):
    value = received_at.astimezone(UTC)
    return value.replace(minute=(value.minute // minutes) * minutes, second=0, microsecond=0)


@dataclass
class Match:
    rule: DetectionRevision
    asset_id: UUID
    start: datetime
    count: int = 0
    evidence: list[SecurityEvent] = field(default_factory=list)

    @property
    def key(self):
        return self.rule.rule_id, self.rule.revision, self.asset_id, self.start


def correlate(rule_rows, events):
    """Pure bounded evaluator. Events supplied in chronological, stable ID order."""
    for rule in rule_rows:
        groups = {}
        if not rule.enabled:
            continue
        for event in events:
            if rule.event_type and event.event_type != rule.event_type:
                continue
            if rule.event_severity and event.severity != rule.event_severity:
                continue
            start = bucket_start(event.received_at, rule.window_minutes)
            key = (event.asset_id, start)
            if key not in groups:
                groups[key] = Match(rule, event.asset_id, start)
            match = groups[key]
            match.count += 1
            if len(match.evidence) < rule.threshold:
                match.evidence.append(event)
        yield from (match for match in groups.values() if match.count >= rule.threshold)


def evaluate(db, org_id, actor_id):
    # Caller holds the organization lock shared by event ingestion, purge and rule changes.
    as_of = db_now(db)
    range_start = as_of - timedelta(hours=24)
    active = db.scalars(
        current_rules(org_id)
        .where(DetectionRevision.enabled.is_(True))
        .order_by(DetectionRevision.rule_id)
        .limit(RULE_LIMIT + 1)
    ).all()
    events = (
        db.scalars(
            select(SecurityEvent)
            .where(
                SecurityEvent.organization_id == org_id,
                SecurityEvent.received_at >= range_start,
                SecurityEvent.received_at <= as_of,
            )
            .order_by(SecurityEvent.received_at, SecurityEvent.id)
            .limit(EVENT_LIMIT + 1)
        ).all()
        if active
        else []
    )
    existing = {
        (rule, version, asset, start.astimezone(UTC))
        for rule, version, asset, start in db.execute(
            select(
                SecurityAlert.rule_id,
                SecurityAlert.rule_version,
                SecurityAlert.asset_id,
                SecurityAlert.bucket_start,
            )
            .where(SecurityAlert.organization_id == org_id)
            .limit(ALERT_LIMIT + 1)
        ).all()
    }
    if len(active) > RULE_LIMIT or len(events) > EVENT_LIMIT or len(existing) > ALERT_LIMIT:
        raise AuthError(409, "detection_quota", "Stored data exceeds evaluation bounds.")
    # Deterministic oldest-first bounded selection; do not retain every candidate in memory.
    room = min(RUN_LIMIT, ALERT_LIMIT - len(existing))

    def order(match):
        return match.start, match.rule.rule_id, match.rule.revision, match.asset_id

    matched_windows = 0
    fresh_count = 0
    selected = []
    for match in correlate(active, events):
        matched_windows += 1
        if match.key in existing:
            continue
        fresh_count += 1
        if room:
            selected.append(match)
            if len(selected) >= 2 * room:
                selected = sorted(selected, key=order)[:room]
    selected = sorted(selected, key=order)[:room]
    for match in selected:
        alert = SecurityAlert(
            organization_id=org_id,
            asset_id=match.asset_id,
            rule_id=match.rule.rule_id,
            rule_version=match.rule.revision,
            bucket_start=match.start,
            bucket_end=match.start + timedelta(minutes=match.rule.window_minutes),
            matched_count=match.count,
            created_at=as_of,
            evaluated_by=actor_id,
            state="open",
            version=1,
        )
        db.add(alert)
        db.flush()
        for event in match.evidence:
            db.add(
                AlertEvidence(
                    organization_id=org_id,
                    asset_id=event.asset_id,
                    alert_id=alert.id,
                    event_id=event.id,
                    agent_id=event.agent_id,
                    event_type=event.event_type,
                    severity=event.severity,
                    received_at=event.received_at,
                )
            )
    if selected:
        db.flush()
        audit(db, "detections.alerts_generated", actor_id, org_id)
    return EvaluationResult(
        organization_id=org_id,
        evaluated_at=as_of,
        range_start=range_start,
        enabled_rules=len(active),
        scanned_events=len(events),
        matched_windows=matched_windows,
        existing_alerts=matched_windows - fresh_count,
        created_alerts=len(selected),
        more_pending=fresh_count > len(selected),
        quota_reached=len(existing) + len(selected) >= ALERT_LIMIT,
    )


def alert_query(org_id):
    return (
        select(SecurityAlert, DetectionRevision, Asset.name)
        .join(
            DetectionRevision,
            and_(
                DetectionRevision.organization_id == SecurityAlert.organization_id,
                DetectionRevision.rule_id == SecurityAlert.rule_id,
                DetectionRevision.revision == SecurityAlert.rule_version,
            ),
        )
        .join(
            Asset,
            and_(
                Asset.organization_id == SecurityAlert.organization_id,
                Asset.id == SecurityAlert.asset_id,
            ),
        )
        .where(SecurityAlert.organization_id == org_id)
    )


def alert_output(alert, rule, asset_name):
    return AlertOutput(
        **{
            key: getattr(alert, key)
            for key in AlertOutput.model_fields
            if key not in ("rule_name", "asset_name", "severity", "threshold", "synthetic")
        },
        rule_name=rule.name,
        asset_name=asset_name,
        severity=rule.alert_severity,
        threshold=rule.threshold,
    )


def alerts(db, org_id, search, state, severity, limit, offset):
    query = alert_query(org_id)
    if search:
        query = query.where(
            or_(
                Asset.name.icontains(search, autoescape=True),
                DetectionRevision.name.icontains(search, autoescape=True),
            )
        )
    if state:
        query = query.where(SecurityAlert.state == state)
    if severity:
        query = query.where(DetectionRevision.alert_severity == severity)
    rows = db.execute(
        query.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return AlertPage(
        items=[alert_output(*row) for row in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def alert_row(db, org_id, alert_id):
    row = db.execute(alert_query(org_id).where(SecurityAlert.id == alert_id)).one_or_none()
    if row is None:
        raise HTTPException(404, "Alert not found")
    return row


def detail(db, org_id, alert_id):
    alert, rule, name = alert_row(db, org_id, alert_id)
    evidence = db.execute(
        select(AlertEvidence, SecurityEvent.id)
        .outerjoin(
            SecurityEvent,
            and_(
                SecurityEvent.id == AlertEvidence.event_id,
                SecurityEvent.organization_id == AlertEvidence.organization_id,
                SecurityEvent.asset_id == AlertEvidence.asset_id,
            ),
        )
        .where(AlertEvidence.organization_id == org_id, AlertEvidence.alert_id == alert.id)
        .order_by(AlertEvidence.received_at, AlertEvidence.event_id)
        .limit(20)
    ).all()
    return AlertDetail(
        **alert_output(alert, rule, name).model_dump(),
        evidence=[
            EvidenceOutput(
                event_id=item.event_id,
                agent_id=item.agent_id,
                event_type=item.event_type,
                severity=item.severity,
                received_at=item.received_at.astimezone(UTC),
                retained=source_id is not None,
            )
            for item, source_id in evidence
        ],
    )


def transition(db, org_id, alert_id, actor_id, payload):
    alert, rule, name = alert_row(db, org_id, alert_id)
    if alert.version != payload.expected_version:
        raise conflict()
    as_of = db_now(db)
    if payload.action == "acknowledge" and alert.state == "open":
        alert.state = "acknowledged"
        alert.acknowledged_at = as_of
        alert.acknowledged_by = actor_id
    elif payload.action == "resolve" and alert.state == "acknowledged":
        alert.state = "resolved"
        alert.resolved_at = as_of
        alert.resolved_by = actor_id
    else:
        raise AuthError(409, "alert_transition", "Acknowledge an open alert before resolving it.")
    alert.version += 1
    db.flush()
    audit(db, f"detections.alert_{alert.state}", actor_id, org_id, alert.id)
    return alert_output(alert, rule, name)


def summary(db, org_id):
    total, opened, acknowledged, resolved, high = db.execute(
        select(
            func.count(),
            func.count().filter(SecurityAlert.state == "open"),
            func.count().filter(SecurityAlert.state == "acknowledged"),
            func.count().filter(SecurityAlert.state == "resolved"),
            func.count().filter(
                SecurityAlert.state != "resolved", DetectionRevision.alert_severity == "high"
            ),
        )
        .select_from(SecurityAlert)
        .join(
            DetectionRevision,
            and_(
                DetectionRevision.organization_id == SecurityAlert.organization_id,
                DetectionRevision.rule_id == SecurityAlert.rule_id,
                DetectionRevision.revision == SecurityAlert.rule_version,
            ),
        )
        .where(SecurityAlert.organization_id == org_id)
    ).one()
    enabled = db.scalar(
        select(func.count()).select_from(
            current_rules(org_id).where(DetectionRevision.enabled.is_(True)).subquery()
        )
    )
    return AlertSummary(
        organization_id=org_id,
        generated_at=db_now(db),
        total=total,
        open=opened,
        acknowledged=acknowledged,
        resolved=resolved,
        high_unresolved=high,
        enabled_rules=enabled,
    )
