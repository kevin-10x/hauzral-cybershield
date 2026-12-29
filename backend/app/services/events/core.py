from datetime import UTC, timedelta
from uuid import UUID

from sqlalchemy import and_, delete, func, select
from sqlalchemy.orm import Session

from app.core.auth_errors import AuthError
from app.core.security import audit
from app.models import Asset, EndpointAgent, EventUsage, SecurityEvent
from app.models.events import EVENT_LIMIT, RETENTION_DAYS
from app.schemas.events import (
    EventAcknowledgement,
    EventBatch,
    EventOutput,
    EventPage,
    EventSummary,
    PurgeResult,
)
from app.services.endpoints.core import authenticate_agent


def db_now(db):
    return db.scalar(select(func.statement_timestamp())).astimezone(UTC)


def ingest(db: Session, credential: str, batch: EventBatch):
    agent, _, _ = authenticate_agent(db, credential)
    org_id = agent.organization_id
    received = db_now(db)
    # The agent's credential-scoped RLS only permits reading its own event IDs.
    previous = dict(
        db.execute(
            select(SecurityEvent.client_event_id, SecurityEvent.event_type).where(
                SecurityEvent.organization_id == org_id,
                SecurityEvent.agent_id == agent.id,
                SecurityEvent.client_event_id.in_([event.event_id for event in batch.events]),
            )
        ).all()
    )
    fresh = []
    for event in batch.events:
        if event.event_id in previous:
            if previous[event.event_id] != event.event_type:
                raise AuthError(
                    409, "event_id_conflict", "An event ID was already used for another type."
                )
        else:
            fresh.append(event)
    if fresh:
        # Same organization lock as scope changes, heartbeats and retention. Count and rows
        # commit atomically, including when two agents submit concurrent batches.
        usage = db.get(EventUsage, org_id)
        stored = usage.stored_count if usage else 0
        if stored + len(fresh) > EVENT_LIMIT:
            raise AuthError(409, "event_quota", "Event storage is full. Contact the administrator.")
        if usage is None:
            usage = EventUsage(organization_id=org_id, stored_count=len(fresh))
            db.add(usage)
        else:
            usage.stored_count += len(fresh)
        for event in fresh:
            db.add(
                SecurityEvent(
                    organization_id=org_id,
                    asset_id=agent.asset_id,
                    agent_id=agent.id,
                    client_event_id=event.event_id,
                    event_type=event.event_type,
                    severity="info" if event.event_type.endswith("_passed") else "warning",
                    received_at=received,
                )
            )
        db.flush()
        audit(db, "events.batch_accepted", None, org_id, agent.id)
    return EventAcknowledgement(
        accepted=len(fresh), duplicates=len(batch.events) - len(fresh), received_at=received
    )


def event_page(db, org_id, search, event_type, severity, asset_id, agent_id, hours, limit, offset):
    query = (
        select(SecurityEvent, Asset.name)
        .join(
            Asset,
            and_(
                Asset.organization_id == SecurityEvent.organization_id,
                Asset.id == SecurityEvent.asset_id,
            ),
        )
        .where(SecurityEvent.organization_id == org_id)
    )
    if search:
        query = query.where(Asset.name.icontains(search, autoescape=True))
    if event_type:
        query = query.where(SecurityEvent.event_type == event_type)
    if severity:
        query = query.where(SecurityEvent.severity == severity)
    if asset_id:
        query = query.where(SecurityEvent.asset_id == asset_id)
    if agent_id:
        query = query.where(SecurityEvent.agent_id == agent_id)
    if hours:
        query = query.where(SecurityEvent.received_at >= db_now(db) - timedelta(hours=hours))
    rows = db.execute(
        query.order_by(SecurityEvent.received_at.desc(), SecurityEvent.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return EventPage(
        items=[
            EventOutput(
                **{
                    key: (
                        event.received_at.astimezone(UTC)
                        if key == "received_at"
                        else getattr(event, key)
                    )
                    for key in EventOutput.model_fields
                    if key not in ("asset_name", "synthetic")
                },
                asset_name=name,
            )
            for event, name in rows[:limit]
        ],
        offset=offset,
        has_more=len(rows) > limit,
    )


def purge_filter(as_of):
    return and_(
        SecurityEvent.received_at <= as_of - timedelta(days=RETENTION_DAYS),
        select(EndpointAgent.id)
        .where(
            EndpointAgent.organization_id == SecurityEvent.organization_id,
            EndpointAgent.asset_id == SecurityEvent.asset_id,
            EndpointAgent.id == SecurityEvent.agent_id,
            EndpointAgent.credential_expires_at <= as_of,
        )
        .exists(),
    )


def stored_count(db, org_id):
    return db.scalar(
        select(func.count())
        .select_from(SecurityEvent)
        .where(SecurityEvent.organization_id == org_id)
    )


def summary(db, org_id):
    as_of = db_now(db)
    stored, info, warn, day, eligible = db.execute(
        select(
            func.count(),
            func.count().filter(SecurityEvent.severity == "info"),
            func.count().filter(SecurityEvent.severity == "warning"),
            func.count().filter(SecurityEvent.received_at >= as_of - timedelta(hours=24)),
            func.count().filter(purge_filter(as_of)),
        )
        .select_from(SecurityEvent)
        .where(SecurityEvent.organization_id == org_id)
    ).one()
    return EventSummary(
        organization_id=org_id,
        generated_at=as_of,
        stored=stored,
        info=info,
        warning=warn,
        last_24h=day,
        purge_eligible=eligible,
    )


def purge(db, org_id: UUID, actor_id: UUID):
    # Caller has checked events:retain and locked the organization. No arbitrary cutoff.
    as_of = db_now(db)
    usage = db.get(EventUsage, org_id)
    actual = stored_count(db, org_id)
    if actual != (usage.stored_count if usage else 0):
        raise AuthError(
            409, "event_usage_mismatch", "Event storage accounting requires maintenance."
        )
    result = db.execute(
        delete(SecurityEvent)
        .where(SecurityEvent.organization_id == org_id, purge_filter(as_of))
        .execution_options(synchronize_session=False)
    )
    deleted = result.rowcount
    if deleted:
        usage.stored_count -= deleted
        audit(db, "events.retention_purged", actor_id, org_id)
    return PurgeResult(
        organization_id=org_id,
        deleted=deleted,
        remaining=actual - deleted,
        cutoff=as_of - timedelta(days=RETENTION_DAYS),
    )
