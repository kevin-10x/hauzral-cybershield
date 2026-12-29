from datetime import timedelta
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, case, delete, func, select
from sqlalchemy.orm import Session

from app.core.auth_errors import AuthError
from app.core.security import audit, new_token, token_hash
from app.db.tenant import set_network_lookup
from app.models import Asset, AssetAuthorization, NetworkEvent, NetworkSource, NetworkUsage
from app.models.network import EVENT_LIMIT, RETENTION_DAYS, SOURCE_LIMIT
from app.schemas.endpoints import EligibleApproval, EligiblePage
from app.schemas.events import EventAcknowledgement, PurgeResult
from app.schemas.network import (
    NetworkOutput,
    NetworkPage,
    NetworkSummary,
    SourceCreated,
    SourceOutput,
    SourcePage,
)
from app.services.endpoints.core import approval_join, lock_organization
from app.services.events.core import db_now


def denied():
    return HTTPException(401, "Invalid or inactive network source credential")


def scope_valid(as_of):
    # Scope is not transferable to a new asset revision or replacement approval.
    return and_(
        Asset.state == "registered",
        Asset.environment.in_(("test", "development")),
        Asset.version == AssetAuthorization.asset_version,
        AssetAuthorization.scope == "passive_network_monitoring",
        AssetAuthorization.revoked_at.is_(None),
        AssetAuthorization.valid_from <= as_of,
        AssetAuthorization.expires_at > as_of,
        AssetAuthorization.target_hostname.is_not_distinct_from(Asset.hostname),
        AssetAuthorization.target_ip_address.is_not_distinct_from(Asset.ip_address),
        (Asset.hostname.is_not(None) | Asset.ip_address.is_not(None)),
    )


def eligible(db, org_id, search, limit, offset):
    query = (
        select(
            Asset.id,
            Asset.name,
            Asset.version,
            AssetAuthorization.id,
            AssetAuthorization.evidence_reference,
            AssetAuthorization.expires_at,
        )
        .join(AssetAuthorization, approval_join())
        .where(Asset.organization_id == org_id, scope_valid(db_now(db)))
    )
    if search:
        query = query.where(Asset.name.icontains(search, autoescape=True))
    rows = db.execute(
        query.order_by(Asset.name, Asset.id, AssetAuthorization.id).offset(offset).limit(limit + 1)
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


def source_query(org_id, as_of):
    return (
        select(
            NetworkSource,
            Asset.name,
            and_(scope_valid(as_of), NetworkSource.asset_version == Asset.version).label(
                "authorized"
            ),
        )
        .join(
            Asset,
            and_(
                Asset.organization_id == NetworkSource.organization_id,
                Asset.id == NetworkSource.asset_id,
            ),
        )
        .join(
            AssetAuthorization,
            and_(approval_join(), AssetAuthorization.id == NetworkSource.authorization_id),
        )
        .where(NetworkSource.organization_id == org_id)
    )


def status(row, authorized, as_of):
    if row.revoked_at is not None:
        return "revoked"
    if not authorized:
        return "authorization_invalid"
    if row.credential_expires_at <= as_of:
        return "credential_expired"
    return "ready"


def source_output(row, asset_name, authorized, as_of):
    return SourceOutput(
        **{
            key: getattr(row, key)
            for key in SourceOutput.model_fields
            if key not in ("asset_name", "status", "mode")
        },
        asset_name=asset_name,
        status=status(row, authorized, as_of),
    )


def list_sources(db, org_id, search, limit, offset):
    as_of = db_now(db)
    query = source_query(org_id, as_of)
    if search:
        query = query.where(
            NetworkSource.name.icontains(search, autoescape=True)
            | Asset.name.icontains(search, autoescape=True)
        )
    rows = db.execute(
        query.order_by(NetworkSource.issued_at.desc(), NetworkSource.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return SourcePage(
        items=[source_output(*r, as_of) for r in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def issue(db, org_id, actor_id, payload):
    # Caller holds the org row lock shared with asset edits and ingestion.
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
            409, "network_scope_invalid", "A current authorized lab asset revision is required."
        )
    asset, p = approval
    count = db.scalar(
        select(func.count())
        .select_from(NetworkSource)
        .where(NetworkSource.organization_id == org_id)
    )
    if count >= SOURCE_LIMIT:
        raise AuthError(
            409,
            "network_source_quota",
            "Network source history is full. Contact the administrator.",
        )
    credential = "csn_" + new_token()
    row = NetworkSource(
        organization_id=org_id,
        asset_id=asset.id,
        authorization_id=p.id,
        asset_version=asset.version,
        name=payload.name,
        credential_hash=token_hash(credential),
        issued_by=actor_id,
        issued_at=as_of,
        credential_expires_at=min(as_of + timedelta(days=7), p.expires_at),
        version=1,
    )
    db.add(row)
    db.flush()
    audit(db, "network.source_issued", actor_id, org_id, row.id)
    return SourceCreated(
        **source_output(row, asset.name, True, as_of).model_dump(), credential=credential
    )


def revoke(db, org_id, actor_id, source_id, payload):
    as_of = db_now(db)
    record = db.execute(
        source_query(org_id, as_of).where(NetworkSource.id == source_id)
    ).one_or_none()
    if not record:
        raise HTTPException(404, "Network source not found")
    row, asset_name, authorized = record
    if row.version != payload.expected_version or row.revoked_at:
        raise AuthError(409, "network_source_conflict", "Source changed. Reload and retry.")
    row.revoked_at = as_of
    row.revoked_by = actor_id
    row.revocation_reason = payload.reason
    row.version = 2
    db.flush()
    audit(db, "network.source_revoked", actor_id, org_id, row.id)
    return source_output(row, asset_name, authorized, as_of)


def authenticate(db: Session, credential):
    digest = token_hash(credential)
    set_network_lookup(db, digest)
    initial = db.scalar(select(NetworkSource).where(NetworkSource.credential_hash == digest))
    if not initial:
        raise denied()
    lock_organization(db, initial.organization_id)
    current = db_now(db)
    row = db.execute(
        source_query(initial.organization_id, current)
        .where(NetworkSource.id == initial.id, NetworkSource.credential_hash == digest)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if not row or status(row[0], row[2], current) != "ready":
        raise denied()
    return row[0], current


def signature(event):
    return (event.event_type, event.transport, event.direction, event.sample_count)


def ingest(db, credential, batch):
    source, received = authenticate(db, credential)
    org_id = source.organization_id
    previous = {
        row.client_event_id: signature(row)
        for row in db.scalars(
            select(NetworkEvent).where(
                NetworkEvent.organization_id == org_id,
                NetworkEvent.source_id == source.id,
                NetworkEvent.client_event_id.in_([e.event_id for e in batch.events]),
            )
        )
    }
    fresh = []
    for event in batch.events:
        if event.event_id in previous:
            if previous[event.event_id] != signature(event):
                raise AuthError(
                    409,
                    "network_id_conflict",
                    "An event ID was already used with other synthetic metadata.",
                )
        else:
            fresh.append(event)
    if fresh:
        usage = db.get(NetworkUsage, org_id)
        stored = usage.stored_count if usage else 0
        if stored + len(fresh) > EVENT_LIMIT:
            raise AuthError(
                409,
                "network_event_quota",
                "Network event storage is full. Contact the administrator.",
            )
        if usage is None:
            db.add(NetworkUsage(organization_id=org_id, stored_count=len(fresh)))
        else:
            usage.stored_count += len(fresh)
        for item in fresh:
            db.add(
                NetworkEvent(
                    organization_id=org_id,
                    asset_id=source.asset_id,
                    source_id=source.id,
                    client_event_id=item.event_id,
                    event_type=item.event_type,
                    transport=item.transport,
                    direction=item.direction,
                    sample_count=item.sample_count,
                    severity="warning" if item.event_type == "policy_test_failed" else "info",
                    received_at=received,
                )
            )
        db.flush()
        audit(db, "network.batch_accepted", None, org_id, source.id)
    return EventAcknowledgement(
        accepted=len(fresh), duplicates=len(batch.events) - len(fresh), received_at=received
    )


def event_page(
    db, org_id, search, event_type, transport, direction, severity, source_id, hours, limit, offset
):
    query = (
        select(NetworkEvent, Asset.name, NetworkSource.name)
        .join(
            NetworkSource,
            and_(
                NetworkSource.organization_id == NetworkEvent.organization_id,
                NetworkSource.asset_id == NetworkEvent.asset_id,
                NetworkSource.id == NetworkEvent.source_id,
            ),
        )
        .join(
            Asset,
            and_(
                Asset.organization_id == NetworkEvent.organization_id,
                Asset.id == NetworkEvent.asset_id,
            ),
        )
        .where(NetworkEvent.organization_id == org_id)
    )
    if search:
        query = query.where(
            Asset.name.icontains(search, autoescape=True)
            | NetworkSource.name.icontains(search, autoescape=True)
        )
    for field, val in (
        (NetworkEvent.event_type, event_type),
        (NetworkEvent.transport, transport),
        (NetworkEvent.direction, direction),
        (NetworkEvent.severity, severity),
        (NetworkEvent.source_id, source_id),
    ):
        if val is not None:
            query = query.where(field == val)
    if hours:
        query = query.where(NetworkEvent.received_at >= db_now(db) - timedelta(hours=hours))
    rows = db.execute(
        query.order_by(NetworkEvent.received_at.desc(), NetworkEvent.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return NetworkPage(
        items=[
            NetworkOutput(
                **{
                    key: getattr(event, key)
                    for key in NetworkOutput.model_fields
                    if key not in ("asset_name", "source_name", "synthetic")
                },
                asset_name=asset,
                source_name=source,
            )
            for event, asset, source in rows[:limit]
        ],
        offset=offset,
        has_more=len(rows) > limit,
    )


def purge_filter(as_of):
    return and_(
        NetworkEvent.received_at <= as_of - timedelta(days=RETENTION_DAYS),
        select(NetworkSource.id)
        .where(
            NetworkSource.organization_id == NetworkEvent.organization_id,
            NetworkSource.asset_id == NetworkEvent.asset_id,
            NetworkSource.id == NetworkEvent.source_id,
            NetworkSource.credential_expires_at <= as_of,
        )
        .exists(),
    )


def stored_count(db, org_id):
    return db.scalar(
        select(func.count()).select_from(NetworkEvent).where(NetworkEvent.organization_id == org_id)
    )


def summary(db, org_id):
    as_of = db_now(db)
    sources = (
        source_query(org_id, as_of)
        .with_only_columns(
            case(
                (
                    and_(
                        NetworkSource.revoked_at.is_(None),
                        NetworkSource.credential_expires_at > as_of,
                        scope_valid(as_of),
                        NetworkSource.asset_version == Asset.version,
                    ),
                    1,
                ),
                else_=0,
            ).label("ready")
        )
        .subquery()
    )
    total, ready = db.execute(
        select(func.count(), func.coalesce(func.sum(sources.c.ready), 0))
    ).one()
    stored, day, warning, tcp, udp, icmp, samples, eligible_count = db.execute(
        select(
            func.count(),
            func.count().filter(NetworkEvent.received_at >= as_of - timedelta(hours=24)),
            func.count().filter(NetworkEvent.severity == "warning"),
            func.count().filter(NetworkEvent.transport == "tcp"),
            func.count().filter(NetworkEvent.transport == "udp"),
            func.count().filter(NetworkEvent.transport == "icmp"),
            func.coalesce(func.sum(NetworkEvent.sample_count), 0),
            func.count().filter(purge_filter(as_of)),
        )
        .select_from(NetworkEvent)
        .where(NetworkEvent.organization_id == org_id)
    ).one()
    return NetworkSummary(
        organization_id=org_id,
        generated_at=as_of,
        sources=total,
        ready_sources=ready,
        stored=stored,
        last_24h=day,
        warning=warning,
        tcp=tcp,
        udp=udp,
        icmp=icmp,
        synthetic_samples=samples,
        purge_eligible=eligible_count,
    )


def purge(db, org_id: UUID, actor_id: UUID):
    as_of = db_now(db)
    usage = db.get(NetworkUsage, org_id)
    actual = stored_count(db, org_id)
    if actual != (usage.stored_count if usage else 0):
        raise AuthError(
            409, "network_usage_mismatch", "Network storage accounting requires maintenance."
        )
    result = db.execute(
        delete(NetworkEvent)
        .where(NetworkEvent.organization_id == org_id, purge_filter(as_of))
        .execution_options(synchronize_session=False)
    )
    removed = result.rowcount
    if removed:
        usage.stored_count -= removed
        audit(db, "network.retention_purged", actor_id, org_id)
    return PurgeResult(
        organization_id=org_id,
        deleted=removed,
        remaining=actual - removed,
        cutoff=as_of - timedelta(days=RETENTION_DAYS),
    )
