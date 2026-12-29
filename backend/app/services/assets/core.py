from datetime import datetime, timedelta
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.auth_errors import AuthError
from app.core.security import audit, now
from app.models import Asset, AssetAuthorization
from app.schemas.assets import (
    AssetInput,
    AssetOutput,
    AssetPage,
    AssetUpdate,
    AuthorizationInput,
    AuthorizationOutput,
    AuthorizationPage,
    AuthorizationRevoke,
    AuthorizationStatus,
    InventorySummary,
)


def check_version(version: int, expected: int) -> None:
    if version != expected:
        raise AuthError(409, "asset_conflict", "Record changed. Reload and try again.")


def active_approval(as_of: datetime, *, scheduled: bool = False):
    start_condition = (
        AssetAuthorization.valid_from > as_of
        if scheduled
        else AssetAuthorization.valid_from <= as_of
    )
    return (
        select(1)
        .where(
            AssetAuthorization.organization_id == Asset.organization_id,
            AssetAuthorization.asset_id == Asset.id,
            AssetAuthorization.asset_version == Asset.version,
            AssetAuthorization.revoked_at.is_(None),
            AssetAuthorization.expires_at > as_of,
            start_condition,
        )
        .correlate(Asset)
        .exists()
    )


def asset_output(asset: Asset, active: bool, scheduled: bool) -> AssetOutput:
    status = (
        "archived"
        if asset.state == "archived"
        else "documented"
        if active
        else "scheduled"
        if scheduled
        else "none"
    )
    return AssetOutput.model_validate(
        {
            **{
                key: getattr(asset, key)
                for key in AssetOutput.model_fields
                if key not in ("authorization_status", "monitoring_status")
            },
            "authorization_status": status,
        }
    )


def asset_query(org_id: UUID, as_of: datetime):
    return select(Asset, active_approval(as_of), active_approval(as_of, scheduled=True)).where(
        Asset.organization_id == org_id
    )


def asset_detail(db: Session, org_id: UUID, asset_id: UUID, as_of: datetime) -> AssetOutput:
    row = db.execute(asset_query(org_id, as_of).where(Asset.id == asset_id)).one_or_none()
    if row is None:
        raise HTTPException(404, "Asset not found")
    return asset_output(*row)


def load_asset(db: Session, org_id: UUID, asset_id: UUID) -> Asset:
    asset = db.scalar(select(Asset).where(Asset.organization_id == org_id, Asset.id == asset_id))
    if asset is None:
        raise HTTPException(404, "Asset not found")
    return asset


def list_assets(
    db: Session,
    org_id: UUID,
    as_of: datetime,
    *,
    search: str | None,
    state: str,
    category: str | None,
    limit: int,
    offset: int,
) -> AssetPage:
    query = asset_query(org_id, as_of)
    if state != "all":
        query = query.where(Asset.state == state)
    if category:
        query = query.where(Asset.category == category)
    if search:
        query = query.where(
            or_(
                Asset.name.icontains(search, autoescape=True),
                Asset.hostname.icontains(search, autoescape=True),
                Asset.ip_address.icontains(search, autoescape=True),
                Asset.owner_reference.icontains(search, autoescape=True),
            )
        )
    rows = db.execute(
        query.order_by(Asset.created_at.desc(), Asset.id.desc()).offset(offset).limit(limit + 1)
    ).all()
    return AssetPage(
        items=[asset_output(*row) for row in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def inventory_summary(db: Session, org_id: UUID, as_of: datetime) -> InventorySummary:
    registered = Asset.state == "registered"
    counts = db.execute(
        select(
            func.count().filter(registered),
            func.count().filter(and_(registered, active_approval(as_of))),
            func.count().filter(Asset.state == "archived"),
        )
        .select_from(Asset)
        .where(Asset.organization_id == org_id)
    ).one()
    return InventorySummary(
        organization_id=org_id,
        generated_at=as_of,
        registered=counts[0],
        documented=counts[1],
        archived=counts[2],
    )


def create_asset(db: Session, org_id: UUID, actor_id: UUID, payload: AssetInput) -> AssetOutput:
    current = now()
    asset = Asset(
        organization_id=org_id,
        created_by=actor_id,
        **payload.model_dump(),
        state="registered",
        version=1,
        updated_at=current,
    )
    db.add(asset)
    db.flush()
    audit(db, "asset.created", actor_id, org_id, asset.id)
    return asset_output(asset, False, False)


def update_asset(
    db: Session, org_id: UUID, actor_id: UUID, asset_id: UUID, payload: AssetUpdate
) -> AssetOutput:
    # The API holds the organization lock, serializing every Phase 4 mutation.
    asset = load_asset(db, org_id, asset_id)
    check_version(asset.version, payload.expected_version)
    if asset.state != "registered":
        raise AuthError(409, "asset_archived", "Archived assets cannot be edited.")
    changed = payload.model_dump(exclude={"expected_version"})
    if any(getattr(asset, key) != value for key, value in changed.items()):
        for key, value in changed.items():
            setattr(asset, key, value)
        asset.version += 1
        asset.updated_at = now()
        db.flush()
        audit(db, "asset.updated", actor_id, org_id, asset.id)
    return asset_detail(db, org_id, asset_id, now())


def archive_asset(
    db: Session, org_id: UUID, actor_id: UUID, asset_id: UUID, expected_version: int
) -> AssetOutput:
    asset = load_asset(db, org_id, asset_id)
    check_version(asset.version, expected_version)
    if asset.state != "registered":
        raise AuthError(409, "asset_archived", "Asset is already archived.")
    asset.state = "archived"
    asset.version += 1
    asset.archived_at = asset.updated_at = now()
    db.flush()
    audit(db, "asset.archived", actor_id, org_id, asset.id)
    return asset_output(asset, False, False)


def authorization_status(
    record: AssetAuthorization, asset: Asset, as_of: datetime
) -> AuthorizationStatus:
    if record.revoked_at is not None:
        return "revoked"
    if asset.state == "archived":
        return "archived"
    if record.asset_version != asset.version:
        return "superseded"
    if record.expires_at <= as_of:
        return "expired"
    if record.valid_from > as_of:
        return "scheduled"
    return "active"


def authorization_output(
    record: AssetAuthorization, asset: Asset, as_of: datetime
) -> AuthorizationOutput:
    return AuthorizationOutput.model_validate(
        {
            **{
                key: getattr(record, key)
                for key in AuthorizationOutput.model_fields
                if key != "status"
            },
            "status": authorization_status(record, asset, as_of),
        }
    )


def list_authorizations(
    db: Session, org_id: UUID, asset_id: UUID, as_of: datetime, limit: int, offset: int
) -> AuthorizationPage:
    asset = load_asset(db, org_id, asset_id)
    rows = db.scalars(
        select(AssetAuthorization)
        .where(
            AssetAuthorization.organization_id == org_id,
            AssetAuthorization.asset_id == asset_id,
        )
        .order_by(AssetAuthorization.created_at.desc(), AssetAuthorization.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return AuthorizationPage(
        items=[authorization_output(row, asset, as_of) for row in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def create_authorization(
    db: Session, org_id: UUID, actor_id: UUID, asset_id: UUID, payload: AuthorizationInput
) -> AuthorizationOutput:
    asset = load_asset(db, org_id, asset_id)
    check_version(asset.version, payload.expected_version)
    if asset.state != "registered":
        raise AuthError(409, "asset_archived", "Cannot authorize an archived asset.")
    if payload.scope != "inventory_review" and not (asset.hostname or asset.ip_address):
        raise AuthError(
            422,
            "target_required",
            "Record a specific hostname or IP before documenting this scope.",
        )
    current = now()
    valid_from = payload.valid_from or current
    # No retrospective permissions. Allow a scheduled future start, capped at a year.
    if (
        valid_from < current
        or payload.expires_at <= valid_from
        or payload.expires_at > current + timedelta(days=365)
    ):
        raise AuthError(
            422, "invalid_validity", "Choose a current or future start and expiry within 365 days."
        )
    record = AssetAuthorization(
        organization_id=org_id,
        asset_id=asset.id,
        asset_version=asset.version,
        asset_name=asset.name,
        target_hostname=asset.hostname,
        target_ip_address=asset.ip_address,
        scope=payload.scope,
        purpose=payload.purpose,
        evidence_reference=payload.evidence_reference,
        approved_by=actor_id,
        valid_from=valid_from,
        expires_at=payload.expires_at,
        version=1,
    )
    db.add(record)
    db.flush()
    audit(db, "asset.authorization_recorded", actor_id, org_id, asset.id)
    return authorization_output(record, asset, current)


def revoke_authorization(
    db: Session,
    org_id: UUID,
    actor_id: UUID,
    asset_id: UUID,
    authorization_id: UUID,
    payload: AuthorizationRevoke,
) -> AuthorizationOutput:
    asset = load_asset(db, org_id, asset_id)
    record = db.scalar(
        select(AssetAuthorization).where(
            AssetAuthorization.organization_id == org_id,
            AssetAuthorization.asset_id == asset.id,
            AssetAuthorization.id == authorization_id,
        )
    )
    if record is None:
        raise HTTPException(404, "Authorization not found")
    check_version(record.version, payload.expected_version)
    if record.revoked_at is not None:
        raise AuthError(409, "authorization_revoked", "Authorization is already revoked.")
    record.revoked_at = now()
    record.revoked_by = actor_id
    record.revocation_reason = payload.reason
    record.version += 1
    db.flush()
    audit(db, "asset.authorization_revoked", actor_id, org_id, asset.id)
    return authorization_output(record, asset, now())
