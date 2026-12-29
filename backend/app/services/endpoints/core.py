from datetime import timedelta
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session

from app.core.auth_errors import AuthError
from app.core.security import audit, new_token, now, token_hash
from app.db.tenant import set_agent_lookup, set_tenant
from app.models import Asset, AssetAuthorization, EndpointAgent, EnrollmentToken, Organization
from app.schemas.endpoints import (
    AgentCredential,
    EligibleApproval,
    EligiblePage,
    EndpointOutput,
    EndpointPage,
    EndpointRevoke,
    EndpointSummary,
    EnrollmentCreated,
    EnrollmentInput,
    EnrollmentIssue,
    EnrollmentOutput,
    EnrollmentPage,
    HeartbeatAck,
)

ENROLLMENT_TTL = timedelta(minutes=10)
CREDENTIAL_TTL = timedelta(days=30)
ONLINE_WINDOW = timedelta(seconds=120)


def denied():
    return HTTPException(401, "Invalid or inactive agent credential")


def conflict():
    return AuthError(409, "endpoint_conflict", "Record changed. Reload and try again.")


def scope_valid(as_of):
    return and_(
        Asset.state == "registered",
        Asset.version == AssetAuthorization.asset_version,
        AssetAuthorization.scope == "endpoint_telemetry",
        AssetAuthorization.revoked_at.is_(None),
        AssetAuthorization.valid_from <= as_of,
        AssetAuthorization.expires_at > as_of,
        AssetAuthorization.target_hostname.is_not_distinct_from(Asset.hostname),
        AssetAuthorization.target_ip_address.is_not_distinct_from(Asset.ip_address),
        (Asset.hostname.is_not(None) | Asset.ip_address.is_not(None)),
    )


def enrollment_valid(as_of):
    return and_(scope_valid(as_of), EnrollmentToken.asset_version == Asset.version)


def approval_join():
    return and_(
        AssetAuthorization.organization_id == Asset.organization_id,
        AssetAuthorization.asset_id == Asset.id,
    )


def enrollment_query(org_id, as_of):
    return (
        select(EnrollmentToken, Asset.name, enrollment_valid(as_of).label("authorized"))
        .join(
            Asset,
            and_(
                Asset.id == EnrollmentToken.asset_id,
                Asset.organization_id == EnrollmentToken.organization_id,
            ),
        )
        .join(
            AssetAuthorization,
            and_(approval_join(), AssetAuthorization.id == EnrollmentToken.authorization_id),
        )
        .where(EnrollmentToken.organization_id == org_id)
    )


def agent_query(org_id, as_of):
    return (
        select(
            EndpointAgent, EnrollmentToken, Asset.name, enrollment_valid(as_of).label("authorized")
        )
        .join(
            EnrollmentToken,
            and_(
                EnrollmentToken.id == EndpointAgent.enrollment_id,
                EnrollmentToken.organization_id == EndpointAgent.organization_id,
                EnrollmentToken.asset_id == EndpointAgent.asset_id,
            ),
        )
        .join(
            Asset,
            and_(
                Asset.id == EnrollmentToken.asset_id,
                Asset.organization_id == EnrollmentToken.organization_id,
            ),
        )
        .join(
            AssetAuthorization,
            and_(approval_join(), AssetAuthorization.id == EnrollmentToken.authorization_id),
        )
        .where(EndpointAgent.organization_id == org_id)
    )


def enrollment_status(record, authorized, as_of):
    if record.consumed_at:
        return "consumed"
    if record.revoked_at:
        return "revoked"
    if record.expires_at <= as_of:
        return "expired"
    return "pending" if authorized else "authorization_invalid"


def enrollment_output(record, asset_name, authorized, as_of):
    return EnrollmentOutput.model_validate(
        {
            **{
                k: getattr(record, k)
                for k in EnrollmentOutput.model_fields
                if k not in ("asset_name", "status")
            },
            "asset_name": asset_name,
            "status": enrollment_status(record, authorized, as_of),
        }
    )


def agent_status(record, authorized, as_of):
    if record.revoked_at:
        return "revoked"
    if not authorized:
        return "authorization_invalid"
    if record.credential_expires_at <= as_of:
        return "credential_expired"
    if not record.last_seen:
        return "never_seen"
    return "online" if record.last_seen >= as_of - ONLINE_WINDOW else "offline"


def agent_output(record, enrollment, asset_name, authorized, as_of):
    return EndpointOutput.model_validate(
        {
            **{
                k: getattr(record, k)
                for k in EndpointOutput.model_fields
                if k not in ("asset_name", "asset_version", "authorization_id", "status")
            },
            "asset_name": asset_name,
            "asset_version": enrollment.asset_version,
            "authorization_id": enrollment.authorization_id,
            "status": agent_status(record, authorized, as_of),
        }
    )


def list_eligible(db, org_id, as_of, search, limit, offset):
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
        .where(Asset.organization_id == org_id, scope_valid(as_of))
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


def list_enrollments(db, org_id, as_of, limit, offset):
    rows = db.execute(
        enrollment_query(org_id, as_of)
        .order_by(EnrollmentToken.issued_at.desc(), EnrollmentToken.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return EnrollmentPage(
        items=[enrollment_output(*r, as_of) for r in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def list_agents(db, org_id, as_of, search, limit, offset):
    query = agent_query(org_id, as_of)
    if search:
        query = query.where(Asset.name.icontains(search, autoescape=True))
    rows = db.execute(
        query.order_by(EndpointAgent.enrolled_at.desc(), EndpointAgent.id.desc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return EndpointPage(
        items=[agent_output(*r, as_of) for r in rows[:limit]],
        offset=offset,
        has_more=len(rows) > limit,
    )


def endpoint_summary(db, org_id, as_of):
    # A database aggregate, no unbounded pagination/hydration.
    query = (
        agent_query(org_id, as_of)
        .with_only_columns(
            case(
                (EndpointAgent.revoked_at.is_not(None), "revoked"),
                (~enrollment_valid(as_of), "authorization_invalid"),
                (EndpointAgent.credential_expires_at <= as_of, "credential_expired"),
                (EndpointAgent.last_seen.is_(None), "never_seen"),
                (EndpointAgent.last_seen >= as_of - ONLINE_WINDOW, "online"),
                else_="offline",
            ).label("status")
        )
        .subquery()
    )
    counts = dict(db.execute(select(query.c.status, func.count()).group_by(query.c.status)).all())
    pending = db.scalar(
        select(func.count()).select_from(
            enrollment_query(org_id, as_of)
            .where(
                EnrollmentToken.consumed_at.is_(None),
                EnrollmentToken.revoked_at.is_(None),
                EnrollmentToken.expires_at > as_of,
                enrollment_valid(as_of),
            )
            .subquery()
        )
    )
    return EndpointSummary(
        organization_id=org_id,
        generated_at=as_of,
        enrolled=sum(counts.values()),
        online=counts.get("online", 0),
        offline=counts.get("offline", 0),
        never_seen=counts.get("never_seen", 0),
        authorization_invalid=counts.get("authorization_invalid", 0),
        credential_expired=counts.get("credential_expired", 0),
        revoked=counts.get("revoked", 0),
        pending_enrollments=pending or 0,
    )


def issue(db: Session, org_id: UUID, actor_id: UUID, payload: EnrollmentIssue):
    current = now()
    row = db.execute(
        select(Asset, AssetAuthorization)
        .join(AssetAuthorization, approval_join())
        .where(
            Asset.organization_id == org_id,
            Asset.id == payload.asset_id,
            AssetAuthorization.id == payload.authorization_id,
        )
    ).one_or_none()
    if not row:
        raise HTTPException(404, "Asset or authorization not found")
    asset, approval = row
    if asset.version != payload.expected_version:
        raise conflict()
    authorized = db.scalar(
        select(scope_valid(current))
        .select_from(Asset)
        .join(AssetAuthorization, approval_join())
        .where(
            Asset.organization_id == org_id,
            Asset.id == asset.id,
            AssetAuthorization.id == approval.id,
        )
    )
    if not authorized:
        raise AuthError(
            409, "authorization_invalid", "Current endpoint telemetry authorization is required."
        )
    # One valid enrollment/agent for a given asset, even if operators pick different approvals.
    if (
        db.execute(
            enrollment_query(org_id, current)
            .where(
                EnrollmentToken.asset_id == asset.id,
                EnrollmentToken.consumed_at.is_(None),
                EnrollmentToken.revoked_at.is_(None),
                EnrollmentToken.expires_at > current,
                enrollment_valid(current),
            )
            .limit(1)
        ).first()
        or db.execute(
            agent_query(org_id, current)
            .where(
                EndpointAgent.asset_id == asset.id,
                EndpointAgent.revoked_at.is_(None),
                EndpointAgent.credential_expires_at > current,
                enrollment_valid(current),
            )
            .limit(1)
        ).first()
    ):
        raise AuthError(
            409,
            "endpoint_exists",
            "An active enrollment or agent already exists for this asset. Revoke it first.",
        )
    raw = "cse_" + new_token()
    record = EnrollmentToken(
        organization_id=org_id,
        asset_id=asset.id,
        authorization_id=approval.id,
        asset_version=asset.version,
        token_hash=token_hash(raw),
        issued_by=actor_id,
        issued_at=current,
        expires_at=min(current + ENROLLMENT_TTL, approval.expires_at),
        version=1,
    )
    db.add(record)
    db.flush()
    audit(db, "endpoint.enrollment_issued", actor_id, org_id, record.id)
    return EnrollmentCreated(
        **enrollment_output(record, asset.name, True, current).model_dump(), enrollment_token=raw
    )


def revoke_enrollment(db, org_id, actor_id, identifier, payload: EndpointRevoke):
    current = now()
    row = db.execute(
        enrollment_query(org_id, current).where(EnrollmentToken.id == identifier)
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "Enrollment not found")
    record, name, authorized = row
    if record.version != payload.expected_version or record.consumed_at or record.revoked_at:
        raise conflict()
    record.revoked_at = current
    record.revoked_by = actor_id
    record.revocation_reason = payload.reason
    record.version += 1
    db.flush()
    audit(db, "endpoint.enrollment_revoked", actor_id, org_id, record.id)
    return enrollment_output(record, name, authorized, current)


def revoke_agent(db, org_id, actor_id, identifier, payload: EndpointRevoke):
    current = now()
    row = db.execute(
        agent_query(org_id, current).where(EndpointAgent.id == identifier)
    ).one_or_none()
    if row is None:
        raise HTTPException(404, "Endpoint not found")
    record, enrollment, name, authorized = row
    if record.version != payload.expected_version or record.revoked_at:
        raise conflict()
    record.revoked_at = current
    record.revoked_by = actor_id
    record.revocation_reason = payload.reason
    record.version += 1
    db.flush()
    audit(db, "endpoint.agent_revoked", actor_id, org_id, record.id)
    return agent_output(record, enrollment, name, authorized, current)


def lock_organization(db, org_id):
    # Every operator mutation takes this same lock before checking permissions or scope.
    set_tenant(db, org_id)
    if (
        db.scalar(select(Organization.id).where(Organization.id == org_id).with_for_update())
        is None
    ):
        raise denied()


def enroll(db: Session, payload: EnrollmentInput):
    digest = token_hash(payload.enrollment_token.get_secret_value())
    set_agent_lookup(db, enrollment_hash=digest)
    initial = db.scalar(select(EnrollmentToken).where(EnrollmentToken.token_hash == digest))
    if initial is None:
        raise denied()
    lock_organization(db, initial.organization_id)
    current = now()
    row = db.execute(
        enrollment_query(initial.organization_id, current)
        .where(
            EnrollmentToken.id == initial.id,
            EnrollmentToken.token_hash == digest,
        )
        .execution_options(populate_existing=True)
    ).one_or_none()
    if not row:
        raise denied()
    record, _, authorized = row
    if enrollment_status(record, authorized, current) != "pending":
        raise denied()
    approval_expiry = db.scalar(
        select(AssetAuthorization.expires_at).where(
            AssetAuthorization.organization_id == record.organization_id,
            AssetAuthorization.asset_id == record.asset_id,
            AssetAuthorization.id == record.authorization_id,
        )
    )
    record.consumed_at = current
    record.version += 1
    db.flush()
    raw = "csa_" + new_token()
    credential_digest = token_hash(raw)
    set_agent_lookup(
        db, enrollment_hash=digest, agent_hash=credential_digest, enrollment_id=record.id
    )
    agent = EndpointAgent(
        organization_id=record.organization_id,
        asset_id=record.asset_id,
        enrollment_id=record.id,
        credential_hash=credential_digest,
        enrolled_at=current,
        credential_expires_at=min(current + CREDENTIAL_TTL, approval_expiry),
        agent_version=payload.agent_version,
        platform=payload.platform,
        last_sequence=0,
        version=1,
    )
    db.add(agent)
    db.flush()
    audit(db, "endpoint.agent_enrolled", None, agent.organization_id, agent.id)
    return AgentCredential(
        agent_id=agent.id, credential=raw, expires_at=agent.credential_expires_at
    )


def authenticate_agent(db: Session, credential: str):
    """Verify the exact current authorization and hold the org lock through the write."""
    digest = token_hash(credential)
    set_agent_lookup(db, agent_hash=digest)
    initial = db.scalar(select(EndpointAgent).where(EndpointAgent.credential_hash == digest))
    if initial is None:
        raise denied()
    lock_organization(db, initial.organization_id)
    set_agent_lookup(db, agent_hash=digest, enrollment_id=initial.enrollment_id)
    current = now()
    row = db.execute(
        agent_query(initial.organization_id, current)
        .where(
            EndpointAgent.id == initial.id,
            EndpointAgent.credential_hash == digest,
        )
        .execution_options(populate_existing=True)
    ).one_or_none()
    if not row:
        raise denied()
    record, enrollment, _, authorized = row
    if agent_status(record, authorized, current) not in ("online", "offline", "never_seen"):
        raise denied()
    return record, enrollment, current


def heartbeat(db: Session, credential: str, sequence: int):
    record, _, current = authenticate_agent(db, credential)
    if sequence <= record.last_sequence:
        raise AuthError(409, "heartbeat_replay", "Heartbeat sequence must increase.")
    record.last_seen = current
    record.last_sequence = sequence
    db.flush()
    return HeartbeatAck(agent_id=record.id, sequence=sequence, received_at=current)
