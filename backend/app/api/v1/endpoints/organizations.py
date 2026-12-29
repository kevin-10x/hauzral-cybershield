from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select

from app.api.dependencies import Actor, Config, Db, browser_mutation
from app.core.security import audit, new_token, now, token_hash
from app.db.tenant import set_tenant
from app.models import Invitation, Membership, Organization, User
from app.schemas.identity import (
    InvitationAcceptInput,
    InvitationCreated,
    InvitationInput,
    InvitationOutput,
    MemberOutput,
    OrganizationInput,
    OrganizationOutput,
    RoleInput,
)
from app.services.auth.throttle import throttle
from app.services.organizations.core import assignable, authorize, create_organization, org_output

router = APIRouter(prefix="/organizations", tags=["organizations"])
mutating = [Depends(browser_mutation)]


def invitation_output(inv: Invitation):
    return InvitationOutput(
        id=inv.id,
        email=inv.email,
        role=inv.role_name,
        expires_at=inv.expires_at,
        accepted_at=inv.accepted_at,
        revoked_at=inv.revoked_at,
    )


def member_output(member: Membership, user: User):
    return MemberOutput(
        user_id=user.id,
        full_name=user.full_name,
        email=user.email,
        role=member.role_name,
        created_at=member.created_at,
    )


@router.get("", response_model=list[OrganizationOutput])
def organizations(db: Db, actor: Actor):
    rows = db.execute(
        select(Organization, Membership)
        .join(Membership)
        .where(Membership.user_id == actor.user.id)
        .order_by(Organization.name, Organization.id)
    ).all()
    return [org_output(db, org, member) for org, member in rows]


@router.post("", response_model=OrganizationOutput, status_code=201, dependencies=mutating)
def create(payload: OrganizationInput, request: Request, db: Db, actor: Actor, settings: Config):
    throttle(request, db, settings, "create_org", str(actor.user.id), limit=10, seconds=3600)
    result = create_organization(db, actor.user, payload.name)
    db.commit()
    return result


@router.post("/invitations/accept", response_model=OrganizationOutput, dependencies=mutating)
def accept(
    payload: InvitationAcceptInput, request: Request, db: Db, actor: Actor, settings: Config
):
    throttle(request, db, settings, "accept_invite", str(actor.user.id), limit=20)
    hashed = token_hash(payload.token.get_secret_value())
    invitation = db.scalar(
        select(Invitation).where(
            Invitation.token_hash == hashed, Invitation.email == actor.user.email
        )
    )
    if invitation is None:
        raise HTTPException(404, "Invitation not found")
    set_tenant(db, invitation.organization_id)
    org = db.scalar(
        select(Organization).where(Organization.id == invitation.organization_id).with_for_update()
    )
    invitation = db.scalar(
        select(Invitation)
        .where(Invitation.id == invitation.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        invitation is None
        or invitation.email != actor.user.email
        or org is None
        or invitation.revoked_at
        or invitation.accepted_at
        or invitation.expires_at <= now()
    ):
        raise HTTPException(404, "Invitation not found")
    # A revoked/demoted inviter may not confer stale authority.
    inviter = db.get(Membership, (org.id, invitation.invited_by))
    if inviter is None or inviter.role_name not in {"owner", "admin"}:
        raise HTTPException(404, "Invitation not found")
    assignable(inviter.role_name, invitation.role_name)
    member = db.get(Membership, (org.id, actor.user.id))
    if member is not None:
        raise HTTPException(409, "Already a member")
    member = Membership(
        organization_id=org.id, user_id=actor.user.id, role_name=invitation.role_name
    )
    db.add(member)
    invitation.accepted_at = now()
    db.flush()
    audit(db, "membership.joined", actor.user.id, org.id, actor.user.id)
    result = org_output(db, org, member)
    db.commit()
    return result


@router.get("/{organization_id}", response_model=OrganizationOutput)
def detail(organization_id: UUID, db: Db, actor: Actor):
    org, member = authorize(db, actor.user, organization_id, "org:read")
    return org_output(db, org, member)


@router.patch("/{organization_id}", response_model=OrganizationOutput, dependencies=mutating)
def rename(organization_id: UUID, payload: OrganizationInput, db: Db, actor: Actor):
    org, member = authorize(db, actor.user, organization_id, "org:update", lock=True)
    org.name = payload.name
    audit(db, "organization.renamed", actor.user.id, org.id)
    result = org_output(db, org, member)
    db.commit()
    return result


@router.get("/{organization_id}/members", response_model=list[MemberOutput])
def members(organization_id: UUID, db: Db, actor: Actor):
    authorize(db, actor.user, organization_id, "members:read")
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == organization_id)
        .order_by(User.full_name, User.id)
    ).all()
    return [member_output(member, user) for member, user in rows]


@router.patch(
    "/{organization_id}/members/{user_id}", response_model=MemberOutput, dependencies=mutating
)
def change_role(organization_id: UUID, user_id: UUID, payload: RoleInput, db: Db, actor: Actor):
    org, member = authorize(db, actor.user, organization_id, "members:manage", lock=True)
    target = db.get(Membership, (organization_id, user_id))
    if target is None:
        raise HTTPException(404, "Member not found")
    assignable(member.role_name, payload.role, target.role_name)
    target.role_name = payload.role
    user = db.get(User, user_id)
    audit(db, "membership.role_changed", actor.user.id, org.id, user_id)
    result = member_output(target, user)
    db.commit()
    return result


@router.delete("/{organization_id}/members/{user_id}", status_code=204, dependencies=mutating)
def remove(organization_id: UUID, user_id: UUID, db: Db, actor: Actor):
    org, member = authorize(db, actor.user, organization_id, "members:manage", lock=True)
    target = db.get(Membership, (organization_id, user_id))
    if target is None:
        raise HTTPException(404, "Member not found")
    assignable(member.role_name, "viewer", target.role_name)
    db.delete(target)
    audit(db, "membership.removed", actor.user.id, org.id, user_id)
    db.commit()


@router.get("/{organization_id}/invitations", response_model=list[InvitationOutput])
def invitations(organization_id: UUID, db: Db, actor: Actor):
    authorize(db, actor.user, organization_id, "members:invite")
    result = db.scalars(
        select(Invitation)
        .where(Invitation.organization_id == organization_id)
        .order_by(Invitation.created_at.desc())
        .limit(100)
    )
    return [invitation_output(inv) for inv in result]


@router.post(
    "/{organization_id}/invitations",
    response_model=InvitationCreated,
    status_code=201,
    dependencies=mutating,
)
def invite(
    organization_id: UUID,
    payload: InvitationInput,
    request: Request,
    db: Db,
    actor: Actor,
    settings: Config,
):
    org, member = authorize(db, actor.user, organization_id, "members:invite", lock=True)
    assignable(member.role_name, payload.role)
    throttle(request, db, settings, "invite", str(actor.user.id), limit=30, seconds=3600)
    email = str(payload.email).casefold()
    token = new_token()
    # One open invitation per org/email; replace previous grants under org lock.
    for previous in db.scalars(
        select(Invitation).where(
            Invitation.organization_id == org.id,
            Invitation.email == email,
            Invitation.revoked_at.is_(None),
            Invitation.accepted_at.is_(None),
        )
    ):
        previous.revoked_at = now()
    invitation = Invitation(
        organization_id=org.id,
        email=email,
        role_name=payload.role,
        token_hash=token_hash(token),
        invited_by=actor.user.id,
        expires_at=now() + timedelta(days=2),
    )
    db.add(invitation)
    db.flush()
    audit(db, "invitation.created", actor.user.id, org.id, invitation.id)
    result = InvitationCreated(**invitation_output(invitation).model_dump(), token=token)
    db.commit()
    return result


@router.delete(
    "/{organization_id}/invitations/{invitation_id}", status_code=204, dependencies=mutating
)
def revoke(organization_id: UUID, invitation_id: UUID, db: Db, actor: Actor):
    org, member = authorize(db, actor.user, organization_id, "members:invite", lock=True)
    invitation = db.scalar(
        select(Invitation).where(
            Invitation.id == invitation_id, Invitation.organization_id == org.id
        )
    )
    if invitation is None:
        raise HTTPException(404, "Invitation not found")
    assignable(member.role_name, invitation.role_name)
    if not invitation.accepted_at and not invitation.revoked_at:
        invitation.revoked_at = now()
        audit(db, "invitation.revoked", actor.user.id, org.id, invitation.id)
        db.commit()
