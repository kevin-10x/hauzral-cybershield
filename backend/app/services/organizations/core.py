import re
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.identity_policy import ASSIGNABLE
from app.core.security import audit
from app.db.tenant import set_tenant
from app.models import Membership, Organization, RolePermission, User
from app.schemas.identity import OrganizationOutput


def permissions(db: Session, role: str) -> list[str]:
    return list(
        db.scalars(
            select(RolePermission.permission_code)
            .where(RolePermission.role_name == role)
            .order_by(RolePermission.permission_code)
        )
    )


def org_output(db: Session, org: Organization, member: Membership) -> OrganizationOutput:
    return OrganizationOutput(
        id=org.id,
        name=org.name,
        slug=org.slug,
        role=member.role_name,
        permissions=permissions(db, member.role_name),
        created_at=org.created_at,
    )


def create_organization(db: Session, user: User, name: str) -> OrganizationOutput:
    org_id = uuid4()
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:80] or "workspace"
    set_tenant(db, org_id)
    org = Organization(id=org_id, name=name, slug=f"{slug}-{org_id.hex[:12]}")
    db.add(org)
    db.flush()
    member = Membership(organization_id=org_id, user_id=user.id, role_name="owner")
    db.add(member)
    db.flush()
    audit(db, "organization.created", user.id, org.id)
    return org_output(db, org, member)


def authorize(
    db: Session, user: User, organization_id: UUID, permission: str, *, lock: bool = False
) -> tuple[Organization, Membership]:
    # Verify membership while tenant is unset, then scope the transaction.
    member = db.scalar(
        select(Membership).where(
            Membership.organization_id == organization_id,
            Membership.user_id == user.id,
        )
    )
    if member is None:
        raise HTTPException(404, "Organization not found")
    set_tenant(db, organization_id)
    query = select(Organization).where(Organization.id == organization_id)
    if lock:
        query = query.with_for_update()
    org = db.scalar(query)
    if org is None:
        raise HTTPException(404, "Organization not found")
    # After acquiring the org lock, re-read actor membership to avoid stale role changes.
    if lock:
        member = db.scalar(
            select(Membership)
            .where(
                Membership.organization_id == organization_id,
                Membership.user_id == user.id,
            )
            .execution_options(populate_existing=True)
        )
        if member is None:
            raise HTTPException(404, "Organization not found")
    if permission not in permissions(db, member.role_name):
        raise HTTPException(403, "Permission denied")
    return org, member


def assignable(actor_role: str, target_role: str, current_role: str | None = None):
    if target_role not in ASSIGNABLE or current_role == "owner":
        raise HTTPException(403, "Role cannot be assigned")
    if actor_role == "admin" and (target_role == "admin" or current_role == "admin"):
        raise HTTPException(403, "Only the owner can manage administrators")
