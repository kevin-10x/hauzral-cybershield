from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.dependencies import Actor, Db, browser_mutation
from app.core.security import now
from app.schemas.assets import (
    AssetCategory,
    AssetInput,
    AssetOutput,
    AssetPage,
    AssetUpdate,
    AuthorizationInput,
    AuthorizationOutput,
    AuthorizationPage,
    AuthorizationRevoke,
    InventorySummary,
    VersionInput,
)
from app.services.assets import core
from app.services.organizations.core import authorize

router = APIRouter(prefix="/organizations/{organization_id}/assets", tags=["asset-inventory"])
mutating = [Depends(browser_mutation)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=10000)]


@router.get("", response_model=AssetPage)
def list_assets(
    organization_id: UUID,
    actor: Actor,
    db: Db,
    search: Annotated[str | None, Query(max_length=120)] = None,
    state: Literal["registered", "archived", "all"] = "registered",
    category: AssetCategory | None = None,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "inventory:read")
    return core.list_assets(
        db,
        organization_id,
        now(),
        search=search,
        state=state,
        category=category,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=InventorySummary)
def summary(organization_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "inventory:read")
    return core.inventory_summary(db, organization_id, now())


@router.post("", response_model=AssetOutput, status_code=201, dependencies=mutating)
def create(organization_id: UUID, payload: AssetInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "inventory:manage", lock=True)
    result = core.create_asset(db, organization_id, actor.user.id, payload)
    db.commit()
    return result


@router.get("/{asset_id}", response_model=AssetOutput)
def detail(organization_id: UUID, asset_id: UUID, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "inventory:read")
    return core.asset_detail(db, organization_id, asset_id, now())


@router.patch("/{asset_id}", response_model=AssetOutput, dependencies=mutating)
def update(organization_id: UUID, asset_id: UUID, payload: AssetUpdate, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "inventory:manage", lock=True)
    result = core.update_asset(db, organization_id, actor.user.id, asset_id, payload)
    db.commit()
    return result


@router.post("/{asset_id}/archive", response_model=AssetOutput, dependencies=mutating)
def archive(organization_id: UUID, asset_id: UUID, payload: VersionInput, actor: Actor, db: Db):
    authorize(db, actor.user, organization_id, "inventory:manage", lock=True)
    result = core.archive_asset(
        db, organization_id, actor.user.id, asset_id, payload.expected_version
    )
    db.commit()
    return result


@router.get("/{asset_id}/authorizations", response_model=AuthorizationPage)
def authorizations(
    organization_id: UUID,
    asset_id: UUID,
    actor: Actor,
    db: Db,
    limit: Limit = 25,
    offset: Offset = 0,
):
    authorize(db, actor.user, organization_id, "inventory:read")
    return core.list_authorizations(db, organization_id, asset_id, now(), limit, offset)


@router.post(
    "/{asset_id}/authorizations",
    response_model=AuthorizationOutput,
    status_code=201,
    dependencies=mutating,
)
def record_authorization(
    organization_id: UUID, asset_id: UUID, payload: AuthorizationInput, actor: Actor, db: Db
):
    authorize(db, actor.user, organization_id, "authorizations:manage", lock=True)
    result = core.create_authorization(db, organization_id, actor.user.id, asset_id, payload)
    db.commit()
    return result


@router.post(
    "/{asset_id}/authorizations/{authorization_id}/revoke",
    response_model=AuthorizationOutput,
    dependencies=mutating,
)
def revoke(
    organization_id: UUID,
    asset_id: UUID,
    authorization_id: UUID,
    payload: AuthorizationRevoke,
    actor: Actor,
    db: Db,
):
    authorize(db, actor.user, organization_id, "authorizations:manage", lock=True)
    result = core.revoke_authorization(
        db, organization_id, actor.user.id, asset_id, authorization_id, payload
    )
    db.commit()
    return result
