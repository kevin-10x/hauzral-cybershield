import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.tenant import set_identity, set_tenant
from app.schemas.assets import (
    AssetInput,
    AssetOutput,
    AuthorizationInput,
    AuthorizationOutput,
    InventorySummary,
)
from tests.test_identity import call, invitation, orgs, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE, reason="Dedicated restricted runtime DB required")
BASE = {
    "name": "Office workstation",
    "category": "workstation",
    "environment": "production",
    "owner_reference": "IT team",
    "hostname": "WS-01.Example.Test.",
    "ip_address": "192.0.2.10",
}


def approver_payload(**kwargs):
    return {
        "scope": "endpoint_telemetry",
        "purpose": "Approved endpoint health inventory",
        "evidence_reference": "IT-2026-001",
        "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        "expected_version": 1,
        "attested": True,
        **kwargs,
    }


def org_path(client, res):
    return f"/organizations/{orgs(client, res['access_token'])[0]['id']}"


def setup(client):
    account, email = register(client, "Owner", "Inventory test")
    return account, email, org_path(client, account) + "/assets"


def create(client, path, token, **changes):
    resp = call(client, "POST", path, token, json={**BASE, **changes})
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("hostname", "https://example.test/path"),
        ("hostname", "*.example.test"),
        ("hostname", "host.test:443"),
        ("hostname", "-invalid.test"),
        ("hostname", "192.0.2.10"),
        ("ip_address", "192.0.2.0/24"),
        ("ip_address", "fe80::1%eth0"),
        ("ip_address", "224.0.0.1"),
        ("ip_address", "::"),
        ("name", "invalid\nline"),
        ("category", "unknown"),
    ],
)
def test_asset_input_rejects_non_single_targets(field, invalid):
    with pytest.raises(ValidationError):
        AssetInput(**{**BASE, field: invalid})


def test_asset_and_authorization_output_timestamps_are_canonical_utc():
    original = datetime(2026, 12, 30, 11, 9, 26, 391042, tzinfo=timezone(timedelta(hours=3)))
    canonical = original.astimezone(UTC)
    # The timestamp is equivalent whether returned from an EAT DB or created in UTC.
    asset = dict(
        id=uuid4(),
        organization_id=uuid4(),
        created_by=uuid4(),
        name="Fictional test asset",
        category="application",
        environment="test",
        owner_reference="Lab",
        hostname=None,
        ip_address=None,
        state="registered",
        version=1,
        created_at=original,
        updated_at=original,
        archived_at=None,
        authorization_status="none",
    )
    response = AssetOutput.model_validate(asset).model_dump(mode="json")
    assert response["created_at"] == response["updated_at"] == "2026-12-30T08:09:26.391042Z"
    assert response["archived_at"] is None
    assert (
        AssetOutput.model_validate(
            dict(asset, created_at=canonical, updated_at=canonical)
        ).model_dump(mode="json")
        == response
    )
    archived = AssetOutput.model_validate(dict(asset, archived_at=original)).model_dump(mode="json")
    assert archived["archived_at"] == response["updated_at"]
    summary = InventorySummary(
        organization_id=asset["organization_id"],
        generated_at=original,
        registered=1,
        documented=0,
        archived=0,
    ).model_dump(mode="json")
    assert summary["generated_at"] == response["updated_at"]
    approval = AuthorizationOutput(
        id=uuid4(),
        organization_id=asset["organization_id"],
        asset_id=asset["id"],
        asset_version=1,
        asset_name=asset["name"],
        target_hostname=None,
        target_ip_address=None,
        scope="inventory_review",
        purpose="Synthetic lab",
        evidence_reference="LAB-UTC",
        approved_by=asset["created_by"],
        valid_from=original,
        expires_at=original,
        created_at=original,
        version=1,
        revoked_at=original,
        revoked_by=None,
        revocation_reason=None,
        status="revoked",
    ).model_dump(mode="json")
    assert all(
        approval[field] == response["updated_at"]
        for field in ("valid_from", "expires_at", "created_at", "revoked_at")
    )


def test_normalized_address_and_hostname():
    asset = AssetInput(**{**BASE, "ip_address": "2001:0DB8:0:0::0001"})
    assert asset.hostname == "ws-01.example.test"
    assert asset.ip_address == "2001:db8::1"


@pytest.mark.parametrize(
    "bad",
    [
        {"attested": False},
        {"attested": "true"},
        {"evidence_reference": "https://example.test/evidence"},
        {"expires_at": "2026-12-28T10:00:00"},
    ],
)
def test_authorization_validation(bad):
    with pytest.raises(ValidationError):
        AuthorizationInput(**approver_payload(**bad))


@requires_db
def test_inventory_crud_search_and_dashboard(identity):
    client, _ = identity
    account, _, path = setup(client)
    token = account["access_token"]
    a = create(client, path, token)
    b = create(client, path, token, name="Database server", category="server")
    assert a["version"] == 1 and a["authorization_status"] == "none"
    assert a["monitoring_status"] == "not_connected"
    assert a["hostname"] == "ws-01.example.test"
    assert call(client, "GET", f"{path}/{a['id']}", token).json() == a
    first = call(client, "GET", path + "?limit=1", token).json()
    second = call(client, "GET", path + "?limit=1&offset=1", token).json()
    assert first["has_more"] and not second["has_more"]
    assert first["items"][0]["id"] != second["items"][0]["id"]
    assert (
        call(client, "GET", path + "?search=DATABASE&category=server", token).json()["items"][0][
            "id"
        ]
        == b["id"]
    )
    assert call(client, "GET", path + "?search=%25", token).json()["items"] == []
    assert call(client, "GET", path + "?limit=101", token).status_code == 422
    payload = {**BASE, "name": "Renamed workstation", "expected_version": 1}
    edited = call(client, "PATCH", f"{path}/{a['id']}", token, json=payload)
    assert edited.status_code == 200 and edited.json()["version"] == 2
    assert call(client, "PATCH", f"{path}/{a['id']}", token, json=payload).status_code == 409
    arch = call(client, "POST", f"{path}/{a['id']}/archive", token, json={"expected_version": 2})
    assert arch.status_code == 200 and arch.json()["state"] == "archived"
    assert (
        call(
            client, "PATCH", f"{path}/{a['id']}", token, json={**payload, "expected_version": 3}
        ).status_code
        == 409
    )
    assert len(call(client, "GET", path + "?state=archived", token).json()["items"]) == 1
    stats = call(client, "GET", path + "/summary", token).json()
    assert stats["registered"] == 1 and stats["archived"] == 1 and stats["documented"] == 0
    dashboard = call(
        client, "GET", path.removesuffix("/assets") + "/dashboard/summary", token
    ).json()
    assert dashboard["telemetry"]["assets"] == {"status": "inventory_only", "count": 1}
    assert dashboard["telemetry"]["threats"] == {"status": "synthetic_alerts", "count": 0}


@requires_db
def test_authorization_lifecycle_and_revision_binding(identity):
    client, _ = identity
    account, _, path = setup(client)
    token = account["access_token"]
    asset = create(client, path, token)
    detail = f"{path}/{asset['id']}"
    auths = detail + "/authorizations"
    data = approver_payload()
    result = call(client, "POST", auths, token, json=data)
    assert result.status_code == 201, result.text
    record = result.json()
    assert record["status"] == "active" and record["target_hostname"] == asset["hostname"]
    assert record["target_ip_address"] == asset["ip_address"]
    assert record["approved_by"] == account["user"]["id"]
    assert call(client, "GET", detail, token).json()["authorization_status"] == "documented"
    assert call(client, "GET", path + "/summary", token).json()["documented"] == 1
    # A no-op update preserves the exact revision; a meaningful edit supersedes it.
    same = call(client, "PATCH", detail, token, json={**BASE, "expected_version": 1})
    assert same.status_code == 200 and same.json()["version"] == 1
    change = call(
        client,
        "PATCH",
        detail,
        token,
        json={**BASE, "hostname": "new.example.test", "expected_version": 1},
    )
    assert change.status_code == 200 and change.json()["authorization_status"] == "none"
    history = call(client, "GET", auths, token).json()["items"]
    assert (
        history[0]["status"] == "superseded"
        and history[0]["target_hostname"] == "ws-01.example.test"
    )
    assert call(client, "POST", auths, token, json=data).status_code == 409
    next_record = call(client, "POST", auths, token, json=approver_payload(expected_version=2))
    assert next_record.status_code == 201
    approval_id = next_record.json()["id"]
    revoke_path = auths + "/" + approval_id + "/revoke"
    revoked = call(
        client,
        "POST",
        revoke_path,
        token,
        json={"reason": "Permission withdrawn", "expected_version": 1},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["status"] == "revoked" and revoked.json()["version"] == 2
    assert (
        call(
            client,
            "POST",
            revoke_path,
            token,
            json={"reason": "Repeat withdrawal", "expected_version": 1},
        ).status_code
        == 409
    )
    assert call(client, "GET", path + "/summary", token).json()["documented"] == 0
    assert call(client, "GET", auths + "?limit=1", token).json()["has_more"] is True
    fresh = call(client, "POST", auths, token, json=approver_payload(expected_version=2))
    assert fresh.status_code == 201
    assert (
        call(client, "POST", detail + "/archive", token, json={"expected_version": 2}).status_code
        == 200
    )
    assert call(client, "GET", auths, token).json()["items"][0]["status"] == "archived"
    assert (
        call(client, "POST", auths, token, json=approver_payload(expected_version=3)).status_code
        == 409
    )


@requires_db
def test_validity_and_scope_limits(identity, monkeypatch):
    client, _ = identity
    account, _, path = setup(client)
    token = account["access_token"]
    asset = create(client, path, token, hostname=None, ip_address=None)
    detail = f"{path}/{asset['id']}"
    auths = detail + "/authorizations"
    assert call(client, "POST", auths, token, json=approver_payload()).status_code == 422
    current = datetime.now(UTC)
    for payload in [
        approver_payload(
            scope="inventory_review", expires_at=(current - timedelta(seconds=1)).isoformat()
        ),
        approver_payload(
            scope="inventory_review", expires_at=(current + timedelta(days=366)).isoformat()
        ),
        approver_payload(
            scope="inventory_review", valid_from=(current - timedelta(days=1)).isoformat()
        ),
    ]:
        assert call(client, "POST", auths, token, json=payload).status_code == 422
    result = call(
        client,
        "POST",
        auths,
        token,
        json=approver_payload(
            scope="inventory_review",
            valid_from=(current + timedelta(days=1)).isoformat(),
            expires_at=(current + timedelta(days=2)).isoformat(),
        ),
    )
    assert result.status_code == 201 and result.json()["status"] == "scheduled"
    assert call(client, "GET", detail, token).json()["authorization_status"] == "scheduled"
    from app.api.v1.endpoints import assets

    monkeypatch.setattr(assets, "now", lambda: current + timedelta(days=1, hours=1))
    assert call(client, "GET", detail, token).json()["authorization_status"] == "documented"
    monkeypatch.setattr(assets, "now", lambda: current + timedelta(days=3))
    assert call(client, "GET", auths, token).json()["items"][0]["status"] == "expired"
    assert call(client, "GET", path + "/summary", token).json()["documented"] == 0


@requires_db
def test_permissions_and_foreign_tenant_denied(identity):
    client, _ = identity
    a, _, path = setup(client)
    t = a["access_token"]
    org_id = orgs(client, t)[0]["id"]
    asset = create(client, path, t)
    detail = path + "/" + asset["id"]
    approval = call(client, "POST", detail + "/authorizations", t, json=approver_payload()).json()
    other, _, other_path = setup(client)
    ot = other["access_token"]
    for suffix in ("", "/summary", "/" + asset["id"], "/" + asset["id"] + "/authorizations"):
        assert call(client, "GET", path + suffix, ot).status_code == 404
        assert call(client, "GET", path + suffix).status_code == 401
    assert call(client, "GET", other_path + "/" + asset["id"], ot).status_code == 404
    assert (
        call(
            client,
            "POST",
            other_path + "/" + asset["id"] + "/authorizations",
            ot,
            json=approver_payload(),
        ).status_code
        == 404
    )
    assert (
        call(
            client,
            "POST",
            detail + "/authorizations/" + approval["id"] + "/revoke",
            ot,
            json={"expected_version": 1, "reason": "Not authorized"},
        ).status_code
        == 404
    )
    for role in ("viewer", "analyst", "auditor", "admin"):
        acc, email = register(client, role)
        rt = acc["access_token"]
        inv = invitation(client, t, org_id, email, role)
        assert (
            call(
                client,
                "POST",
                "/organizations/invitations/accept",
                rt,
                json={"token": inv["token"]},
            ).status_code
            == 200
        )
        read_status = 403 if role == "viewer" else 200
        assert call(client, "GET", path, rt).status_code == read_status
        assert call(client, "GET", detail + "/authorizations", rt).status_code == read_status
        if role != "admin":
            assert call(client, "POST", path, rt, json=BASE).status_code == 403
            assert (
                call(client, "PATCH", detail, rt, json={**BASE, "expected_version": 1}).status_code
                == 403
            )
            assert (
                call(
                    client, "POST", detail + "/archive", rt, json={"expected_version": 1}
                ).status_code
                == 403
            )
            assert (
                call(
                    client, "POST", detail + "/authorizations", rt, json=approver_payload()
                ).status_code
                == 403
            )
        else:
            assert call(client, "POST", path, rt, json=BASE).status_code == 201
        if role == "viewer":
            telemetry = call(
                client, "GET", path.removesuffix("/assets") + "/dashboard/summary", rt
            ).json()["telemetry"]
            assert telemetry["assets"] == {"status": "restricted", "count": None}


@requires_db
def test_runtime_rls_immutable_approval_and_composite_fk(identity):
    client, _ = identity
    a, email, path = setup(client)
    t = a["access_token"]
    a_org = orgs(client, t)[0]["id"]
    b, _, b_path = setup(client)
    bt = b["access_token"]
    b_org = orgs(client, bt)[0]["id"]
    first = create(client, path, t)
    foreign = create(client, b_path, bt)
    record = call(
        client, "POST", path + "/" + first["id"] + "/authorizations", t, json=approver_payload()
    )
    assert record.status_code == 201
    engine = create_engine(DATABASE, hide_parameters=True)

    def scope(db):
        set_identity(db, UUID(a["user"]["id"]), email)
        set_tenant(db, UUID(a_org))

    try:
        with Session(engine) as db:
            assert db.scalar(text("SELECT count(*) FROM assets")) == 0
            assert db.scalar(text("SELECT count(*) FROM asset_authorizations")) == 0
            scope(db)
            assert db.scalars(text("SELECT id FROM assets")).all() == [UUID(first["id"])]
            assert db.scalar(text("SELECT count(*) FROM asset_authorizations")) == 1
            assert (
                db.execute(
                    text("UPDATE assets SET name='No access' WHERE id=:id"), {"id": foreign["id"]}
                ).rowcount
                == 0
            )
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE asset_authorizations SET purpose='Rewritten'"))
            db.rollback()
            scope(db)
            with pytest.raises(DBAPIError):
                db.execute(text("DELETE FROM assets"))
            db.rollback()
            scope(db)
            with pytest.raises(DBAPIError):
                db.execute(
                    text("""
                    INSERT INTO asset_authorizations(
                        id,organization_id,asset_id,asset_version,asset_name,
                        scope,purpose,evidence_reference,approved_by,valid_from,expires_at)
                    VALUES (:id,:org,:asset,1,'Other','inventory_review','Wrong tenant','REF-1',
                        :actor,now(),now()+interval '1 day')
                """),
                    {"id": uuid4(), "org": a_org, "asset": foreign["id"], "actor": a["user"]["id"]},
                )
            db.rollback()
            scope(db)
            with pytest.raises(DBAPIError):
                db.execute(
                    text("""
                    INSERT INTO assets(id,organization_id,name,category,environment,
                        owner_reference,created_by)
                    VALUES (:id,:org,'Other','server','test','Team',:actor)
                """),
                    {"id": uuid4(), "org": b_org, "actor": a["user"]["id"]},
                )
    finally:
        engine.dispose()


@requires_db
def test_concurrent_asset_updates_one_wins(identity):
    client, _ = identity
    a, _, path = setup(client)
    t = a["access_token"]
    asset = create(client, path, t)
    detail = path + "/" + asset["id"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [
            pool.submit(
                call, client, "PATCH", detail, t, json={**BASE, "name": name, "expected_version": 1}
            )
            for name in ("First update", "Second update")
        ]
        statuses = sorted(r.result().status_code for r in requests)
    assert statuses == [200, 409]
