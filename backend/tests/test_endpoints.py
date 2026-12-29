import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.security import token_hash
from app.db.tenant import set_agent_lookup, set_identity, set_tenant
from app.schemas.endpoints import EnrollmentInput, HeartbeatInput
from tests.test_assets import BASE, approver_payload, create, setup
from tests.test_identity import call, invitation, orgs, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE, reason="Dedicated restricted runtime DB required")
TOKEN = "cse_" + "A" * 43


def prepare(client, **approval_changes):
    owner, email, assets = setup(client)
    t = owner["access_token"]
    asset = create(client, assets, t)
    result = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        t,
        json=approver_payload(**approval_changes),
    )
    assert result.status_code == 201, result.text
    return owner, email, assets, asset, result.json(), assets.removesuffix("/assets") + "/endpoints"


def issue_payload(asset, approval):
    return {
        "asset_id": asset["id"],
        "authorization_id": approval["id"],
        "expected_version": asset["version"],
        "consent_confirmed": True,
    }


def issue(client, path, token, asset, approval):
    response = call(
        client, "POST", path + "/enrollments", token, json=issue_payload(asset, approval)
    )
    assert response.status_code == 201, response.text
    return response.json()


def machine_enroll(client, token, **changes):
    return call(
        client,
        "POST",
        "/agents/enroll",
        json={
            "enrollment_token": token,
            "platform": "linux",
            "agent_version": "0.5.0",
            "consent": True,
            **changes,
        },
    )


def beat(client, credential, sequence):
    return call(
        client,
        "POST",
        "/agents/heartbeat",
        headers={"Authorization": "Agent " + credential},
        json={"sequence": sequence},
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"enrollment_token": "wrong"},
        {"consent": False},
        {"consent": "true"},
        {"platform": "unknown"},
        {"agent_version": "shell command"},
        {"hostname": "host.example.test"},
        {"organization_id": "x"},
    ],
)
def test_agent_enrollment_schema(changes):
    with pytest.raises(ValidationError):
        EnrollmentInput(
            **{
                "enrollment_token": TOKEN,
                "platform": "linux",
                "agent_version": "0.5.0",
                "consent": True,
                **changes,
            }
        )


@pytest.mark.parametrize("value", [0, -1, True, "1", 2**63])
def test_heartbeat_schema(value):
    with pytest.raises(ValidationError):
        HeartbeatInput(sequence=value)


@requires_db
def test_end_to_end_token_heartbeat_revoke_and_dashboard(identity):
    client, _ = identity
    owner, _, _, asset, approval, path = prepare(client)
    t = owner["access_token"]
    eligible = call(client, "GET", path + "/eligible", t)
    assert (
        eligible.status_code == 200
        and eligible.json()["items"][0]["authorization_id"] == approval["id"]
    )
    token = issue(client, path, t, asset, approval)
    assert token["status"] == "pending" and token["enrollment_token"].startswith("cse_")
    assert (
        call(
            client, "POST", path + "/enrollments", t, json=issue_payload(asset, approval)
        ).status_code
        == 409
    )
    history = call(client, "GET", path + "/enrollments", t).json()["items"][0]
    assert "enrollment_token" not in history and "token_hash" not in history
    assert call(client, "GET", path + "/summary", t).json()["pending_enrollments"] == 1
    resp = machine_enroll(client, token["enrollment_token"])
    assert resp.status_code == 201, resp.text
    credential = resp.json()
    assert credential["credential"].startswith("csa_") and len(credential["credential"]) == 47
    assert machine_enroll(client, token["enrollment_token"]).status_code == 401
    page = call(client, "GET", path, t).json()["items"]
    assert page[0]["status"] == "never_seen" and page[0]["last_seen"] is None
    assert "credential_hash" not in page[0] and "credential" not in page[0]
    assert call(client, "GET", path + "/enrollments", t).json()["items"][0]["status"] == "consumed"
    assert call(client, "GET", path, credential["credential"]).status_code == 401
    assert beat(client, t, 1).status_code == 401
    result = beat(client, credential["credential"], 1)
    assert result.status_code == 200, result.text
    assert result.json()["sequence"] == 1 and result.json()["agent_id"] == credential["agent_id"]
    assert beat(client, credential["credential"], 1).status_code == 409
    assert beat(client, credential["credential"], 2).status_code == 200
    summary = call(client, "GET", path + "/summary", t).json()
    assert (
        summary["online"] == 1 and summary["pending_enrollments"] == 0 and summary["enrolled"] == 1
    )
    dboard = call(client, "GET", path.removesuffix("/endpoints") + "/dashboard/summary", t).json()
    assert dboard["telemetry"]["endpoints"] == {"status": "heartbeat_only", "count": 1}
    assert (
        call(
            client, "POST", path + "/enrollments", t, json=issue_payload(asset, approval)
        ).status_code
        == 409
    )
    rev = call(
        client,
        "POST",
        path + "/" + credential["agent_id"] + "/revoke",
        t,
        json={"expected_version": 1, "reason": "End of lab test"},
    )
    assert rev.status_code == 200, rev.text
    assert rev.json()["status"] == "revoked"
    assert beat(client, credential["credential"], 3).status_code == 401
    assert call(client, "GET", path + "/summary", t).json()["online"] == 0
    assert issue(client, path, t, asset, approval)["status"] == "pending"


@requires_db
def test_token_expiry_revoke_and_one_time_concurrency(identity, monkeypatch):
    client, _ = identity
    owner, _, _, asset, approval, path = prepare(client)
    t = owner["access_token"]
    token = issue(client, path, t, asset, approval)
    from app.api.v1.endpoints import agents
    from app.services.endpoints import core

    later = datetime.now(UTC) + timedelta(minutes=11)
    with monkeypatch.context() as p:
        p.setattr(core, "now", lambda: later)
        p.setattr(agents, "now", lambda: later)
        assert machine_enroll(client, token["enrollment_token"]).status_code == 401
        assert (
            call(client, "GET", path + "/enrollments", t).json()["items"][0]["status"] == "expired"
        )
    revoked = call(
        client,
        "POST",
        path + "/enrollments/" + token["id"] + "/revoke",
        t,
        json={"expected_version": 1, "reason": "Withdrawn"},
    )
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    assert machine_enroll(client, token["enrollment_token"]).status_code == 401
    second = issue(client, path, t, asset, approval)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [
            f.result()
            for f in [
                pool.submit(machine_enroll, client, second["enrollment_token"]) for _ in range(2)
            ]
        ]
    assert sorted(r.status_code for r in results) == [201, 401]
    assert len(call(client, "GET", path, t).json()["items"]) == 1


@requires_db
def test_scope_expiry_and_revision_invalidation(identity, monkeypatch):
    client, _ = identity
    owner, _, assets, asset, approval, path = prepare(client, scope="inventory_review")
    t = owner["access_token"]
    assert (
        call(
            client, "POST", path + "/enrollments", t, json=issue_payload(asset, approval)
        ).status_code
        == 409
    )
    approval_resp = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        t,
        json=approver_payload(scope="endpoint_telemetry"),
    )
    assert approval_resp.status_code == 201
    approval = approval_resp.json()
    token = issue(client, path, t, asset, approval)
    cred = machine_enroll(client, token["enrollment_token"]).json()["credential"]
    assert beat(client, cred, 1).status_code == 200
    changed = call(
        client,
        "PATCH",
        assets + "/" + asset["id"],
        t,
        json={**BASE, "name": "Edited device", "expected_version": 1},
    )
    assert changed.status_code == 200
    assert beat(client, cred, 2).status_code == 401
    assert call(client, "GET", path, t).json()["items"][0]["status"] == "authorization_invalid"
    asset = changed.json()
    next_approval = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        t,
        json=approver_payload(expected_version=2),
    ).json()
    token = issue(client, path, t, asset, next_approval)
    assert (
        call(
            client,
            "POST",
            assets + "/" + asset["id"] + "/authorizations/" + next_approval["id"] + "/revoke",
            t,
            json={"expected_version": 1, "reason": "Withdrawn"},
        ).status_code
        == 200
    )
    assert machine_enroll(client, token["enrollment_token"]).status_code == 401
    assert (
        call(client, "GET", path + "/enrollments", t).json()["items"][0]["status"]
        == "authorization_invalid"
    )
    new = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        t,
        json=approver_payload(expected_version=2),
    ).json()
    fresh = issue(client, path, t, asset, new)
    c = machine_enroll(client, fresh["enrollment_token"]).json()["credential"]
    assert beat(client, c, 1).status_code == 200
    assert (
        call(
            client, "POST", assets + "/" + asset["id"] + "/archive", t, json={"expected_version": 2}
        ).status_code
        == 200
    )
    assert beat(client, c, 2).status_code == 401


@requires_db
def test_offline_and_credential_expiry(identity, monkeypatch):
    client, _ = identity
    owner, _, _, asset, approval, path = prepare(
        client, expires_at=(datetime.now(UTC) + timedelta(days=90)).isoformat()
    )
    t = owner["access_token"]
    token = issue(client, path, t, asset, approval)
    cred = machine_enroll(client, token["enrollment_token"]).json()
    assert beat(client, cred["credential"], 1).status_code == 200
    from app.api.v1.endpoints import agents
    from app.services.endpoints import core

    late = datetime.now(UTC) + timedelta(seconds=121)
    monkeypatch.setattr(core, "now", lambda: late)
    monkeypatch.setattr(agents, "now", lambda: late)
    assert call(client, "GET", path, t).json()["items"][0]["status"] == "offline"
    late = datetime.now(UTC) + timedelta(days=31)
    assert call(client, "GET", path, t).json()["items"][0]["status"] == "credential_expired"
    assert beat(client, cred["credential"], 2).status_code == 401


@requires_db
def test_rbac_and_cross_org_boundaries(identity):
    client, _ = identity
    owner, _, _, asset, approval, path = prepare(client)
    t = owner["access_token"]
    org = orgs(client, t)[0]["id"]
    other, _, _, other_asset, other_approval, other_path = prepare(client)
    foreign = other["access_token"]
    token = issue(client, path, t, asset, approval)
    c = machine_enroll(client, token["enrollment_token"]).json()
    assert call(client, "GET", path, foreign).status_code == 404
    assert (
        call(
            client,
            "POST",
            other_path + "/enrollments",
            foreign,
            json=issue_payload(asset, approval),
        ).status_code
        == 404
    )
    assert (
        call(
            client,
            "POST",
            other_path + "/" + c["agent_id"] + "/revoke",
            foreign,
            json={"expected_version": 1, "reason": "Denied"},
        ).status_code
        == 404
    )
    for role in ("viewer", "analyst", "auditor"):
        a, email = register(client, role)
        rt = a["access_token"]
        inv = invitation(client, t, org, email, role)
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
        assert call(client, "GET", path, rt).status_code == (403 if role == "viewer" else 200)
        assert (
            call(
                client, "POST", path + "/enrollments", rt, json=issue_payload(asset, approval)
            ).status_code
            == 403
        )
        assert call(client, "GET", path + "/eligible", rt).status_code == 403
        assert (
            call(
                client,
                "POST",
                path + "/" + c["agent_id"] + "/revoke",
                rt,
                json={"expected_version": 1, "reason": "Denied"},
            ).status_code
            == 403
        )
        if role == "viewer":
            assert call(
                client, "GET", path.removesuffix("/endpoints") + "/dashboard/summary", rt
            ).json()["telemetry"]["endpoints"] == {"status": "restricted", "count": None}


@requires_db
def test_bootstrap_rls_and_hash_only_storage(identity):
    client, _ = identity
    owner, email, _, asset, approval, path = prepare(client)
    other, _, _, a2, p2, path2 = prepare(client)
    t = owner["access_token"]
    token = issue(client, path, t, asset, approval)
    token2 = issue(client, path2, other["access_token"], a2, p2)
    c = machine_enroll(client, token["enrollment_token"]).json()
    c2 = machine_enroll(client, token2["enrollment_token"]).json()
    engine = create_engine(DATABASE, hide_parameters=True)
    org = UUID(orgs(client, t)[0]["id"])
    try:
        with Session(engine) as db:
            assert db.scalar(text("SELECT count(*) FROM endpoint_enrollments")) == 0
            assert db.scalar(text("SELECT count(*) FROM endpoint_agents")) == 0
            set_agent_lookup(db, agent_hash=token_hash(c["credential"]))
            assert db.scalars(text("SELECT id FROM endpoint_agents")).all() == [UUID(c["agent_id"])]
            assert db.scalar(text("SELECT credential_hash FROM endpoint_agents")) == token_hash(
                c["credential"]
            )
            assert db.scalar(text("SELECT count(*) FROM endpoint_enrollments")) == 0
            set_tenant(db, org)
            set_agent_lookup(
                db, agent_hash=token_hash(c["credential"]), enrollment_id=UUID(token["id"])
            )
            assert db.scalars(text("SELECT id FROM endpoint_enrollments")).all() == [
                UUID(token["id"])
            ]
            assert db.scalar(text("SELECT token_hash FROM endpoint_enrollments")) == token_hash(
                token["enrollment_token"]
            )
            assert (
                db.execute(
                    text("UPDATE endpoint_agents SET last_sequence=10 WHERE id=:id"),
                    {"id": c2["agent_id"]},
                ).rowcount
                == 0
            )
            db.rollback()
            set_identity(db, UUID(owner["user"]["id"]), email)
            set_tenant(db, org)
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE endpoint_agents SET credential_hash='not allowed'"))
            db.rollback()
            set_identity(db, UUID(owner["user"]["id"]), email)
            set_tenant(db, org)
            with pytest.raises(DBAPIError):
                db.execute(text("DELETE FROM endpoint_enrollments"))
    finally:
        engine.dispose()


@requires_db
def test_machine_rate_and_body_limits(identity, monkeypatch):
    client, _ = identity
    owner, _, _, asset, approval, path = prepare(client)
    token = issue(client, path, owner["access_token"], asset, approval)
    cred = machine_enroll(client, token["enrollment_token"]).json()["credential"]
    from app.services.auth import throttle

    fixed = datetime.now(UTC)
    monkeypatch.setattr(throttle, "now", lambda: fixed)
    for sequence in range(1, 13):
        assert beat(client, cred, sequence).status_code == 200
    assert beat(client, cred, 13).status_code == 429
    oversized = client.post(
        "/api/v1/agents/heartbeat",
        content=iter([b"x" * 3000, b"x" * 2000]),
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413
    assert client.post("/api/v1/agents/enroll", content=b"x" * 4097).status_code == 413


@requires_db
def test_approval_expiry_caps_credentials_and_concurrent_heartbeat(identity, monkeypatch):
    client, _ = identity
    expiry = datetime.now(UTC) + timedelta(minutes=2)
    owner, _, _, asset, approval, path = prepare(client, expires_at=expiry.isoformat())
    t = owner["access_token"]
    token = issue(client, path, t, asset, approval)
    assert datetime.fromisoformat(token["expires_at"]) == expiry
    credential = machine_enroll(client, token["enrollment_token"]).json()
    assert datetime.fromisoformat(credential["expires_at"]) == expiry
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(beat, client, credential["credential"], 1) for _ in range(2)]
        results = sorted(f.result().status_code for f in futures)
    assert results == [200, 409]
    from app.api.v1.endpoints import agents
    from app.services.endpoints import core

    monkeypatch.setattr(core, "now", lambda: expiry + timedelta(seconds=1))
    monkeypatch.setattr(agents, "now", lambda: expiry + timedelta(seconds=1))
    assert beat(client, credential["credential"], 2).status_code == 401
    assert call(client, "GET", path, t).json()["items"][0]["status"] == "authorization_invalid"


@requires_db
def test_lab_protocol_disabled_in_production_configuration(identity, monkeypatch):
    client, app = identity
    owner, _, _, asset, approval, path = prepare(client)
    t = owner["access_token"]
    token = issue(client, path, t, asset, approval)
    monkeypatch.setattr(app.state.settings, "environment", "production")
    assert machine_enroll(client, token["enrollment_token"]).status_code == 503
    assert beat(client, "csa_" + "B" * 43, 1).status_code == 503
    assert (
        call(
            client, "POST", path + "/enrollments", t, json=issue_payload(asset, approval)
        ).status_code
        == 503
    )
