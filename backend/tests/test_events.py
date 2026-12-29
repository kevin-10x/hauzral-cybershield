import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.security import token_hash
from app.db.tenant import set_agent_lookup, set_identity, set_tenant
from app.schemas.events import EventBatch, PurgeInput
from app.services.events import core
from tests.test_assets import BASE, approver_payload, create
from tests.test_endpoints import issue, machine_enroll, prepare
from tests.test_identity import call, invitation, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
OWNER_DB = os.getenv("CS_TEST_OWNER_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE or not OWNER_DB, reason="Dedicated DB required")
INGEST = "/agents/events/batch"


def event(kind="authentication_test_passed", event_id=None):
    return {"event_id": str(event_id or uuid4()), "event_type": kind}


def batch(*events):
    return {"synthetic": True, "events": list(events)}


def submit(client, credential, *events):
    return call(
        client,
        "POST",
        INGEST,
        headers={"Authorization": "Agent " + credential},
        json=batch(*events),
    )


def enrolled(client, **approval_changes):
    owner, email, assets, asset, approval, endpoints = prepare(client, **approval_changes)
    t = owner["access_token"]
    token = issue(client, endpoints, t, asset, approval)
    response = machine_enroll(client, token["enrollment_token"])
    assert response.status_code == 201, response.text
    return owner, email, assets, asset, approval, endpoints, response.json()


def event_path(assets):
    return assets.removesuffix("/assets") + "/events"


@pytest.mark.parametrize(
    "payload",
    [
        {"synthetic": False, "events": [event()]},
        {"synthetic": "true", "events": [event()]},
        {"synthetic": True, "events": []},
        {"synthetic": True, "events": [event() for _ in range(21)]},
        batch(event("arbitrary_command")),
        batch({"event_id": "not-an-id", "event_type": "policy_test_passed"}),
        batch(
            {"event_id": "00000000-0000-0000-0000-000000000000", "event_type": "policy_test_passed"}
        ),
        batch({**event(), "message": "private log"}),
        batch({**event(), "received_at": "2025-01-01T00:00:00Z"}),
        batch({**event(), "severity": "critical"}),
        {**batch(event()), "organization_id": str(uuid4())},
        (lambda e: batch(e, e))(event()),
    ],
)
def test_event_schema_rejects_invalid_payload(payload):
    with pytest.raises(ValidationError):
        EventBatch.model_validate(payload)


def test_event_schema_valid_and_purge_confirmation():
    parsed = EventBatch.model_validate(batch(event(), event("integrity_test_failed")))
    assert len(parsed.events) == 2
    with pytest.raises(ValidationError):
        PurgeInput(confirm=False)
    with pytest.raises(ValidationError):
        PurgeInput(confirm="true")


@requires_db
def test_ingest_dedup_conflict_filters_summary_and_dashboard(identity):
    client, _ = identity
    owner, _, assets, asset, _, endpoints, credential = enrolled(client)
    t = owner["access_token"]
    path = event_path(assets)
    secret = credential["credential"]
    first, second = event(), event("integrity_test_failed")
    assert call(client, "POST", INGEST, t, json=batch(first)).status_code == 401
    reply = submit(client, secret, first, second)
    assert reply.status_code == 200, reply.text
    ack = reply.json()
    assert ack["accepted"] == 2 and ack["duplicates"] == 0
    assert datetime.fromisoformat(ack["received_at"]).tzinfo is not None
    assert submit(client, secret, first, second).json()["duplicates"] == 2
    third = event("policy_test_passed")
    mixed = submit(client, secret, first, third)
    assert mixed.status_code == 200 and mixed.json()["accepted"] == 1
    conflicting = {**first, "event_type": "policy_test_failed"}
    assert submit(client, secret, conflicting, event()).status_code == 409
    stats = call(client, "GET", path + "/summary", t).json()
    assert (stats["stored"], stats["info"], stats["warning"], stats["last_24h"]) == (3, 2, 1, 3)
    assert stats["purge_eligible"] == 0
    filtered = call(client, "GET", path + "?severity=warning&search=office&hours=24", t).json()
    assert len(filtered["items"]) == 1
    row = filtered["items"][0]
    assert row["event_type"] == second["event_type"]
    assert row["asset_id"] == asset["id"] and row["agent_id"] == credential["agent_id"]
    assert row["synthetic"] and row["severity"] == "warning"
    assert "credential" not in row and "payload" not in row
    assert call(client, "GET", path + "?search=%25", t).json()["items"] == []
    page1 = call(client, "GET", path + "?limit=1", t).json()
    page2 = call(client, "GET", path + "?limit=1&offset=1", t).json()
    assert page1["has_more"] and page1["items"][0]["id"] != page2["items"][0]["id"]
    assert (
        len(call(client, "GET", path + f"?agent_id={credential['agent_id']}", t).json()["items"])
        == 3
    )
    org = assets.removesuffix("/assets")
    assert call(client, "GET", org + "/dashboard/summary", t).json()["telemetry"]["events"] == {
        "status": "synthetic_only",
        "count": 3,
    }
    assert call(client, "GET", endpoints + "/summary", t).json()["online"] == 0
    audit_rows = call(client, "GET", org + "/audit-events", t).json()["items"]
    assert sum(row["action"] == "events.batch_accepted" for row in audit_rows) == 2


@requires_db
def test_event_atomic_race_and_quota(identity, monkeypatch):
    client, _ = identity
    owner, _, assets, _, _, _, agent = enrolled(client)
    t = owner["access_token"]
    secret = agent["credential"]
    e = event()
    monkeypatch.setattr(core, "EVENT_LIMIT", 2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: submit(client, secret, e), range(2)))
    assert [r.status_code for r in results] == [200, 200]
    assert sorted(r.json()["accepted"] for r in results) == [0, 1]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: submit(client, secret, event()), range(2)))
    assert sorted(r.status_code for r in results) == [200, 409]
    assert submit(client, secret, e).json()["duplicates"] == 1
    assert call(client, "GET", event_path(assets) + "/summary", t).json()["stored"] == 2


@requires_db
@pytest.mark.parametrize(
    "invalidation", ["edit", "approval_revoke", "agent_revoke", "expiry", "archive"]
)
def test_event_scope_rechecked_on_every_ingest(identity, monkeypatch, invalidation):
    client, _ = identity
    owner, _, assets, asset, approval, endpoints, agent = enrolled(client)
    token = owner["access_token"]
    assert submit(client, agent["credential"], event()).status_code == 200
    asset_path = assets + "/" + asset["id"]
    if invalidation == "edit":
        response = call(
            client,
            "PATCH",
            asset_path,
            token,
            json={**BASE, "name": "Edited asset", "expected_version": 1},
        )
    elif invalidation == "approval_revoke":
        response = call(
            client,
            "POST",
            asset_path + "/authorizations/" + approval["id"] + "/revoke",
            token,
            json={"expected_version": 1, "reason": "Test consent withdrawn"},
        )
    elif invalidation == "agent_revoke":
        response = call(
            client,
            "POST",
            endpoints + "/" + agent["agent_id"] + "/revoke",
            token,
            json={"expected_version": 1, "reason": "Test credential revoked"},
        )
    elif invalidation == "archive":
        response = call(
            client, "POST", asset_path + "/archive", token, json={"expected_version": 1}
        )
    else:
        monkeypatch.setattr(
            "app.services.endpoints.core.now", lambda: datetime.now(UTC) + timedelta(days=31)
        )
        response = None
    if response is not None:
        assert response.status_code == 200, response.text
    assert submit(client, agent["credential"], event()).status_code == 401
    assert call(client, "GET", event_path(assets) + "/summary", token).json()["stored"] == 1


@requires_db
def test_events_rbac_and_machine_rls(identity):
    client, _ = identity
    a, _, assets, asset, _, endpoints, agent = enrolled(client)
    owner_token = a["access_token"]
    org = assets.removesuffix("/assets")
    org_id = UUID(org.split("/")[-1])
    path = event_path(assets)
    # Another agent in the same organization and an independent tenant.
    second_asset = create(client, assets, owner_token, name="Second asset")
    second_approval = call(
        client,
        "POST",
        assets + "/" + second_asset["id"] + "/authorizations",
        owner_token,
        json=approver_payload(),
    ).json()
    second_token = issue(client, endpoints, owner_token, second_asset, second_approval)
    second = machine_enroll(client, second_token["enrollment_token"]).json()
    other, _, other_assets, _, _, _, foreign = enrolled(client)
    e = event()
    # Dedup scope is per agent, not per organization or global.
    for device in (agent, second, foreign):
        assert submit(client, device["credential"], e).json()["accepted"] == 1
    assert call(client, "GET", path, other["access_token"]).status_code == 404
    assert call(client, "GET", event_path(other_assets), owner_token).status_code == 404
    assert len(call(client, "GET", path, owner_token).json()["items"]) == 2
    for role in ("viewer", "analyst", "auditor", "admin"):
        member, email = register(client, role)
        invite = invitation(client, owner_token, str(org_id), email, role)
        mt = member["access_token"]
        accepted = call(
            client, "POST", "/organizations/invitations/accept", mt, json={"token": invite["token"]}
        )
        assert accepted.status_code == 200, accepted.text
        expected = 403 if role == "viewer" else 200
        assert call(client, "GET", path, mt).status_code == expected
        assert call(
            client, "POST", path + "/retention/purge", mt, json={"confirm": True}
        ).status_code == (200 if role == "admin" else 403)
        if role == "viewer":
            assert call(client, "GET", org + "/dashboard/summary", mt).json()["telemetry"][
                "events"
            ] == {"status": "restricted", "count": None}
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            assert db.scalar(text("SELECT count(*) FROM security_events")) == 0
            set_agent_lookup(db, agent_hash=token_hash(agent["credential"]))
            set_tenant(db, org_id)
            rows = db.execute(text("SELECT agent_id FROM security_events")).scalars().all()
            assert rows == [UUID(agent["agent_id"])]
            assert db.scalar(text("SELECT count(*) FROM security_event_usage")) == 1
            assert db.execute(text("DELETE FROM security_events")).rowcount == 0
            db.rollback()
            set_identity(db, UUID(a["user"]["id"]), a["user"]["email"])
            set_tenant(db, org_id)
            assert db.scalar(text("SELECT count(*) FROM security_events")) == 2
            assert db.execute(text("DELETE FROM security_events")).rowcount == 0
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE security_events SET severity='warning'"))
    finally:
        engine.dispose()


@requires_db
def test_retention_only_expired_credential_and_old_event(identity):
    client, _ = identity
    owner, _, assets, _, _, _, agent = enrolled(client)
    t = owner["access_token"]
    path = event_path(assets)
    old, current = event(), event("policy_test_failed")
    assert submit(client, agent["credential"], old, current).status_code == 200
    assert (
        call(client, "POST", path + "/retention/purge", t, json={"confirm": False}).status_code
        == 422
    )
    owner_engine = create_engine(OWNER_DB, hide_parameters=True)
    try:
        with owner_engine.begin() as db:
            db.execute(
                text(
                    "UPDATE security_events SET received_at=now()-interval '31 days' "
                    "WHERE agent_id=:agent AND client_event_id=:event"
                ),
                {"agent": agent["agent_id"], "event": old["event_id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 0
        assert (
            call(client, "POST", path + "/retention/purge", t, json={"confirm": True}).json()[
                "deleted"
            ]
            == 0
        )
        # Even old rows cannot be removed while credential is live.
        with owner_engine.begin() as db:
            db.execute(
                text(
                    "UPDATE endpoint_agents SET enrolled_at=now()-interval '40 days', "
                    "credential_expires_at=now()-interval '1 day' WHERE id=:agent"
                ),
                {"agent": agent["agent_id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 1
        result = call(client, "POST", path + "/retention/purge", t, json={"confirm": True})
        assert result.status_code == 200, result.text
        assert result.json()["deleted"] == result.json()["remaining"] == 1
        assert (
            call(client, "GET", path, t).json()["items"][0]["client_event_id"]
            == current["event_id"]
        )
        assert submit(client, agent["credential"], old).status_code == 401
        with owner_engine.connect() as db:
            org_id = assets.removesuffix("/assets").split("/")[-1]
            assert (
                db.scalar(
                    text(
                        "SELECT stored_count FROM security_event_usage WHERE organization_id=:org"
                    ),
                    {"org": org_id},
                )
                == 1
            )
        assert (
            call(client, "POST", path + "/retention/purge", t, json={"confirm": True}).json()[
                "deleted"
            ]
            == 0
        )
    finally:
        owner_engine.dispose()


@requires_db
def test_event_limits_and_production_gate(identity, monkeypatch):
    client, app = identity
    _, _, _, _, _, _, agent = enrolled(client)
    secret = agent["credential"]
    response = call(
        client,
        "POST",
        INGEST,
        headers={"Authorization": "Agent " + secret, "Content-Type": "application/json"},
        content=b"x" * 4097,
    )
    assert response.status_code == 413
    for _ in range(6):
        assert submit(client, secret, event()).status_code == 200
    assert submit(client, secret, event()).status_code == 429
    monkeypatch.setattr(app.state.settings, "environment", "production")
    assert submit(client, secret, event()).status_code == 503
