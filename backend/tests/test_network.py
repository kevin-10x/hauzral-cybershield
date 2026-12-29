import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.security import token_hash
from app.db.tenant import set_agent_lookup, set_identity, set_network_lookup, set_tenant
from app.schemas.network import NetworkBatch, SourceIssue
from app.services.network import core
from tests.test_assets import BASE, approver_payload, create, setup
from tests.test_identity import call, invitation, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
OWNER_DB = os.getenv("CS_TEST_OWNER_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE or not OWNER_DB, reason="Dedicated DB required")
INGEST = "/network-sources/events/batch"


def event(kind="flow_sample", transport="tcp", direction="egress", count=4):
    return {
        "event_id": str(uuid4()),
        "event_type": kind,
        "transport": transport,
        "direction": direction,
        "sample_count": count,
    }


def batch(*items):
    return {"synthetic": True, "events": list(items)}


def submit(client, secret, *items):
    return call(
        client, "POST", INGEST, headers={"Authorization": "Network " + secret}, json=batch(*items)
    )


def prepare(client, owner=None, assets=None, environment="test", **approval_changes):
    if owner is None:
        owner, _, assets = setup(client)
    token = owner["access_token"]
    asset = create(client, assets, token, environment=environment, category="network_device")
    p = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        token,
        json=approver_payload(
            **{
                "scope": "passive_network_monitoring",
                "purpose": "Documented synthetic network lab fixtures",
                **approval_changes,
            }
        ),
    )
    assert p.status_code == 201, p.text
    return owner, assets, asset, p.json(), assets.removesuffix("/assets") + "/network"


def issue_payload(asset, approval, **updates):
    return {
        "name": "Lab source",
        "asset_id": asset["id"],
        "authorization_id": approval["id"],
        "expected_version": asset["version"],
        "consent_confirmed": True,
        **updates,
    }


def issued(client, owner=None, assets=None):
    owner, assets, asset, approval, path = prepare(client, owner, assets)
    resp = call(
        client,
        "POST",
        path + "/sources",
        owner["access_token"],
        json=issue_payload(asset, approval),
    )
    assert resp.status_code == 201, resp.text
    return owner, assets, asset, approval, path, resp.json()


@pytest.mark.parametrize(
    "payload",
    [
        {"synthetic": False, "events": [event()]},
        {"synthetic": 1, "events": [event()]},
        {"synthetic": "true", "events": [event()]},
        batch(),
        batch(*[event() for _ in range(21)]),
        batch(event("capture")),
        batch(event("dns_sample", "icmp")),
        batch(event("tls_sample", "udp")),
        batch(event(count=True)),
        batch(event(count=0)),
        batch(event(count=1001)),
        batch(event(direction="unknown")),
        batch({**event(), "destination_ip": "192.0.2.1"}),
        batch({**event(), "payload": "secret"}),
        batch({**event(), "received_at": "2026-12-28T12:00:00Z"}),
        batch({**event(), "severity": "info"}),
        batch({**event(), "source_id": str(uuid4())}),
        batch({**event(), "event_id": "00000000-0000-0000-0000-000000000000"}),
        (lambda e: batch(e, e))(event()),
        {**batch(event()), "organization_id": str(uuid4())},
    ],
)
def test_reject_invalid_network_fixture(payload):
    with pytest.raises(ValidationError):
        NetworkBatch.model_validate(payload)


def test_fixture_and_attestation_schema():
    values = NetworkBatch.model_validate(
        batch(event(), event("dns_sample", "udp"), event("tls_sample"))
    )
    assert len(values.events) == 3
    for consent in (False, "true"):
        with pytest.raises(ValidationError):
            SourceIssue(
                name="Lab",
                asset_id=uuid4(),
                authorization_id=uuid4(),
                expected_version=1,
                consent_confirmed=consent,
            )


@requires_db
def test_source_ingest_normalization_dedup_and_dashboard(identity):
    client, _ = identity
    owner, assets, asset, approval, path, source = issued(client)
    t = owner["access_token"]
    assert source["status"] == "ready" and source["mode"] == "synthetic_fixture"
    assert datetime.fromisoformat(source["credential_expires_at"]) <= datetime.fromisoformat(
        approval["expires_at"]
    )
    secret = source["credential"]
    assert secret.startswith("csn_")
    listed = call(client, "GET", path + "/sources", t).json()["items"]
    assert len(listed) == 1 and "credential" not in listed[0] and "credential_hash" not in listed[0]
    assert (
        call(client, "GET", path + "/eligible", t).json()["items"][0]["authorization_id"]
        == approval["id"]
    )
    first, second = event(), event("dns_sample", "udp", count=3)
    assert call(client, "POST", INGEST, t, json=batch(first)).status_code == 401
    resp = submit(client, secret, first, second)
    assert resp.status_code == 200, resp.text
    assert resp.json()["accepted"] == 2
    assert submit(client, secret, first, second).json()["duplicates"] == 2
    third = event("policy_test_failed", "icmp", "ingress", 2)
    assert submit(client, secret, first, third).json()["accepted"] == 1
    assert submit(client, secret, {**first, "sample_count": 12}, event()).status_code == 409
    stats = call(client, "GET", path + "/summary", t).json()
    assert (
        stats["sources"],
        stats["ready_sources"],
        stats["stored"],
        stats["warning"],
        stats["last_24h"],
    ) == (1, 1, 3, 1, 3)
    assert (stats["tcp"], stats["udp"], stats["icmp"], stats["synthetic_samples"]) == (1, 1, 1, 9)
    assert not stats["live_capture"] and stats["purge_eligible"] == 0
    records = call(
        client,
        "GET",
        path + "/events?transport=icmp&direction=ingress&severity=warning&hours=24&search=lab",
        t,
    ).json()["items"]
    assert len(records) == 1
    row = records[0]
    assert row["source_id"] == source["id"] and row["asset_id"] == asset["id"]
    assert row["synthetic"] and row["severity"] == "warning" and row["sample_count"] == 2
    assert "credential" not in row and "payload" not in row
    assert not call(client, "GET", path + "/events?search=%25", t).json()["items"]
    a = call(client, "GET", path + "/events?limit=1", t).json()
    b = call(client, "GET", path + "/events?limit=1&offset=1", t).json()
    assert a["has_more"] and a["items"][0]["id"] != b["items"][0]["id"]
    assert (
        len(call(client, "GET", path + "/events?source_id=" + source["id"], t).json()["items"]) == 3
    )
    org = assets.removesuffix("/assets")
    dashboard = call(client, "GET", org + "/dashboard/summary", t).json()["telemetry"]
    assert dashboard["network"] == {"status": "synthetic_only", "count": 3}
    assert dashboard["events"]["count"] == 0 and dashboard["threats"]["count"] == 0
    audit = call(client, "GET", org + "/audit-events", t).json()["items"]
    assert sum(r["action"] == "network.batch_accepted" for r in audit) == 2
    assert any(r["action"] == "network.source_issued" for r in audit)


@requires_db
def test_scope_eligibility_and_source_quota(identity, monkeypatch):
    client, _ = identity
    owner, assets, asset, approval, path = prepare(client, scope="endpoint_telemetry")
    t = owner["access_token"]
    assert call(client, "GET", path + "/eligible", t).json()["items"] == []
    assert (
        call(client, "POST", path + "/sources", t, json=issue_payload(asset, approval)).status_code
        == 409
    )
    _, _, prod, p, _ = prepare(client, owner, assets, environment="production")
    assert (
        call(client, "POST", path + "/sources", t, json=issue_payload(prod, p)).status_code == 409
    )
    _, _, lab, p, _ = prepare(client, owner, assets)
    assert (
        call(
            client, "POST", path + "/sources", t, json=issue_payload(lab, p, expected_version=2)
        ).status_code
        == 409
    )
    assert (
        call(
            client,
            "POST",
            path + "/sources",
            t,
            json=issue_payload(lab, p, consent_confirmed=False),
        ).status_code
        == 422
    )
    monkeypatch.setattr(core, "SOURCE_LIMIT", 1)
    assert call(client, "POST", path + "/sources", t, json=issue_payload(lab, p)).status_code == 201
    assert call(client, "POST", path + "/sources", t, json=issue_payload(lab, p)).status_code == 409


@requires_db
@pytest.mark.parametrize(
    "invalidation", ["edit", "approval_revoke", "source_revoke", "expiry", "archive"]
)
def test_scope_rechecked(identity, invalidation):
    client, _ = identity
    owner, assets, asset, approval, path, source = issued(client)
    t = owner["access_token"]
    assert submit(client, source["credential"], event()).status_code == 200
    asset_path = assets + "/" + asset["id"]
    if invalidation == "edit":
        r = call(
            client,
            "PATCH",
            asset_path,
            t,
            json={**BASE, "name": "Renamed lab", "environment": "test", "expected_version": 1},
        )
    elif invalidation == "approval_revoke":
        r = call(
            client,
            "POST",
            asset_path + "/authorizations/" + approval["id"] + "/revoke",
            t,
            json={"expected_version": 1, "reason": "Consent withdrawn"},
        )
    elif invalidation == "source_revoke":
        r = call(
            client,
            "POST",
            path + "/sources/" + source["id"] + "/revoke",
            t,
            json={"expected_version": 1, "reason": "Finished test"},
        )
        assert r.json()["version"] == 2 and r.json()["status"] == "revoked"
        assert (
            call(
                client,
                "POST",
                path + "/sources/" + source["id"] + "/revoke",
                t,
                json={"expected_version": 1, "reason": "Duplicate"},
            ).status_code
            == 409
        )
    elif invalidation == "archive":
        r = call(client, "POST", asset_path + "/archive", t, json={"expected_version": 1})
    else:
        engine = create_engine(OWNER_DB, hide_parameters=True)
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE network_sources SET issued_at=now()-interval '8 days', "
                    "credential_expires_at=now()-interval '1 day' WHERE id=:id"
                ),
                {"id": source["id"]},
            )
        engine.dispose()
        r = None
    if r is not None:
        assert r.status_code == 200, r.text
    assert submit(client, source["credential"], event()).status_code == 401
    stats = call(client, "GET", path + "/summary", t).json()
    assert stats["stored"] == 1 and stats["ready_sources"] == 0


@requires_db
def test_concurrent_quota(identity, monkeypatch):
    client, _ = identity
    owner, assets, _, _, path, source = issued(client)
    t = owner["access_token"]
    _, _, _, _, _, other = issued(client, owner, assets)
    monkeypatch.setattr(core, "EVENT_LIMIT", 2)
    e = event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: submit(client, source["credential"], e), range(2)))
    assert sorted(r.json()["accepted"] for r in results) == [0, 1]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda s: submit(client, s, event()), [source["credential"], other["credential"]]
            )
        )
    assert sorted(r.status_code for r in results) == [200, 409]
    assert call(client, "GET", path + "/summary", t).json()["stored"] == 2


@requires_db
def test_role_tenant_and_machine_rls(identity):
    client, _ = identity
    owner, assets, asset, approval, path, source = issued(client)
    t = owner["access_token"]
    org_id = UUID(assets.removesuffix("/assets").split("/")[-1])
    _, _, _, _, _, same = issued(client, owner, assets)
    foreign, _, _, _, foreign_path, other = issued(client)
    e = event()
    for s in (source, same, other):
        assert submit(client, s["credential"], e).json()["accepted"] == 1
    assert call(client, "GET", path + "/events", foreign["access_token"]).status_code == 404
    assert call(client, "GET", foreign_path + "/sources", t).status_code == 404
    assert (
        call(
            client,
            "POST",
            path + "/sources/" + other["id"] + "/revoke",
            t,
            json={"expected_version": 1, "reason": "Unauthorized"},
        ).status_code
        == 404
    )
    for role in ("viewer", "analyst", "auditor", "admin"):
        member, email = register(client, role)
        invite = invitation(client, t, str(org_id), email, role)
        mt = member["access_token"]
        assert (
            call(
                client,
                "POST",
                "/organizations/invitations/accept",
                mt,
                json={"token": invite["token"]},
            ).status_code
            == 200
        )
        assert call(client, "GET", path + "/events", mt).status_code == (
            403 if role == "viewer" else 200
        )
        assert call(client, "GET", path + "/eligible", mt).status_code == (
            200 if role == "admin" else 403
        )
        assert call(
            client, "POST", path + "/sources", mt, json=issue_payload(asset, approval)
        ).status_code == (201 if role == "admin" else 403)
        assert call(
            client, "POST", path + "/retention/purge", mt, json={"confirm": True}
        ).status_code == (200 if role == "admin" else 403)
        if role == "viewer":
            dash = call(
                client, "GET", assets.removesuffix("/assets") + "/dashboard/summary", mt
            ).json()
            assert dash["telemetry"]["network"] == {"status": "restricted", "count": None}
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            assert db.scalar(text("SELECT count(*) FROM network_events")) == 0
            set_network_lookup(db, token_hash(source["credential"]))
            set_tenant(db, org_id)
            assert db.scalars(text("SELECT id FROM network_sources")).all() == [UUID(source["id"])]
            assert db.scalars(text("SELECT id FROM assets")).all() == [UUID(asset["id"])]
            assert db.scalars(text("SELECT id FROM asset_authorizations")).all() == [
                UUID(approval["id"])
            ]
            assert db.scalars(text("SELECT source_id FROM network_events")).all() == [
                UUID(source["id"])
            ]
            assert db.scalar(text("SELECT count(*) FROM memberships")) == 0
            assert db.scalar(text("SELECT count(*) FROM identity_audit_events")) == 0
            assert db.execute(text("DELETE FROM network_events")).rowcount == 0
            assert db.execute(text("UPDATE network_sources SET version=2")).rowcount == 0
            db.rollback()
            set_agent_lookup(db, agent_hash=token_hash(source["credential"]))
            set_tenant(db, org_id)
            assert db.scalar(text("SELECT count(*) FROM network_events")) == 0
            assert db.scalar(text("SELECT count(*) FROM network_sources")) == 0
            db.rollback()
            set_identity(db, UUID(owner["user"]["id"]), owner["user"]["email"])
            set_tenant(db, org_id)
            assert db.scalar(text("SELECT count(*) FROM network_events")) == 2
            assert db.execute(text("DELETE FROM network_events")).rowcount == 0
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE network_events SET severity='warning'"))
    finally:
        engine.dispose()


@requires_db
def test_retention_and_accounting(identity):
    client, _ = identity
    owner, assets, _, _, path, source = issued(client)
    t = owner["access_token"]
    e, f = event(), event("tls_sample")
    assert submit(client, source["credential"], e, f).status_code == 200
    engine = create_engine(OWNER_DB, hide_parameters=True)
    try:
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE network_events SET received_at=now()-interval '31 days' "
                    "WHERE source_id=:s AND client_event_id=:e"
                ),
                {"s": source["id"], "e": e["event_id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 0
        assert (
            call(client, "POST", path + "/retention/purge", t, json={"confirm": False}).status_code
            == 422
        )
        assert (
            call(client, "POST", path + "/retention/purge", t, json={"confirm": True}).json()[
                "deleted"
            ]
            == 0
        )
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE network_sources SET issued_at=now()-interval '8 days', "
                    "credential_expires_at=now()-interval '1 day' WHERE id=:id"
                ),
                {"id": source["id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 1
        org = assets.removesuffix("/assets").split("/")[-1]
        with engine.begin() as db:
            db.execute(
                text("UPDATE network_event_usage SET stored_count=3 WHERE organization_id=:org"),
                {"org": org},
            )
        assert (
            call(client, "POST", path + "/retention/purge", t, json={"confirm": True}).status_code
            == 409
        )
        with engine.begin() as db:
            db.execute(
                text("UPDATE network_event_usage SET stored_count=2 WHERE organization_id=:org"),
                {"org": org},
            )
        result = call(client, "POST", path + "/retention/purge", t, json={"confirm": True})
        assert result.status_code == 200, result.text
        assert result.json()["deleted"] == result.json()["remaining"] == 1
        assert (
            call(client, "GET", path + "/events", t).json()["items"][0]["client_event_id"]
            == f["event_id"]
        )
        assert submit(client, source["credential"], e).status_code == 401
    finally:
        engine.dispose()


@requires_db
def test_limits_production_and_scheme(identity, monkeypatch):
    client, app = identity
    owner, _, asset, approval, path, source = issued(client)
    secret = source["credential"]
    t = owner["access_token"]
    assert (
        call(
            client,
            "POST",
            INGEST,
            headers={"Authorization": "Agent " + secret},
            json=batch(event()),
        ).status_code
        == 401
    )
    assert (
        call(
            client,
            "POST",
            "/agents/events/batch",
            headers={"Authorization": "Agent " + secret},
            json={
                "synthetic": True,
                "events": [{"event_id": str(uuid4()), "event_type": "policy_test_passed"}],
            },
        ).status_code
        == 401
    )
    assert (
        call(
            client,
            "POST",
            INGEST,
            headers={"Authorization": "Network " + secret, "Content-Type": "application/json"},
            content=b"x" * 4097,
        ).status_code
        == 413
    )
    for _ in range(6):
        assert submit(client, secret, event()).status_code == 200
    assert submit(client, secret, event()).status_code == 429
    monkeypatch.setattr(app.state.settings, "environment", "production")
    assert submit(client, secret, event()).status_code == 503
    assert (
        call(client, "POST", path + "/sources", t, json=issue_payload(asset, approval)).status_code
        == 503
    )
