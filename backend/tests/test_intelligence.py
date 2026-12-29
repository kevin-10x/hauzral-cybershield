import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.tenant import set_agent_lookup, set_identity, set_network_lookup, set_tenant
from app.schemas.intelligence import EvaluateInput, IndicatorInput
from app.services.intelligence import core
from tests.test_assets import approver_payload, create, setup
from tests.test_endpoints import issue, machine_enroll
from tests.test_events import event, submit
from tests.test_identity import call, invitation, register
from tests.test_network import event as network_event
from tests.test_network import issued
from tests.test_network import submit as network_submit

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
OWNER_DB = os.getenv("CS_TEST_OWNER_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE or not OWNER_DB, reason="Dedicated DB required")
ENDPOINT = "lab_integrity_review"
NETWORK = "lab_network_policy_review"
DNS = "lab_dns_review"


def body(**changes):
    return {
        "expected_revision": 0,
        "source_kind": "lab_catalog",
        "source_reference": "LAB-TEST-1",
        "enabled": True,
        "valid_days": 7,
        "synthetic": True,
        **changes,
    }


def publish(client, path, token, kind=ENDPOINT, **changes):
    return call(client, "POST", path + "/indicators/" + kind, token, json=body(**changes))


def evaluate(client, path, token):
    return call(client, "POST", path + "/evaluate", token, json={"confirm": True})


def prepare(client, environment="test"):
    owner, _, assets = setup(client)
    token = owner["access_token"]
    asset = create(client, assets, token, environment=environment)
    approval = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        token,
        json=approver_payload(),
    )
    assert approval.status_code == 201
    base = assets.removesuffix("/assets")
    en = issue(client, base + "/endpoints", token, asset, approval.json())
    credential = machine_enroll(client, en["enrollment_token"])
    assert credential.status_code == 201, credential.text
    return owner, assets, asset, approval.json(), base + "/intelligence", credential.json()


@pytest.mark.parametrize(
    "changes",
    [
        {"synthetic": False},
        {"synthetic": "true"},
        {"synthetic": 1},
        {"expected_revision": True},
        {"expected_revision": -1},
        {"expected_revision": 10},
        {"enabled": "true"},
        {"valid_days": 0},
        {"valid_days": 365},
        {"valid_days": True},
        {"source_kind": "external_feed"},
        {"source_reference": "https://example.test"},
        {"source_reference": "LAB-"},
        {"source_reference": "LAB-example"},
        {"source_reference": "LAB-X\nLAB-Y"},
        {"indicator": "192.0.2.1"},
        {"expires_at": "2027-01-01T00:00:00Z"},
        {"organization_id": str(uuid4())},
    ],
)
def test_schema_invalid(changes):
    with pytest.raises(ValidationError):
        IndicatorInput.model_validate(body(**changes))


@pytest.mark.parametrize("value", [False, "true", 1, None])
def test_explicit_eval_confirmation(value):
    with pytest.raises(ValidationError):
        EvaluateInput(confirm=value)


def test_catalog_fixed():
    catalog = core.catalog()
    assert len(catalog) == 6
    assert len({(item.source_family, item.event_type) for item in catalog}) == 6
    assert IndicatorInput.model_validate(body()).valid_days == 7


@requires_db
def test_publish_history_lifecycle_and_revision_cap(identity):
    client, _ = identity
    owner, _, assets = setup(client)
    token = owner["access_token"]
    path = assets.removesuffix("/assets") + "/intelligence"
    assert call(client, "GET", path + "/indicators", token).json() == []
    r = publish(client, path, token)
    assert r.status_code == 200, r.text
    row = r.json()
    assert row["status"] == "active" and row["revision"] == 1
    assert datetime.fromisoformat(row["expires_at"]) - datetime.fromisoformat(
        row["created_at"]
    ) == timedelta(days=7)
    assert publish(client, path, token).status_code == 409
    assert publish(client, path, token, "actual_ip").status_code == 422
    for revision in range(1, 9):
        r = publish(
            client, path, token, expected_revision=revision, source_reference=f"LAB-REV-{revision}"
        )
        assert r.status_code == 200, r.text
    assert publish(client, path, token, expected_revision=9).status_code == 409
    r = publish(client, path, token, expected_revision=9, enabled=False)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "disabled"
    history = call(client, "GET", path + "/indicators/" + ENDPOINT + "/history", token).json()
    assert len(history["revisions"]) == 10
    assert history["revisions"][0]["revision"] == 10
    assert all(r["status"] == "superseded" for r in history["revisions"][1:])
    assert call(client, "GET", path + "/summary", token).json()["disabled"] == 1


@requires_db
def test_matching_provenance_dedup_and_filters(identity):
    client, _ = identity
    owner, assets, asset, approval, path, agent = prepare(client)
    token = owner["access_token"]
    _, _, network_asset, network_approval, _, source = issued(client, owner, assets)
    assert (
        submit(
            client, agent["credential"], event("integrity_test_failed"), event("policy_test_passed")
        ).status_code
        == 200
    )
    assert (
        network_submit(
            client,
            source["credential"],
            network_event("policy_test_failed"),
            network_event("dns_sample", "udp"),
            network_event("flow_sample"),
        ).status_code
        == 200
    )
    for kind in (ENDPOINT, NETWORK, DNS):
        assert publish(client, path, token, kind).status_code == 200
    r = evaluate(client, path, token)
    assert r.status_code == 200, r.text
    stats = r.json()
    assert (
        stats["active_indicators"],
        stats["eligible_events"],
        stats["created_matches"],
        stats["existing_matches"],
    ) == (3, 3, 3, 0)
    again = evaluate(client, path, token).json()
    assert (again["created_matches"], again["existing_matches"]) == (0, 3)
    rows = call(client, "GET", path + "/matches", token).json()["items"]
    assert len(rows) == 3 and all(x["synthetic"] and x["retained"] for x in rows)
    e = next(x for x in rows if x["fixture_type"] == ENDPOINT)
    assert e["asset_id"] == asset["id"] and e["authorization_id"] == approval["id"]
    assert e["source_id"] == agent["agent_id"] and e["indicator_revision"] == 1
    net = next(x for x in rows if x["fixture_type"] == NETWORK)
    assert net["asset_id"] == network_asset["id"]
    assert net["authorization_id"] == network_approval["id"]
    assert call(client, "GET", path + "/matches/" + e["id"], token).json() == e
    assert (
        len(call(client, "GET", path + "/matches?source_family=network", token).json()["items"])
        == 2
    )
    assert len(call(client, "GET", path + "/matches?severity=warning", token).json()["items"]) == 2
    assert len(call(client, "GET", path + "/matches?search=LAB-TEST-1", token).json()["items"]) == 3
    assert call(client, "GET", path + "/matches?search=%25", token).json()["items"] == []
    assert call(client, "GET", path + "/matches?limit=1", token).json()["has_more"]
    assert (
        publish(
            client, path, token, expected_revision=1, source_reference="LAB-NEW-REV"
        ).status_code
        == 200
    )
    assert evaluate(client, path, token).json()["created_matches"] == 0
    assert submit(client, agent["credential"], event("integrity_test_failed")).status_code == 200
    assert evaluate(client, path, token).json()["created_matches"] == 1
    rows = call(client, "GET", path + "/matches?fixture_type=" + ENDPOINT, token).json()["items"]
    assert {x["indicator_revision"] for x in rows} == {1, 2}
    assert {x["source_reference"] for x in rows} == {"LAB-TEST-1", "LAB-NEW-REV"}
    s = call(client, "GET", path + "/summary", token).json()
    assert (
        s["active"],
        s["matches"],
        s["endpoint_matches"],
        s["network_matches"],
        s["warning_matches"],
        s["live_feeds"],
    ) == (3, 4, 2, 2, 3, False)
    dash = call(client, "GET", assets.removesuffix("/assets") + "/dashboard/summary", token).json()
    assert dash["telemetry"]["intelligence"] == {"status": "synthetic_only", "count": 4}
    assert dash["telemetry"]["events"]["count"] == 3
    assert dash["telemetry"]["network"]["count"] == 3


@requires_db
def test_scope_expiry_revocation_old_events_and_retained_snapshot(identity):
    client, _ = identity
    owner, assets, asset, approval, path, agent = prepare(client)
    token = owner["access_token"]
    assert submit(client, agent["credential"], event("integrity_test_failed")).status_code == 200
    assert publish(client, path, token).status_code == 200
    assert evaluate(client, path, token).json()["created_matches"] == 1
    evidence = call(client, "GET", path + "/matches", token).json()["items"][0]
    assert submit(client, agent["credential"], event("integrity_test_failed")).status_code == 200
    engine = create_engine(OWNER_DB, hide_parameters=True)
    try:
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE intelligence_indicators SET created_at=now()-interval '8 days', "
                    "expires_at=now()-interval '1 day' WHERE id=:id"
                ),
                {"id": evidence["indicator_id"]},
            )
        s = call(client, "GET", path + "/summary", token).json()
        assert s["expired"] == 1
        assert evaluate(client, path, token).json()["created_matches"] == 0
        assert publish(client, path, token, expected_revision=1).status_code == 200
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE security_events SET received_at=now()-interval '25 hours' "
                    "WHERE agent_id=:id AND id<>:e"
                ),
                {"id": agent["agent_id"], "e": evidence["event_id"]},
            )
        assert evaluate(client, path, token).json()["created_matches"] == 0
        assert (
            submit(client, agent["credential"], event("integrity_test_failed")).status_code == 200
        )
        # Withdraw current source authorization; old evidence remains readable.
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE asset_authorizations SET valid_from=now()-interval '3 days', "
                    "expires_at=now()-interval '1 day' WHERE id=:id"
                ),
                {"id": approval["id"]},
            )
            db.execute(
                text("DELETE FROM security_events WHERE id=:id"), {"id": evidence["event_id"]}
            )
        assert evaluate(client, path, token).json()["created_matches"] == 0
        result = call(client, "GET", path + "/matches/" + evidence["id"], token).json()
        assert not result["retained"] and result["event_id"] == evidence["event_id"]
        assert result["source_reference"] == evidence["source_reference"]
    finally:
        engine.dispose()


@requires_db
def test_production_asset_not_matched_and_source_revoked(identity):
    client, _ = identity
    owner, assets, _, _, path, agent = prepare(client, "production")
    token = owner["access_token"]
    assert submit(client, agent["credential"], event("integrity_test_failed")).status_code == 200
    assert publish(client, path, token).status_code == 200
    _, _, _, _, network_path, source = issued(client, owner, assets)
    assert (
        network_submit(
            client, source["credential"], network_event("policy_test_failed")
        ).status_code
        == 200
    )
    assert publish(client, path, token, NETWORK).status_code == 200
    response = call(
        client,
        "POST",
        network_path + "/sources/" + source["id"] + "/revoke",
        token,
        json={"expected_version": 1, "reason": "Lab permission withdrawn"},
    )
    assert response.status_code == 200, response.text
    stats = evaluate(client, path, token).json()
    assert stats["eligible_events"] == stats["created_matches"] == 0


@requires_db
def test_concurrent_publication_evaluation_and_bounded_run(identity, monkeypatch):
    client, _ = identity
    owner, _, _, _, path, agent = prepare(client)
    token = owner["access_token"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _: publish(client, path, token), range(2)))
    assert sorted(r.status_code for r in replies) == [200, 409]
    assert (
        submit(
            client, agent["credential"], *[event("integrity_test_failed") for _ in range(5)]
        ).status_code
        == 200
    )
    monkeypatch.setattr(core, "RUN_LIMIT", 2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _: evaluate(client, path, token), range(2)))
    assert all(r.status_code == 200 for r in replies), [r.text for r in replies]
    assert [r.json()["created_matches"] for r in replies] == [2, 2]
    monkeypatch.setattr(core, "MATCH_LIMIT", 4)
    r = evaluate(client, path, token).json()
    assert r["created_matches"] == 0 and r["remaining_candidates"] == 1 and r["quota_reached"]
    assert call(client, "GET", path + "/summary", token).json()["matches"] == 4


@requires_db
def test_role_tenant_machine_and_immutable_evidence(identity):
    client, _ = identity
    owner, assets, _, _, path, agent = prepare(client)
    token = owner["access_token"]
    org_id = UUID(assets.removesuffix("/assets").split("/")[-1])
    assert publish(client, path, token).status_code == 200
    assert submit(client, agent["credential"], event("integrity_test_failed")).status_code == 200
    assert evaluate(client, path, token).status_code == 200
    row = call(client, "GET", path + "/matches", token).json()["items"][0]
    foreign, _, foreign_assets = setup(client)
    foreign_token = foreign["access_token"]
    foreign_path = foreign_assets.removesuffix("/assets") + "/intelligence"
    assert call(client, "GET", path + "/matches", foreign_token).status_code == 404
    assert (
        call(client, "GET", foreign_path + "/matches/" + row["id"], foreign_token).status_code
        == 404
    )
    assert call(client, "GET", foreign_path + "/matches", foreign_token).json()["items"] == []
    for role in ("viewer", "auditor", "analyst", "admin"):
        u, email = register(client, role)
        t = u["access_token"]
        inv = invitation(client, token, str(org_id), email, role)
        assert (
            call(
                client, "POST", "/organizations/invitations/accept", t, json={"token": inv["token"]}
            ).status_code
            == 200
        )
        assert call(client, "GET", path + "/matches", t).status_code == (
            403 if role == "viewer" else 200
        )
        assert publish(client, path, t, DNS).status_code == (200 if role == "admin" else 403)
        assert evaluate(client, path, t).status_code == (
            200 if role in ("admin", "analyst") else 403
        )
        if role == "viewer":
            assert (
                call(
                    client, "GET", assets.removesuffix("/assets") + "/dashboard/summary", t
                ).json()["telemetry"]["intelligence"]["count"]
                is None
            )
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            for machine in (
                lambda: set_agent_lookup(db, agent_hash="test"),
                lambda: set_network_lookup(db, "test"),
            ):
                machine()
                set_tenant(db, org_id)
                assert db.scalar(text("SELECT count(*) FROM intelligence_indicators")) == 0
                assert db.scalar(text("SELECT count(*) FROM intelligence_matches")) == 0
                db.rollback()

            def scoped():
                set_identity(db, UUID(owner["user"]["id"]), owner["user"]["email"])
                set_tenant(db, org_id)

            scoped()
            assert db.scalar(text("SELECT count(*) FROM intelligence_matches")) == 1
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE intelligence_matches SET event_id=gen_random_uuid()"))
            db.rollback()
            scoped()
            with pytest.raises(DBAPIError):
                db.execute(text("DELETE FROM intelligence_indicators"))
            db.rollback()
            scoped()
            # A fabricated event is rejected by database provenance policy.
            with pytest.raises(DBAPIError):
                db.execute(
                    text("""
                    INSERT INTO intelligence_matches
                    SELECT gen_random_uuid(),organization_id,fixture_type,indicator_id,asset_id,
                    asset_version,authorization_id,source_id,gen_random_uuid(),received_at,
                    statement_timestamp(),matched_by FROM intelligence_matches
                """)
                )
    finally:
        engine.dispose()


@requires_db
def test_production_write_gate_and_origin(identity, monkeypatch):
    client, app = identity
    owner, _, assets = setup(client)
    token = owner["access_token"]
    path = assets.removesuffix("/assets") + "/intelligence"
    assert (
        client.post(
            "/api/v1" + path + "/indicators/" + ENDPOINT,
            headers={"Authorization": "Bearer " + token},
            json=body(),
        ).status_code
        == 403
    )
    assert publish(client, path, token).status_code == 200
    monkeypatch.setattr(app.state.settings, "environment", "production")
    assert publish(client, path, token, expected_revision=1).status_code == 503
    assert evaluate(client, path, token).status_code == 503
    assert call(client, "GET", path + "/summary", token).status_code == 200
