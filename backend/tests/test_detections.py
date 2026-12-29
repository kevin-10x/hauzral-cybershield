import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.security import token_hash
from app.db.tenant import set_agent_lookup, set_identity, set_tenant
from app.schemas.detections import RuleInput, RuleUpdate, TransitionInput
from app.services.detections import core
from tests.test_events import enrolled, event, submit
from tests.test_identity import call, invitation, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
OWNER_DB = os.getenv("CS_TEST_OWNER_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE or not OWNER_DB, reason="Dedicated DB required")
RULE = {
    "name": "Synthetic warning correlation",
    "event_type": None,
    "event_severity": "warning",
    "window_minutes": 60,
    "threshold": 2,
    "alert_severity": "high",
    "enabled": True,
}


def create(client, org, token, **changes):
    response = call(client, "POST", org + "/detections/rules", token, json={**RULE, **changes})
    assert response.status_code == 201, response.text
    return response.json()


def evaluate(client, org, token):
    response = call(client, "POST", org + "/detections/evaluate", token)
    assert response.status_code == 200, response.text
    return response.json()


def prepare(client, **changes):
    owner, _, assets, asset, _, _, agent = enrolled(client)
    token = owner["access_token"]
    org = assets.removesuffix("/assets")
    assert (
        submit(
            client,
            agent["credential"],
            event("integrity_test_failed"),
            event("policy_test_failed"),
            event(),
        ).status_code
        == 200
    )
    rule = create(client, org, token, **changes)
    return owner, token, org, asset, agent, rule


def listed(client, org, token):
    response = call(client, "GET", org + "/alerts", token)
    assert response.status_code == 200, response.text
    return response.json()["items"]


@pytest.mark.parametrize(
    "changes",
    [
        {"event_severity": None},
        {"event_type": "policy_test_passed"},
        {"event_type": "execute_command"},
        {"threshold": "2"},
        {"threshold": 0},
        {"threshold": 21},
        {"window_minutes": 30},
        {"window_minutes": True},
        {"enabled": "true"},
        {"alert_severity": "critical"},
        {"name": "bad\nname"},
        {"name": " "},
        {"expression": "unsupported"},
        {"organization_id": str(uuid4())},
    ],
)
def test_rule_validation(changes):
    with pytest.raises(ValidationError):
        RuleInput.model_validate({**RULE, **changes})


def test_update_and_transition_validation():
    assert RuleInput.model_validate(RULE).threshold == 2
    with pytest.raises(ValidationError):
        RuleUpdate.model_validate({**RULE, "expected_version": True})
    with pytest.raises(ValidationError):
        TransitionInput(action="reopen", expected_version=3)


def test_correlation_fixed_windows_asset_boundaries_and_utc():
    a, b = uuid4(), uuid4()
    rule = SimpleNamespace(**{**RULE, "window_minutes": 5}, rule_id=uuid4(), revision=1)
    start = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)

    def e(asset, at, severity="warning"):
        return SimpleNamespace(
            asset_id=asset,
            received_at=at,
            severity=severity,
            event_type="policy_test_failed" if severity == "warning" else "policy_test_passed",
        )

    first = e(a, start + timedelta(minutes=1))
    second = e(a, start + timedelta(minutes=4, seconds=59))
    results = list(
        core.correlate(
            [rule],
            [first, e(b, start), e(a, start, "info"), second, e(a, start + timedelta(minutes=5))],
        )
    )
    assert len(results) == 1
    assert results[0].count == 2 and results[0].evidence == [first, second]
    assert results[0].asset_id == a and results[0].start == start
    assert core.bucket_start(start.astimezone(timezone(timedelta(hours=3))), 5) == start
    rule.enabled = False
    assert list(core.correlate([rule], [first, second])) == []


@requires_db
def test_rule_revision_conflict_and_history(identity):
    client, _ = identity
    _, t, org, _, _, rule = prepare(client)
    path = org + "/detections/rules/" + rule["id"]
    original = call(client, "GET", path + "/history", t).json()
    assert original["current_version"] == 1
    r = call(client, "PATCH", path, t, json={**RULE, "expected_version": 1})
    assert r.status_code == 200 and r.json()["revision"] == 1
    r = call(client, "PATCH", path, t, json={**RULE, "name": "New name", "expected_version": 1})
    assert r.status_code == 200 and r.json()["revision"] == 2
    assert call(client, "PATCH", path, t, json={**RULE, "expected_version": 1}).status_code == 409
    history = call(client, "GET", path + "/history", t).json()
    assert [r["revision"] for r in history["revisions"]] == [2, 1]
    assert history["revisions"][1] == original["revisions"][0]
    assert (
        call(client, "GET", org + "/detections/rules?limit=1", t).json()["items"][0]["name"]
        == "New name"
    )


@requires_db
def test_evaluate_idempotency_evidence_and_alert_lifecycle(identity):
    client, _ = identity
    _, token, org, asset, agent, rule = prepare(client)
    first = evaluate(client, org, token)
    assert (first["scanned_events"], first["created_alerts"], first["matched_windows"]) == (3, 1, 1)
    second = evaluate(client, org, token)
    assert second["created_alerts"] == 0 and second["existing_alerts"] == 1
    alerts = listed(client, org, token)
    assert len(alerts) == 1
    item = alerts[0]
    assert item["asset_id"] == asset["id"] and item["rule_id"] == rule["id"]
    assert item["matched_count"] == item["threshold"] == 2 and item["synthetic"]
    path = org + "/alerts/" + item["id"]
    detail = call(client, "GET", path, token).json()
    assert len(detail["evidence"]) == 2
    assert all(e["retained"] and e["agent_id"] == agent["agent_id"] for e in detail["evidence"])
    assert {e["event_type"] for e in detail["evidence"]} == {
        "integrity_test_failed",
        "policy_test_failed",
    }
    stats = call(client, "GET", org + "/alerts/summary", token).json()
    assert stats["open"] == stats["high_unresolved"] == 1
    assert call(client, "GET", org + "/dashboard/summary", token).json()["telemetry"][
        "threats"
    ] == {"status": "synthetic_alerts", "count": 1}
    for suffix, expected in [
        ("?severity=high", 1),
        ("?state=resolved", 0),
        ("?search=Synthetic", 1),
        ("?search=%25", 0),
    ]:
        assert len(call(client, "GET", org + "/alerts" + suffix, token).json()["items"]) == expected
    transition = path + "/transition"
    assert (
        call(
            client, "POST", transition, token, json={"action": "resolve", "expected_version": 1}
        ).status_code
        == 409
    )
    r = call(
        client, "POST", transition, token, json={"action": "acknowledge", "expected_version": 1}
    )
    assert r.status_code == 200 and r.json()["state"] == "acknowledged" and r.json()["version"] == 2
    assert (
        call(
            client, "POST", transition, token, json={"action": "resolve", "expected_version": 1}
        ).status_code
        == 409
    )
    r = call(client, "POST", transition, token, json={"action": "resolve", "expected_version": 2})
    assert r.status_code == 200 and r.json()["state"] == "resolved" and r.json()["version"] == 3
    assert evaluate(client, org, token)["created_alerts"] == 0
    assert (
        call(client, "GET", org + "/dashboard/summary", token).json()["telemetry"]["threats"][
            "count"
        ]
        == 0
    )
    assert call(client, "GET", path, token).json()["evidence"] == detail["evidence"]
    audit_rows = call(client, "GET", org + "/audit-events", token).json()["items"]
    actions = [e["action"] for e in audit_rows]
    assert actions.count("detections.alerts_generated") == 1
    assert "detections.alert_acknowledged" in actions and "detections.alert_resolved" in actions


@requires_db
def test_evaluation_concurrency_and_version_snapshot(identity):
    client, _ = identity
    _, token, org, _, _, rule = prepare(client)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: evaluate(client, org, token), range(2)))
    assert sorted(r["created_alerts"] for r in responses) == [0, 1]
    path = org + "/detections/rules/" + rule["id"]

    def revise(name):
        return call(
            client, "PATCH", path, token, json={**RULE, "name": name, "expected_version": 1}
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        edits = list(pool.map(revise, ["Revision Alpha", "Revision Beta"]))
    assert sorted(r.status_code for r in edits) == [200, 409]
    assert evaluate(client, org, token)["created_alerts"] == 1
    records = sorted(listed(client, org, token), key=lambda a: a["rule_version"])
    assert [r["rule_version"] for r in records] == [1, 2]
    assert records[0]["rule_name"] == RULE["name"]
    assert records[1]["rule_name"] in ["Revision Alpha", "Revision Beta"]
    assert (
        call(
            client, "PATCH", path, token, json={**RULE, "enabled": False, "expected_version": 2}
        ).status_code
        == 200
    )
    r = evaluate(client, org, token)
    assert r["enabled_rules"] == 0 and r["created_alerts"] == 0


@requires_db
def test_bounded_evaluation_rule_revision_and_alert_quota(identity, monkeypatch):
    client, _ = identity
    _, token, org, _, _, rule = prepare(client)
    monkeypatch.setattr(core, "RULE_LIMIT", 2)
    monkeypatch.setattr(core, "ALERT_LIMIT", 2)
    monkeypatch.setattr(core, "RUN_LIMIT", 1)
    monkeypatch.setattr(core, "REVISION_LIMIT", 3)
    another = create(client, org, token, name="Other rule", threshold=1)
    assert call(client, "POST", org + "/detections/rules", token, json=RULE).status_code == 409
    first = evaluate(client, org, token)
    assert first["created_alerts"] == 1 and first["more_pending"] and not first["quota_reached"]
    second = evaluate(client, org, token)
    assert second["created_alerts"] == 1 and second["quota_reached"]
    path = org + "/detections/rules/" + another["id"]
    assert (
        call(client, "PATCH", path, token, json={**RULE, "expected_version": 1}).status_code == 200
    )
    result = evaluate(client, org, token)
    assert result["created_alerts"] == 0 and result["more_pending"] and result["quota_reached"]
    assert (
        call(
            client, "PATCH", path, token, json={**RULE, "name": "New", "expected_version": 2}
        ).status_code
        == 409
    )
    assert (
        call(
            client, "PATCH", path, token, json={**RULE, "enabled": False, "expected_version": 2}
        ).status_code
        == 200
    )
    assert (
        call(
            client, "PATCH", path, token, json={**RULE, "enabled": True, "expected_version": 3}
        ).status_code
        == 409
    )
    assert len(listed(client, org, token)) == 2


@requires_db
def test_detection_retention_evidence_survives_and_old_events_expire(identity, monkeypatch):
    client, _ = identity
    _, token, org, _, agent, _ = prepare(client)
    engine = create_engine(OWNER_DB, hide_parameters=True)
    original_time = datetime.now(UTC) - timedelta(days=31)
    try:
        with engine.begin() as db:
            db.execute(
                text("UPDATE security_events SET received_at=:at WHERE agent_id=:agent"),
                {"at": original_time, "agent": agent["agent_id"]},
            )
        # Current-time evaluation ignores aged events.
        assert evaluate(client, org, token)["created_alerts"] == 0
        # Model a historical evaluation before the event reached retention age.
        with monkeypatch.context() as m:
            m.setattr(core, "db_now", lambda db: original_time + timedelta(seconds=1))
            assert evaluate(client, org, token)["created_alerts"] == 1
        item = listed(client, org, token)[0]
        path = org + "/alerts/" + item["id"]
        before = call(client, "GET", path, token).json()
        assert all(e["retained"] for e in before["evidence"])
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE endpoint_agents SET enrolled_at=now()-interval '40 days', "
                    "credential_expires_at=now()-interval '1 day' WHERE id=:agent"
                ),
                {"agent": agent["agent_id"]},
            )
        purge = call(client, "POST", org + "/events/retention/purge", token, json={"confirm": True})
        assert purge.status_code == 200 and purge.json()["deleted"] == 3
        after = call(client, "GET", path, token).json()
        assert after["state"] == "open"
        assert after["evidence"] == [{**e, "retained": False} for e in before["evidence"]]
        assert evaluate(client, org, token)["created_alerts"] == 0
    finally:
        engine.dispose()


@requires_db
def test_detection_rbac_tenant_and_machine_rls(identity):
    client, _ = identity
    owner, token, org, _, agent, rule = prepare(client)
    evaluate(client, org, token)
    alert = listed(client, org, token)[0]
    _, foreign_token, foreign_org, _, _, foreign_rule = prepare(client)
    evaluate(client, foreign_org, foreign_token)
    foreign_alert = listed(client, foreign_org, foreign_token)[0]
    assert call(client, "GET", foreign_org + "/alerts", token).status_code == 404
    assert call(client, "GET", org + "/alerts/" + foreign_alert["id"], token).status_code == 404
    assert (
        call(
            client, "GET", org + "/detections/rules/" + foreign_rule["id"] + "/history", token
        ).status_code
        == 404
    )
    org_id = UUID(org.split("/")[-1])
    for role in ("viewer", "auditor", "analyst", "admin"):
        member, email = register(client, role)
        invite = invitation(client, token, str(org_id), email, role)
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
        assert call(client, "GET", org + "/alerts", mt).status_code == (
            403 if role == "viewer" else 200
        )
        assert call(client, "GET", org + "/detections/rules", mt).status_code == (
            403 if role == "viewer" else 200
        )
        assert call(
            client, "POST", org + "/detections/rules", mt, json={**RULE, "name": "Admin rule"}
        ).status_code == (201 if role == "admin" else 403)
        assert call(client, "POST", org + "/detections/evaluate", mt).status_code == (
            200 if role in ("analyst", "admin") else 403
        )
        if role == "viewer":
            assert call(client, "GET", org + "/dashboard/summary", mt).json()["telemetry"][
                "threats"
            ] == {"status": "restricted", "count": None}
        if role in ("viewer", "auditor"):
            assert (
                call(
                    client,
                    "POST",
                    org + "/alerts/" + alert["id"] + "/transition",
                    mt,
                    json={"action": "acknowledge", "expected_version": 1},
                ).status_code
                == 403
            )
        if role == "analyst":
            assert (
                call(
                    client,
                    "POST",
                    org + "/alerts/" + alert["id"] + "/transition",
                    mt,
                    json={"action": "acknowledge", "expected_version": 1},
                ).status_code
                == 200
            )
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            for table in (
                "detection_rules",
                "detection_rule_revisions",
                "security_alerts",
                "alert_evidence",
            ):
                assert db.scalar(text(f"SELECT count(*) FROM {table}")) == 0
            set_agent_lookup(db, agent_hash=token_hash(agent["credential"]))
            set_tenant(db, org_id)
            for table in (
                "detection_rules",
                "detection_rule_revisions",
                "security_alerts",
                "alert_evidence",
            ):
                assert db.scalar(text(f"SELECT count(*) FROM {table}")) == 0
            db.rollback()
            set_identity(db, UUID(owner["user"]["id"]), owner["user"]["email"])
            set_tenant(db, org_id)
            assert (
                db.scalar(
                    text("SELECT count(*) FROM security_alerts WHERE id=:id"),
                    {"id": foreign_alert["id"]},
                )
                == 0
            )
            assert (
                db.scalar(
                    text("SELECT count(*) FROM detection_rules WHERE id=:id"), {"id": rule["id"]}
                )
                == 1
            )
            with pytest.raises(DBAPIError):
                with db.begin_nested():
                    db.execute(text("UPDATE detection_rule_revisions SET name='tampered'"))
            with pytest.raises(DBAPIError):
                with db.begin_nested():
                    db.execute(text("UPDATE security_alerts SET matched_count=1"))
            with pytest.raises(DBAPIError):
                with db.begin_nested():
                    db.execute(text("DELETE FROM alert_evidence"))
    finally:
        engine.dispose()


@requires_db
def test_evaluation_throttle_and_production_gate(identity, monkeypatch):
    client, app = identity
    _, token, org, _, _, _ = prepare(client)
    for _ in range(6):
        assert call(client, "POST", org + "/detections/evaluate", token).status_code == 200
    assert call(client, "POST", org + "/detections/evaluate", token).status_code == 429
    monkeypatch.setattr(app.state.settings, "environment", "production")
    assert call(client, "POST", org + "/detections/evaluate", token).status_code == 503
