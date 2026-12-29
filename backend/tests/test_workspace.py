import os
from datetime import UTC, datetime
from uuid import UUID

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.tenant import set_identity, set_tenant
from app.services.workspace.core import window_start
from tests.test_identity import call, invitation, orgs, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE, reason="Dedicated restricted runtime DB required")


def endpoint(org, path):
    return f"/organizations/{org}{path}"


def workspace(client, account, path, method="GET", **kwargs):
    token = account["access_token"]
    org = orgs(client, token)[0]["id"]
    return call(client, method, endpoint(org, path), token, **kwargs)


def test_dashboard_measures_identity_without_fake_telemetry(identity):
    client, _ = identity
    owner, _ = register(client, "Owner", "Dashboard org")
    token = owner["access_token"]
    org = orgs(client, token)[0]["id"]
    result = call(client, "GET", endpoint(org, "/dashboard/summary"), token)
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["organization_id"] == org
    assert body["posture"] == {
        "total_members": 1,
        "active_members": 1,
        "mfa_enabled_members": 0,
        "mfa_coverage_percent": 0.0,
        "privileged_members": 1,
        "privileged_without_mfa": 1,
        "pending_invitations": 0,
    }
    assert body["window_days"] == 7 and len(body["activity"]["series"]) == 7
    assert body["activity"]["event_count"] == 1
    assert body["activity"]["recent"][0]["action"] == "organization.created"
    assert body["telemetry"]["assets"] == {"status": "inventory_only", "count": 0}
    assert body["telemetry"]["endpoints"] == {"status": "heartbeat_only", "count": 0}
    assert body["telemetry"]["events"] == {"status": "synthetic_only", "count": 0}
    assert body["telemetry"]["network"] == {"status": "synthetic_only", "count": 0}
    assert body["telemetry"]["vulnerabilities"] == {"status": "synthetic_only", "count": 0}
    assert body["telemetry"]["intelligence"] == {"status": "synthetic_only", "count": 0}
    assert body["telemetry"]["threats"] == {"status": "synthetic_alerts", "count": 0}
    assert all(
        m == {"status": "not_connected", "count": None}
        for key, m in body["telemetry"].items()
        if key
        not in (
            "assets",
            "endpoints",
            "events",
            "threats",
            "network",
            "vulnerabilities",
            "intelligence",
        )
    )
    assert sum(p["count"] for p in body["activity"]["series"]) == 1
    long = call(client, "GET", endpoint(org, "/dashboard/summary?window_days=30"), token)
    assert long.status_code == 200 and len(long.json()["activity"]["series"]) == 30
    assert (
        call(client, "GET", endpoint(org, "/dashboard/summary?window_days=8"), token).status_code
        == 422
    )


def test_setting_versions_defaults_and_permission_checks(identity):
    client, _ = identity
    owner, _ = register(client, "Owner", "Settings org")
    token = owner["access_token"]
    org = orgs(client, token)[0]["id"]
    path = endpoint(org, "/settings")
    initial = call(client, "GET", path, token).json()
    assert initial["version"] == 0 and initial["timezone"] == "UTC"
    assert initial["updated_at"] is None
    payload = {"timezone": "Africa/Nairobi", "dashboard_window_days": 30, "expected_version": 0}
    changed = call(client, "PATCH", path, token, json=payload)
    assert changed.status_code == 200, changed.text
    assert changed.json()["version"] == 1 and changed.json()["timezone"] == "Africa/Nairobi"
    stale = call(client, "PATCH", path, token, json=payload)
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "settings_conflict"
    invalid = call(
        client,
        "PATCH",
        path,
        token,
        json={**payload, "timezone": "Mars/Olympus", "expected_version": 1},
    )
    assert invalid.status_code == 422
    summary = call(client, "GET", endpoint(org, "/dashboard/summary"), token).json()
    assert summary["window_days"] == 30 and summary["timezone"] == "Africa/Nairobi"
    assert summary["activity"]["event_count"] == 2
    viewer, email = register(client, "Viewer")
    invite = invitation(client, token, org, email, "viewer")
    vtoken = viewer["access_token"]
    assert (
        call(
            client,
            "POST",
            "/organizations/invitations/accept",
            vtoken,
            json={"token": invite["token"]},
        ).status_code
        == 200
    )
    assert call(client, "GET", path, vtoken).status_code == 200
    assert (
        call(client, "PATCH", path, vtoken, json={**payload, "expected_version": 1}).status_code
        == 403
    )
    view = call(client, "GET", endpoint(org, "/dashboard/summary"), vtoken).json()
    assert view["posture"] is None and view["activity"] is None
    assert call(client, "GET", endpoint(org, "/audit-events"), vtoken).status_code == 403


def test_private_preferences_and_membership_cascade(identity):
    client, _ = identity
    owner, email_owner = register(client, "Owner", "Preferences")
    otoken = owner["access_token"]
    org = orgs(client, otoken)[0]["id"]
    viewer, email_viewer = register(client, "Viewer")
    vtoken = viewer["access_token"]
    inv = invitation(client, otoken, org, email_viewer, "viewer")
    assert (
        call(
            client,
            "POST",
            "/organizations/invitations/accept",
            vtoken,
            json={"token": inv["token"]},
        ).status_code
        == 200
    )
    path = endpoint(org, "/preferences/me")
    assert call(client, "GET", path, vtoken).json()["theme"] == "dark"
    payload = {
        "theme": "light",
        "in_app_notifications": False,
        "email_digest": True,
        "expected_version": 0,
    }
    changed = call(client, "PATCH", path, vtoken, json=payload)
    assert changed.status_code == 200, changed.text
    assert changed.json()["notification_delivery_enabled"] is False
    assert changed.json()["version"] == 1 and changed.json()["theme"] == "light"
    assert call(client, "PATCH", path, vtoken, json=payload).status_code == 409
    assert call(client, "GET", path, otoken).json()["theme"] == "dark"
    assert (
        call(
            client, "PATCH", path, vtoken, json={**payload, "user_id": owner["user"]["id"]}
        ).status_code
        == 422
    )
    engine = create_engine(DATABASE, hide_parameters=True, pool_size=1)
    try:
        with Session(engine) as db:
            set_identity(db, UUID(owner["user"]["id"]), email_owner)
            set_tenant(db, UUID(org))
            assert db.execute(text("SELECT * FROM member_preferences")).all() == []
            # The owner cannot use their scoped DB context to alter a different user's preferences.
            assert db.execute(text("UPDATE member_preferences SET theme='system'")).rowcount == 0
            db.commit()
        with Session(engine) as db:
            assert db.execute(text("SELECT * FROM member_preferences")).all() == []
        assert (
            call(
                client, "DELETE", endpoint(org, f"/members/{viewer['user']['id']}"), otoken
            ).status_code
            == 204
        )
        assert call(client, "GET", path, vtoken).status_code == 404
        # Re-invite the same account: a preference from a removed membership does not persist.
        new = invitation(client, otoken, org, email_viewer, "viewer")
        assert (
            call(
                client,
                "POST",
                "/organizations/invitations/accept",
                vtoken,
                json={"token": new["token"]},
            ).status_code
            == 200
        )
        assert call(client, "GET", path, vtoken).json()["version"] == 0
    finally:
        engine.dispose()


def test_cross_tenant_dashboard_settings_and_raw_audit_fences(identity):
    client, _ = identity
    a, email = register(client, "A User", "Org A")
    b, _ = register(client, "B User", "Org B")
    at, bt = a["access_token"], b["access_token"]
    aid, bid = [orgs(client, t)[0]["id"] for t in (at, bt)]
    cfg = {"timezone": "UTC", "dashboard_window_days": 90, "expected_version": 0}
    assert call(client, "PATCH", endpoint(bid, "/settings"), bt, json=cfg).status_code == 200
    for suffix in ("/dashboard/summary", "/settings", "/preferences/me", "/audit-events"):
        assert call(client, "GET", endpoint(bid, suffix), at).status_code == 404
        assert call(client, "GET", endpoint(bid, suffix)).status_code == 401
    assert call(client, "PATCH", endpoint(bid, "/settings"), at, json=cfg).status_code == 404
    body = call(client, "GET", endpoint(aid, "/dashboard/summary"), at).json()
    assert body["activity"]["event_count"] == 1
    assert not any(e["actor_name"] == "B User" for e in body["activity"]["recent"])
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            assert db.execute(text("SELECT * FROM identity_audit_events")).all() == []
            set_identity(db, UUID(a["user"]["id"]), email)
            set_tenant(db, UUID(aid))
            assert set(db.scalars(text("SELECT organization_id FROM identity_audit_events"))) == {
                UUID(aid)
            }
            assert db.execute(text("SELECT * FROM organization_settings")).all() == []
            with pytest.raises(DBAPIError):
                db.execute(
                    text("INSERT INTO organization_settings(organization_id) VALUES (:oid)"),
                    {"oid": bid},
                )
            db.rollback()
            set_identity(db, UUID(a["user"]["id"]), email)
            set_tenant(db, UUID(aid))
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE identity_audit_events SET action='changed'"))
    finally:
        engine.dispose()


def test_audit_paging_and_role_views(identity):
    client, _ = identity
    owner, _ = register(client, "Owner", "Audits")
    t = owner["access_token"]
    org = orgs(client, t)[0]["id"]
    auditor, email = register(client, "Auditor")
    analyst, analyst_email = register(client, "Analyst")
    for account, mail, role in [(auditor, email, "auditor"), (analyst, analyst_email, "analyst")]:
        inv = invitation(client, t, org, mail, role)
        assert (
            call(
                client,
                "POST",
                "/organizations/invitations/accept",
                account["access_token"],
                json={"token": inv["token"]},
            ).status_code
            == 200
        )
    audit = call(
        client, "GET", endpoint(org, "/audit-events?limit=2&window_days=7"), auditor["access_token"]
    )
    assert audit.status_code == 200, audit.text
    assert len(audit.json()["items"]) == 2 and audit.json()["has_more"]
    second = call(
        client, "GET", endpoint(org, "/audit-events?limit=2&offset=2"), auditor["access_token"]
    ).json()
    assert {a["id"] for a in audit.json()["items"]}.isdisjoint(e["id"] for e in second["items"])
    assert call(client, "GET", endpoint(org, "/audit-events?limit=101"), t).status_code == 422
    analyst_view = call(
        client, "GET", endpoint(org, "/dashboard/summary"), analyst["access_token"]
    ).json()
    assert analyst_view["posture"]["total_members"] == 3 and analyst_view["activity"] is None


def test_calendar_window_respects_local_midnight():
    as_of = datetime(2026, 12, 28, 1, 5, tzinfo=UTC)
    assert window_start(as_of, "Africa/Nairobi", 7) == datetime(2026, 12, 21, 21, 0, tzinfo=UTC)
