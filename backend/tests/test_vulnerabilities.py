import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.db.tenant import set_agent_lookup, set_identity, set_network_lookup, set_tenant
from app.schemas.vulnerabilities import AssessmentInput, RemediationInput
from app.services.vulnerabilities import core
from tests.test_assets import BASE, approver_payload, create, setup
from tests.test_identity import call, invitation, register

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
OWNER_DB = os.getenv("CS_TEST_OWNER_DATABASE_URL")
requires_db = pytest.mark.skipif(not DATABASE or not OWNER_DB, reason="Dedicated DB required")
KINDS = ["backup_validation_fixture", "patch_review_fixture", "documentation_fixture"]


def payload(asset, approval, **updates):
    return {
        "asset_id": asset["id"],
        "authorization_id": approval["id"],
        "expected_version": asset["version"],
        "synthetic": True,
        "consent_confirmed": True,
        "findings": KINDS,
        **updates,
    }


def prepare(client, owner=None, assets=None, environment="test", **approval_changes):
    if owner is None:
        owner, _, assets = setup(client)
    t = owner["access_token"]
    asset = create(
        client,
        assets,
        t,
        environment=environment,
        name="Vulnerability lab server",
        category="server",
    )
    p = call(
        client,
        "POST",
        assets + "/" + asset["id"] + "/authorizations",
        t,
        json=approver_payload(
            **{
                "scope": "vulnerability_assessment",
                "purpose": "Authorized synthetic vulnerability lab",
                "evidence_reference": "LAB-VULN-1",
                **approval_changes,
            }
        ),
    )
    assert p.status_code == 201, p.text
    return owner, assets, asset, p.json(), assets.removesuffix("/assets") + "/vulnerabilities"


def recorded(client, owner=None, assets=None, kinds=None):
    owner, assets, asset, approval, path = prepare(client, owner, assets)
    t = owner["access_token"]
    r = call(
        client,
        "POST",
        path + "/assessments",
        t,
        json=payload(asset, approval, findings=kinds or KINDS),
    )
    assert r.status_code == 200, r.text
    return owner, assets, asset, approval, path, r.json()["assessment"]


def transition(client, path, t, finding, action, version, note="Synthetic lab update"):
    return call(
        client,
        "POST",
        path + "/findings/" + finding + "/transition",
        t,
        json={"action": action, "expected_version": version, "note": note},
    )


def basic():
    return payload({"id": str(uuid4()), "version": 1}, {"id": str(uuid4())})


@pytest.mark.parametrize(
    "bad",
    [
        {"synthetic": False},
        {"synthetic": "true"},
        {"synthetic": 1},
        {"consent_confirmed": False},
        {"consent_confirmed": "true"},
        {"findings": []},
        {"findings": ["real_cve"]},
        {"findings": [KINDS[0], KINDS[0]]},
        {"findings": KINDS * 3},
        {"findings": [{"type": KINDS[0], "severity": "critical"}]},
        {"expected_version": True},
        {"asset_id": "invalid"},
        {"severity": "critical"},
        {"raw_report": "private data"},
        {"created_at": "2026-12-01T00:00:00Z"},
    ],
)
def test_assessment_schema_rejects_unsupported(bad):
    with pytest.raises(ValidationError):
        AssessmentInput.model_validate({**basic(), **bad})


@pytest.mark.parametrize(
    "bad",
    [
        {"action": "reopen"},
        {"action": "exploit"},
        {"expected_version": True},
        {"expected_version": 5},
        {"note": "\ntext\nline"},
        {"note": "ab"},
        {"note": "x" * 251},
        {"severity": "high"},
    ],
)
def test_remediation_schema(bad):
    with pytest.raises(ValidationError):
        RemediationInput.model_validate(
            {"action": "start", "expected_version": 1, "note": "Lab note", **bad}
        )


def test_fixed_catalog():
    entries = core.catalog()
    assert len(entries) == 6
    assert {e.severity for e in entries} == {"critical", "high", "medium", "low"}
    assert {e.target_days for e in entries} == {7, 14, 30, 90}
    assert len(AssessmentInput.model_validate(basic()).findings) == 3


@requires_db
def test_assessment_record_retry_filters_and_summary(identity):
    client, _ = identity
    owner, assets, asset, approval, path = prepare(client)
    t = owner["access_token"]
    assert (
        call(client, "GET", path + "/eligible", t).json()["items"][0]["authorization_id"]
        == approval["id"]
    )
    body = payload(asset, approval)
    created = call(client, "POST", path + "/assessments", t, json=body)
    assert created.status_code == 200, created.text
    result = created.json()
    assert not result["duplicate"]
    a = result["assessment"]
    assert a["asset_id"] == asset["id"] and a["asset_version"] == 1
    assert a["finding_count"] == 3 and a["closed_count"] == 0 and a["authorization_current"]
    assert call(client, "GET", path + "/eligible", t).json()["items"] == []
    retry = call(
        client, "POST", path + "/assessments", t, json={**body, "findings": list(reversed(KINDS))}
    )
    assert (
        retry.status_code == 200
        and retry.json()["duplicate"]
        and retry.json()["assessment"]["id"] == a["id"]
    )
    assert (
        call(
            client, "POST", path + "/assessments", t, json={**body, "findings": KINDS[:1]}
        ).status_code
        == 409
    )
    stats = call(client, "GET", path + "/summary", t).json()
    assert (
        stats["assessments"],
        stats["total"],
        stats["open"],
        stats["overdue"],
        stats["critical"],
        stats["high"],
        stats["medium"],
        stats["low"],
    ) == (1, 3, 3, 0, 1, 1, 0, 1)
    assert stats["live_assessment"] is False and stats["purge_eligible"] == 0
    page = call(
        client, "GET", path + "/findings?severity=high&state=open&search=component", t
    ).json()
    assert len(page["items"]) == 1
    f = page["items"][0]
    assert (
        f["fixture_type"] == "patch_review_fixture"
        and f["asset_name"] == asset["name"]
        and f["synthetic"]
    )
    assert datetime.fromisoformat(f["due_at"]) - datetime.fromisoformat(
        f["created_at"]
    ) == timedelta(days=14)
    assert not call(client, "GET", path + "/findings?search=%25", t).json()["items"]
    assert (
        len(call(client, "GET", path + "/findings?assessment_id=" + a["id"], t).json()["items"])
        == 3
    )
    assert len(call(client, "GET", path + "/findings?overdue=false", t).json()["items"]) == 3
    assert not call(client, "GET", path + "/findings?overdue=true", t).json()["items"]
    x = call(client, "GET", path + "/findings?limit=1", t).json()
    y = call(client, "GET", path + "/findings?limit=1&offset=1", t).json()
    assert x["has_more"] and x["items"][0]["id"] != y["items"][0]["id"]
    assert (
        call(client, "GET", path + "/assessments?search=LAB-VULN", t).json()["items"][0]["id"]
        == a["id"]
    )
    detail = call(client, "GET", path + "/findings/" + f["id"], t).json()
    assert len(detail["history"]) == 1 and detail["history"][0]["state"] == "open"
    org = assets.removesuffix("/assets")
    dash = call(client, "GET", org + "/dashboard/summary", t).json()["telemetry"]
    assert dash["vulnerabilities"] == {"status": "synthetic_only", "count": 3}
    assert dash["events"]["count"] == dash["threats"]["count"] == dash["network"]["count"] == 0
    audit = call(client, "GET", org + "/audit-events", t).json()["items"]
    assert sum(r["action"] == "vulnerabilities.assessment_recorded" for r in audit) == 1


@requires_db
def test_remediation_transitions_and_history(identity):
    client, _ = identity
    owner, assets, _, _, path, a = recorded(client, kinds=KINDS[:1])
    t = owner["access_token"]
    f = call(client, "GET", path + "/findings", t).json()["items"][0]
    fid = f["id"]
    assert transition(client, path, t, fid, "close", 1).status_code == 409
    assert transition(client, path, t, fid, "start", 2).status_code == 409
    for version, action, state in [
        (1, "start", "in_progress"),
        (2, "record_remediated", "remediated"),
        (3, "close", "closed"),
    ]:
        result = transition(
            client, path, t, fid, action, version, now_note := f"Lab step {version}"
        )
        assert result.status_code == 200, result.text
        row = result.json()
        assert row["state"] == state and row["version"] == version + 1
        assert row["history"][-1]["note"] == now_note
        assert row["history"][-1]["recorded_by"] == owner["user"]["id"]
        assert len(row["history"]) == version + 1
        assert transition(client, path, t, fid, action, version).status_code == 409
    assert transition(client, path, t, fid, "start", 4).status_code == 409
    stats = call(client, "GET", path + "/summary", t).json()
    assert stats["closed"] == 1 and stats["critical"] == 0 and stats["open"] == 0
    assert call(client, "GET", path + "/assessments", t).json()["items"][0]["closed_count"] == 1
    assert (
        call(client, "GET", assets.removesuffix("/assets") + "/dashboard/summary", t).json()[
            "telemetry"
        ]["vulnerabilities"]["count"]
        == 0
    )
    assert a["id"] == row["assessment_id"]


@requires_db
def test_eligibility_and_limits(identity, monkeypatch):
    client, _ = identity
    owner, assets, wrong, p, path = prepare(client, scope="endpoint_telemetry")
    t = owner["access_token"]
    assert call(client, "POST", path + "/assessments", t, json=payload(wrong, p)).status_code == 409
    _, _, prod, p, _ = prepare(client, owner, assets, environment="production")
    assert call(client, "POST", path + "/assessments", t, json=payload(prod, p)).status_code == 409
    _, _, future, p, _ = prepare(
        client, owner, assets, valid_from=(datetime.now(UTC) + timedelta(days=1)).isoformat()
    )
    assert (
        call(client, "POST", path + "/assessments", t, json=payload(future, p)).status_code == 409
    )
    _, _, lab, p, _ = prepare(client, owner, assets)
    assert call(client, "GET", path + "/eligible", t).json()["items"][0]["asset_id"] == lab["id"]
    assert (
        call(
            client, "POST", path + "/assessments", t, json=payload(lab, p, expected_version=2)
        ).status_code
        == 409
    )
    assert (
        call(
            client, "POST", path + "/assessments", t, json=payload(lab, p, consent_confirmed=False)
        ).status_code
        == 422
    )
    monkeypatch.setattr(core, "FINDING_LIMIT", 2)
    assert call(client, "POST", path + "/assessments", t, json=payload(lab, p)).status_code == 409
    assert call(client, "GET", path + "/summary", t).json()["total"] == 0
    monkeypatch.setattr(core, "ASSESSMENT_LIMIT", 1)
    assert (
        call(
            client, "POST", path + "/assessments", t, json=payload(lab, p, findings=KINDS[:1])
        ).status_code
        == 200
    )
    _, _, lab2, p2, _ = prepare(client, owner, assets)
    assert (
        call(
            client, "POST", path + "/assessments", t, json=payload(lab2, p2, findings=KINDS[:1])
        ).status_code
        == 409
    )


@requires_db
@pytest.mark.parametrize("invalidation", ["edit", "approval_revoke", "expiry", "archive"])
def test_scope_changes_block_new_records_not_historical_review(identity, invalidation):
    client, _ = identity
    owner, assets, asset, approval, path, a = recorded(client, kinds=KINDS[:1])
    t = owner["access_token"]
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
            json={"expected_version": 1, "reason": "Permission withdrawn"},
        )
    elif invalidation == "archive":
        r = call(client, "POST", asset_path + "/archive", t, json={"expected_version": 1})
    else:
        engine = create_engine(OWNER_DB, hide_parameters=True)
        with engine.begin() as db:
            db.execute(
                text(
                    "UPDATE asset_authorizations SET valid_from=now()-interval '2 days', "
                    "expires_at=now()-interval '1 day' WHERE id=:id"
                ),
                {"id": approval["id"]},
            )
        engine.dispose()
        r = None
    if r is not None:
        assert r.status_code == 200, r.text
    assert (
        call(
            client,
            "POST",
            path + "/assessments",
            t,
            json=payload(asset, approval, findings=KINDS[:1]),
        ).status_code
        == 409
    )
    f = call(client, "GET", path + "/findings", t).json()["items"][0]
    assert not f["authorization_current"] and f["asset_name"] == asset["name"]
    assert f["assessment_id"] == a["id"]
    assert transition(client, path, t, f["id"], "start", 1).status_code == 200


@requires_db
def test_concurrent_record_and_transition(identity, monkeypatch):
    client, _ = identity
    owner, assets, asset, p, path = prepare(client)
    t = owner["access_token"]
    body = payload(asset, p, findings=KINDS[:1])
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(lambda _: call(client, "POST", path + "/assessments", t, json=body), range(2))
        )
    assert sorted(r.json()["duplicate"] for r in results) == [False, True]
    assert results[0].json()["assessment"]["id"] == results[1].json()["assessment"]["id"]
    f = call(client, "GET", path + "/findings", t).json()["items"][0]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(lambda _: transition(client, path, t, f["id"], "start", 1), range(2))
        )
    assert sorted(r.status_code for r in results) == [200, 409]
    monkeypatch.setattr(core, "FINDING_LIMIT", 2)
    _, _, asset2, p2, _ = prepare(client, owner, assets)
    _, _, asset3, p3, _ = prepare(client, owner, assets)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda b: call(client, "POST", path + "/assessments", t, json=b),
                [payload(asset2, p2, findings=KINDS[:1]), payload(asset3, p3, findings=KINDS[:1])],
            )
        )
    assert sorted(r.status_code for r in results) == [200, 409]


@requires_db
def test_tenant_roles_and_RLS(identity):
    client, _ = identity
    owner, assets, asset, p, path, a = recorded(client, kinds=KINDS[:1])
    t = owner["access_token"]
    org_id = UUID(assets.removesuffix("/assets").split("/")[-1])
    foreign, _, foreign_asset, foreign_p, foreign_path, foreign_a = recorded(
        client, kinds=KINDS[:1]
    )
    ft = foreign["access_token"]
    f = call(client, "GET", path + "/findings", t).json()["items"][0]
    foreign_f = call(client, "GET", foreign_path + "/findings", ft).json()["items"][0]
    assert call(client, "GET", path + "/findings", ft).status_code == 404
    assert call(client, "GET", path + "/findings/" + foreign_f["id"], t).status_code == 404
    assert (
        call(
            client, "POST", path + "/assessments", t, json=payload(foreign_asset, foreign_p)
        ).status_code
        == 409
    )
    assert not call(client, "GET", path + "/findings?assessment_id=" + foreign_a["id"], t).json()[
        "items"
    ]
    for role in ("viewer", "auditor", "analyst", "admin"):
        user, email = register(client, role)
        mt = user["access_token"]
        invite = invitation(client, t, str(org_id), email, role)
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
        assert call(client, "GET", path + "/findings", mt).status_code == (
            403 if role == "viewer" else 200
        )
        assert call(client, "GET", path + "/eligible", mt).status_code == (
            200 if role == "admin" else 403
        )
        assert call(
            client, "POST", path + "/assessments", mt, json=payload(asset, p, findings=KINDS[:1])
        ).status_code == (200 if role == "admin" else 403)
        assert call(
            client, "POST", path + "/retention/purge", mt, json={"confirm": True}
        ).status_code == (200 if role == "admin" else 403)
        if role == "viewer":
            dash = call(
                client, "GET", assets.removesuffix("/assets") + "/dashboard/summary", mt
            ).json()
            assert dash["telemetry"]["vulnerabilities"] == {"status": "restricted", "count": None}
        if role == "analyst":
            assert transition(client, path, mt, f["id"], "start", 1).status_code == 200
            assert transition(client, path, mt, f["id"], "record_remediated", 2).status_code == 200
            assert transition(client, path, mt, f["id"], "close", 3).status_code == 403
        if role == "admin":
            assert transition(client, path, mt, f["id"], "close", 3).status_code == 200
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            for machine in (
                lambda: set_agent_lookup(db, agent_hash="test"),
                lambda: set_network_lookup(db, "test"),
            ):
                machine()
                set_tenant(db, org_id)
                for table in (
                    "vulnerability_assessments",
                    "vulnerability_findings",
                    "vulnerability_remediation_revisions",
                ):
                    assert db.scalar(text("SELECT count(*) FROM " + table)) == 0
                db.rollback()
            set_identity(db, UUID(owner["user"]["id"]), owner["user"]["email"])
            set_tenant(db, org_id)
            assert db.scalar(text("SELECT count(*) FROM vulnerability_findings")) == 1
            assert db.scalar(text("SELECT count(*) FROM vulnerability_remediation_revisions")) == 4
            assert db.execute(text("DELETE FROM vulnerability_assessments")).rowcount == 0
            assert db.execute(text("UPDATE vulnerability_findings SET version=2")).rowcount == 0
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE vulnerability_remediation_revisions SET note='altered'"))
    finally:
        engine.dispose()


@requires_db
def test_deferred_current_revision_and_retention(identity):
    client, _ = identity
    owner, assets, _, p, path, a = recorded(client, kinds=KINDS[:2])
    t = owner["access_token"]
    org_id = UUID(assets.removesuffix("/assets").split("/")[-1])
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with Session(engine) as db:
            set_identity(db, UUID(owner["user"]["id"]), owner["user"]["email"])
            set_tenant(db, org_id)
            assert db.execute(text("UPDATE vulnerability_findings SET version=2")).rowcount == 2
            with pytest.raises(DBAPIError):
                db.commit()
    finally:
        engine.dispose()
    fs = call(client, "GET", path + "/findings", t).json()["items"]
    assert len(fs) == 2 and all(f["version"] == 1 for f in fs)
    owner_engine = create_engine(OWNER_DB, hide_parameters=True)
    try:
        with owner_engine.begin() as db:
            db.execute(
                text(
                    "UPDATE vulnerability_findings SET due_at=now()-interval '1 day' "
                    "WHERE assessment_id=:id"
                ),
                {"id": a["id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["overdue"] == 2
        assert len(call(client, "GET", path + "/findings?overdue=true", t).json()["items"]) == 2
        for f in fs:
            for v, action in [(1, "start"), (2, "record_remediated"), (3, "close")]:
                assert transition(client, path, t, f["id"], action, v).status_code == 200
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 0
        with owner_engine.begin() as db:
            db.execute(
                text(
                    "UPDATE vulnerability_remediation_revisions "
                    "SET recorded_at=now()-interval '91 days' "
                    "WHERE organization_id=:org"
                ),
                {"org": org_id},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 0
        with owner_engine.begin() as db:
            db.execute(
                text(
                    "UPDATE asset_authorizations SET valid_from=now()-interval '92 days', "
                    "expires_at=now()-interval '1 day' WHERE id=:id"
                ),
                {"id": p["id"]},
            )
            db.execute(
                text(
                    "UPDATE vulnerability_remediation_revisions SET recorded_at=now() "
                    "WHERE finding_id=:fid AND revision=4"
                ),
                {"fid": fs[0]["id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 0
        with owner_engine.begin() as db:
            db.execute(
                text(
                    "UPDATE vulnerability_remediation_revisions "
                    "SET recorded_at=now()-interval '91 days' "
                    "WHERE finding_id=:fid AND revision=4"
                ),
                {"fid": fs[0]["id"]},
            )
        assert call(client, "GET", path + "/summary", t).json()["purge_eligible"] == 1
        assert (
            call(client, "POST", path + "/retention/purge", t, json={"confirm": False}).status_code
            == 422
        )
        result = call(client, "POST", path + "/retention/purge", t, json={"confirm": True})
        assert result.status_code == 200, result.text
        assert result.json()["deleted_assessments"] == 1 and result.json()["deleted_findings"] == 2
        assert call(client, "GET", path + "/summary", t).json()["total"] == 0
        with owner_engine.connect() as db:
            assert (
                db.scalar(
                    text(
                        "SELECT count(*) FROM vulnerability_remediation_revisions "
                        "WHERE organization_id=:org"
                    ),
                    {"org": org_id},
                )
                == 0
            )
        assert call(client, "GET", path + "/findings/" + fs[0]["id"], t).status_code == 404
    finally:
        owner_engine.dispose()


@requires_db
def test_production_gate_and_browser_mutation(identity, monkeypatch):
    client, app = identity
    owner, _, asset, p, path = prepare(client)
    t = owner["access_token"]
    assert (
        client.post(
            "/api/v1" + path + "/assessments",
            headers={"Authorization": "Bearer " + t},
            json=payload(asset, p),
        ).status_code
        == 403
    )
    assert (
        call(
            client,
            "POST",
            path + "/assessments",
            t,
            headers={"Origin": "https://foreign.example"},
            json=payload(asset, p),
        ).status_code
        == 403
    )
    result = call(client, "POST", path + "/assessments", t, json=payload(asset, p))
    assert result.status_code == 200, result.text
    f = call(client, "GET", path + "/findings", t).json()["items"][0]
    monkeypatch.setattr(app.state.settings, "environment", "production")
    assert call(client, "POST", path + "/assessments", t, json=payload(asset, p)).status_code == 503
    assert transition(client, path, t, f["id"], "start", 1).status_code == 503
