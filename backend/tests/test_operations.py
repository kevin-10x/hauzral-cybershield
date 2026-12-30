import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from tests.test_identity import call, invitation, register
from tests.test_intelligence import evaluate, event, prepare, publish, submit

pytestmark = pytest.mark.skipif(not os.getenv("CS_TEST_RUNTIME_DATABASE_URL"), reason="Postgres")


@pytest.fixture
def lab(identity):
    c, _ = identity
    owner, _, _, _, base, agent = prepare(c)
    token = owner["access_token"]
    assert submit(c, agent["credential"], event("integrity_test_failed")).status_code == 200
    assert publish(c, base, token).is_success
    assert evaluate(c, base, token).is_success
    path = base.removesuffix("/intelligence") + "/operations"

    def get(t=token, code=200):
        resp = call(c, "GET", path, t)
        assert resp.status_code == code, resp.text
        return resp.json()

    def post(a, r=None, t=token, code=200, **data):
        if r:
            data.update(record_id=r["record_id"], version=r["version"])
        resp = call(c, "POST", path, t, json={"action": a, "confirm": True, **data})
        if code is None:
            return resp.status_code
        assert resp.status_code == code, resp.text
        return resp.json()

    def add(role):
        acct, email = register(c)
        t = acct["access_token"]
        inv = invitation(c, token, path.split("/")[2], email, role)
        assert call(
            c, "POST", "/organizations/invitations/accept", t, json={"token": inv["token"]}
        ).is_success
        return t

    source = next(iter(get()["evidence"]))
    return post, get, add, post("open", choice=source), c, path, token


def test_incidents(lab):
    post, get, add, r, c, path, t = lab
    get(register(c)[0]["access_token"], 404)
    post("resolve", r, add("auditor"), 403)
    post("assign", r, choice="foreign", code=422)
    post("open", choice=r["data"]["source"], code=409)
    post("resolve", r, confirm=False, code=422)
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(lambda _: post("resolve", r, code=None), range(2))) == [200, 409]
    assert len(call(c, "GET", path + "/" + r["record_id"], t).json()) == 2
    assert get()["records"][0]["data"]["state"] == "resolved"


def test_finding_alert_and_match_evidence_with_tenant_isolation(identity):
    from tests.test_detections import create as create_rule
    from tests.test_detections import evaluate as evaluate_rule
    from tests.test_vulnerabilities import recorded

    c, _ = identity
    owner, assets, endpoint_asset, _, base, agent = prepare(c)
    token = owner["access_token"]
    org = assets.removesuffix("/assets")
    path = org + "/operations"
    assert submit(c, agent["credential"], event("integrity_test_failed")).status_code == 200
    assert publish(c, base, token).is_success
    assert evaluate(c, base, token).is_success
    create_rule(c, org, token, threshold=1)
    assert evaluate_rule(c, org, token)["created_alerts"] == 1

    def add_finding(acct=None, asset_path=None):
        acct, asset_path, asset, _, vpath, assessment = recorded(
            c, owner=acct, assets=asset_path, kinds=["documentation_fixture"]
        )
        resp = call(
            c, "GET", vpath + "/findings?assessment_id=" + assessment["id"], acct["access_token"]
        )
        assert resp.status_code == 200 and len(resp.json()["items"]) == 1
        return acct, asset, resp.json()["items"][0]

    own, assessed_asset, finding = add_finding(owner, assets)
    outsider, foreign_asset, foreign_finding = add_finding()
    outsider_token = outsider["access_token"]
    outsider_path = "/organizations/" + foreign_asset["organization_id"] + "/operations"
    assert call(c, "GET", path, outsider_token).status_code == 404
    assert call(c, "GET", outsider_path, token).status_code == 404

    snapshot = call(c, "GET", path, token)
    assert snapshot.status_code == 200, snapshot.text
    evidence = snapshot.json()["evidence"]
    finding_key = "finding:" + finding["id"]
    foreign_key = "finding:" + foreign_finding["id"]
    alert_key = next(k for k in evidence if k.startswith("alert:"))
    match_key = next(k for k in evidence if k.startswith("match:"))
    assert set(evidence) == {finding_key, alert_key, match_key}
    assert evidence[finding_key] == {
        "asset_id": assessed_asset["id"],
        "assessment_id": finding["assessment_id"],
        "fixture_type": finding["fixture_type"],
        "severity": finding["severity"],
    }
    assert evidence[alert_key]["asset_id"] == endpoint_asset["id"]
    assert set(evidence[alert_key]) == {"asset_id", "rule_id", "rule_version", "matched_count"}
    assert evidence[match_key]["asset_id"] == endpoint_asset["id"]
    assert set(evidence[match_key]) == {"asset_id", "indicator_id", "event_id", "fixture_type"}
    assert foreign_key not in evidence

    def open_case(choice, who=token, target=path):
        return call(
            c, "POST", target, who, json={"action": "open", "choice": choice, "confirm": True}
        )

    assert open_case(foreign_key).status_code == 404
    assert open_case(finding_key, outsider_token).status_code == 404
    assert open_case(finding_key, outsider_token, outsider_path).status_code == 404
    for key in (finding_key, alert_key, match_key):
        case = open_case(key)
        assert case.status_code == 200, case.text
        data = case.json()
        assert data["data"]["source"] == key
        assert data["data"]["evidence"] == evidence[key]
        assert data["version"] == 1
        # Evidence is snapshotted in the journal, not reconstructed from live records.
        history = call(c, "GET", path + "/" + data["record_id"], token)
        assert history.status_code == 200
        assert history.json()[0]["data"]["evidence"] == evidence[key]
    overview = call(c, "GET", path, token)
    assert overview.status_code == 200
    assert overview.json()["metrics"]["open"] == 3


def test_review(lab):
    post, get, add, r, *_ = lab
    r = post("analyze", r)
    post("verify", r, code=403)
    assert post("verify", r, add("analyst"))["data"]["analysis"]["review"] == "verify"


def test_redaction():
    from app.services.advisor import analyze

    assert "secret" not in str(
        analyze({"source": "match:secret", "priority": "secret", "note": "secret"})
    )


def test_soar(lab):
    post, get, add, r, *_ = lab
    other = add("admin")
    post("request_isolation", r, code=403)
    r = post("request_isolation", post("verify", post("analyze", r), other))
    post("approve", r, code=403)
    post("resolve", r, code=403)
    r = post("approve", r, other)
    assert r["data"]["playbook"]["isolated"]
    assert not post("rollback", r)["data"]["playbook"]["isolated"]


def test_controls(lab):
    post, get, add, r, *_ = lab
    t = add("analyst")
    post("attest_review", r, code=403)
    r = post("verify", post("analyze", r), t)
    post("record_gap", r, t, 403)
    r = post("record_gap", r)
    assert get()["controls"]["gap"] == 1
    post("attest_review", r)
    assert get()["controls"]["reviewed"] == 1


def test_phase16(lab):
    from app.services.advisor import classify

    post, _, _, r, *_ = lab
    assert post("score", r)["data"]["prediction"]["peers"] == 0
    assert classify("high", 4)["votes"] > classify("low", 0)["votes"]


def test_phase17(lab):
    import time

    import pyotp

    from tests.test_identity import PASSWORD

    post, get, add, r, c, path, t = lab
    post("enforce_mfa", code=403)
    secret = call(c, "POST", "/auth/mfa/setup", t, json={"password": PASSWORD}).json()["secret"]
    otp = pyotp.TOTP(secret)
    assert call(c, "POST", "/auth/mfa/verify", t, json={"code": otp.now()}).is_success
    factor = otp.at(time.time() + 30)
    post("enforce_mfa", factor=factor)
    assert get()["protected"]
    post("resolve", r, code=403, factor=factor)
    post("resolve", r, code=403)


def test_phase18(lab):
    post, *_ = lab
    post("assess", posture={"url": "https://example.com"}, code=422)
    flags = dict(
        public_storage=True,
        wildcard_admin=False,
        privileged=True,
        root_user=False,
        mutable_image=False,
        host_network=False,
    )
    assert set(post("assess", posture=flags)["data"]["remediation"]) == {
        "public_storage",
        "privileged",
    }
    post("assess", posture=dict(flags, root_user=1), code=422)


def test_phase19(lab):
    post, get, add, r, *_ = lab
    assert get()["metrics"]["open"] == 1
    post("resolve", r)
    assert get()["metrics"]["open"] == 0
    assert get(add("auditor"))["metrics"]["resolved"] == 1


def test_phase20(lab, monkeypatch):
    monkeypatch.delenv("CS_MPESA_SANDBOX", raising=False)
    post, get, add, r, *_ = lab
    t = add("admin")
    post("subscribe", t=t, choice="team", code=403)
    post("subscribe", choice="team", kes=1, code=422)
    invoice = post("subscribe", choice="team")
    assert invoice["data"]["kes"] == 2500
    assert not any(r["data"]["kind"] == "billing" for r in get(t)["records"])
    post("subscribe", choice="enterprise", code=409)
    post("check_payment", invoice, code=403)
    paid = post("simulate_success", invoice)
    post("simulate_success", invoice, code=409)
    assert get()["plan"] == "team"
    post("cancel", paid)
    assert get()["plan"] == "free"


def test_phase20_sandbox(monkeypatch):
    import httpx
    from fastapi import HTTPException

    from app.services.billing import gateway

    for k, v in dict(
        KEY="abc", SECRET="def", PASSKEY="ghi", CALLBACK="https://example.test", SANDBOX="1"
    ).items():
        monkeypatch.setenv("CS_MPESA_" + k, v)
    response = dict(ResponseCode="0", CheckoutRequestID="checkout", MerchantRequestID="merchant")

    def send(self, request, **kwargs):
        assert request.url.host == "sandbox.safaricom.co.ke"
        result = {"access_token": "token"} if request.method == "GET" else response
        return httpx.Response(200, json=result, request=request)

    monkeypatch.setattr(httpx.Client, "send", send)
    invoice = gateway(dict(reference="test", kes=2500))
    assert invoice["state"] == "pending"
    response.update(ResultCode=0)
    assert gateway(invoice, True)["state"] == "active"
    response.update(CheckoutRequestID="invalid")
    with pytest.raises(HTTPException):
        gateway(invoice, True)


def test_export_and_gates(lab, identity, monkeypatch):
    post, get, add, r, c, path, t = lab
    monkeypatch.delenv("CS_MPESA_SANDBOX", raising=False)
    url = path + "/exports/timeline"
    assert call(c, "GET", url, t).status_code == 403
    paid = post("simulate_success", post("subscribe", choice="enterprise"))
    assert call(c, "GET", url, t).json()["timeline"][0]["record_id"] == r["record_id"]
    assert call(c, "GET", url, add("analyst")).status_code == 403
    post("cancel", paid)
    assert call(c, "GET", url, t).status_code == 403
    assert (
        call(
            c,
            "POST",
            path,
            t,
            headers={"Origin": "https://other.invalid"},
            json={"action": "open", "confirm": True},
        ).status_code
        == 403
    )
    monkeypatch.setattr(identity[1].state.settings, "environment", "production")
    post("resolve", r, code=503)
    assert not get()["writable"]


def test_journal_isolation(lab, identity):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.orm import Session

    from app.db.tenant import set_identity, set_tenant

    post, get, add, r, c, path, t = lab
    with Session(identity[1].state.engine) as db:
        statement = text("select * from operations_journal")
        assert not db.execute(statement).all()
        account = call(c, "GET", "/auth/me", t).json()
        set_identity(db, account["id"], account["email"])
        set_tenant(db, path.split("/")[2])
        assert len(db.execute(statement).all()) == 1
        with pytest.raises(DBAPIError):
            db.execute(text("delete from operations_journal"))


def test_reservation_survives_ambiguous_response(lab, monkeypatch):
    from fastapi import HTTPException

    from app.services import billing

    post, get, add, r, c, path, t = lab
    monkeypatch.setenv("CS_MPESA_SANDBOX", "1")
    sent = []

    def timeout(invoice):
        sent.append(invoice["reference"])
        assert any(v["data"]["state"] == "dispatching" for v in get()["records"])
        raise HTTPException(502, "unverified")

    monkeypatch.setattr(billing, "gateway", timeout)
    reserved = post("subscribe", choice="team")
    assert reserved["version"] == 2 and reserved["data"]["state"] == "uncertain"
    post("subscribe", choice="team", code=409)
    post("simulate_success", reserved, code=403)
    post("close_unverified", reserved, code=403)
    assert get()["plan"] == "free" and len(sent) == 1
    from datetime import timedelta

    start = billing.now()
    monkeypatch.setattr(billing, "now", lambda: start + timedelta(minutes=6))
    post("close_unverified", reserved, code=422)
    post("close_unverified", reserved, choice=sent[0])


def test_sandbox_lifecycle(lab, monkeypatch):
    from app.services import billing

    post, get, add, r, c, path, t = lab
    monkeypatch.setenv("CS_MPESA_SANDBOX", "1")

    def mock(invoice, query=False):
        if query:
            return billing.activate()
        return dict(state="pending", merchant="merchant", checkout="checkout")

    monkeypatch.setattr(billing, "gateway", mock)
    pending = post("subscribe", choice="enterprise")
    assert get()["plan"] == "free"
    post("simulate_success", pending, code=403)
    post("check_payment", pending)
    assert get()["plan"] == "enterprise"
    post("check_payment", pending, code=409)


def test_policy_and_readiness(lab, identity, monkeypatch):
    monkeypatch.delenv("CS_MPESA_SANDBOX", raising=False)
    from uuid import UUID, uuid4

    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.orm import Session

    from app.db.tenant import set_identity, set_tenant
    from app.models.operations import journal

    post, get, add, r, c, path, t = lab
    org = UUID(path.split("/")[2])
    assert c.get("/api/v1/ready").status_code == 200
    clerk = add("analyst")
    post("subscribe", choice="team")

    def insert_as(token, record, action, data, version):
        account = call(c, "GET", "/auth/me", token).json()
        with Session(identity[1].state.engine) as db:
            set_identity(db, account["id"], account["email"])
            set_tenant(db, org)
            if token == clerk:
                assert not db.scalar(
                    text("select count(*) from operations_journal where data->>'kind'='billing'")
                )
            with pytest.raises(DBAPIError) as exc:
                db.execute(
                    journal.insert().values(
                        organization_id=org,
                        record_id=record,
                        actor_id=UUID(account["id"]),
                        version=version,
                        data=data,
                        action=action,
                    )
                )
            return exc.value.orig.sqlstate

    assert insert_as(clerk, uuid4(), "subscribe", {"kind": "billing"}, 1) == "42501"
    assert (
        insert_as(t, UUID(r["record_id"]), "assign", dict(r["data"], source="invalid"), 2)
        == "23514"
    )
    assert insert_as(t, UUID(r["record_id"]), "assign", r["data"], 3) == "23514"
    analysis = post("analyze", r)
    assert insert_as(t, UUID(r["record_id"]), "verify", analysis["data"], 3) == "23514"


def test_message_and_integrity(lab):
    post, get, add, r, c, path, t = lab
    data = dict(
        sender="lab.test",
        reply="other.test",
        subject="Urgent verify private",
        link="http://different.test/private",
        attachment="exe",
    )
    email = post("review_email", message=data)
    assert len(email["data"]["signals"]) == 5
    assert "private" not in str(get())
    post("review_email", message=dict(data, body="no"), code=422)
    post("baseline", digest="bad", code=422)
    r = post("baseline", digest="a" * 64)
    post("compare_file", r, t=add("auditor"), digest="b" * 64, code=403)
    r = post("compare_file", r, digest="b" * 64)
    assert get()["metrics"]["file_changes"] == 1
    r = post("compare_file", r, digest="a" * 64)
    assert r["data"]["state"] == "unchanged"


def test_feed_rollback(lab):
    from tests.test_intelligence import DNS, ENDPOINT, body

    post, get, add, r, c, path, t = lab
    url = path.removesuffix("/operations") + "/intelligence/feed"
    items = [body(fixture_type=DNS), body(fixture_type=ENDPOINT)]
    assert call(c, "POST", url, add("analyst"), json=items).status_code == 403
    assert call(c, "POST", url, t, json=items).status_code == 409
    items[1]["expected_revision"] = 1
    response = call(c, "POST", url, t, json=items)
    assert response.status_code == 200, response.text
    assert [i["revision"] for i in response.json()] == [1, 2]
    assert call(c, "POST", url, t, json=[items[0]] * 2).status_code == 422


def test_queue_ingestion(identity, monkeypatch):
    import sqlite3
    from hashlib import sha256
    from pathlib import Path

    from tests.test_network import issued, submit

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]))
    from network_lab import import_logs as logs

    client, _ = identity
    *_, source = issued(client)
    credential = source["credential"]
    key = sha256(credential.encode()).hexdigest()
    db = sqlite3.connect(":memory:")
    logs.enqueue(
        db, "eve", ['{"event_type":"flow","proto":"TCP","src_ip":"redacted"}'], "internal", key
    )
    logs.enqueue(db, "zeek", ['{"_path":"dns","proto":"udp","query":"redacted"}'], "egress", key)
    with pytest.raises(ValueError):
        logs.enqueue(db, "zeek", ['{"_path":"conn","proto":"tcp"}', "{}"], "ingress", key)
    assert "redacted" not in str(db.execute("select * from queue").fetchall())
    responses = []

    def deliver(base, token, batch):
        result = submit(client, token, *batch["events"])
        assert result.status_code == 200, result.text
        responses.append(result.json())
        if len(responses) == 1:
            raise RuntimeError("lost acknowledgement")
        return result.json()

    monkeypatch.setattr(logs, "submit", deliver)
    with pytest.raises(RuntimeError):
        logs.flush(db, "", credential, key)
    assert logs.flush(db, "", credential, key) == 2
    assert responses[1]["duplicates"] == 2
    assert logs.flush(db, "", credential, key) == 0
    db.close()


def test_payment_boundary(lab, identity, monkeypatch):
    post, get, add, _, c, path, t = lab
    monkeypatch.delenv("CS_MPESA_SANDBOX", raising=False)
    analyst = add("analyst")
    pending = post("subscribe", choice="team")
    assert get()["payment_review"][0]["reference"] == pending["data"]["reference"]
    assert "payment_review" not in get(analyst)
    monkeypatch.setenv("CS_MPESA_SANDBOX", "1")
    post("simulate_success", pending, code=403)
    monkeypatch.delenv("CS_MPESA_SANDBOX")
    post("simulate_success", pending)
    assert get()["plan"] == "team"
    url = path + "/exports/timeline"
    monkeypatch.setenv("CS_MPESA_SANDBOX", "1")
    assert get()["plan"] == "free"
    assert call(c, "GET", url, t).status_code == 403
    monkeypatch.delenv("CS_MPESA_SANDBOX")
    monkeypatch.setattr(identity[1].state.settings, "environment", "production")
    assert get()["gateway"] == "disabled" and get()["plan"] == "free"
    assert call(c, "GET", url, t).status_code == 403


def test_pending_provider_checkout_cannot_be_cancelled_locally(lab, monkeypatch):
    from app.services import billing

    post, get, *_ = lab
    monkeypatch.setenv("CS_MPESA_SANDBOX", "1")
    monkeypatch.setattr(
        billing, "gateway", lambda _: dict(state="pending", merchant="test", checkout="pending")
    )
    pending = post("subscribe", choice="team")
    post("cancel", pending, code=403)
    post("subscribe", choice="enterprise", code=409)
    assert get()["plan"] == "free"
