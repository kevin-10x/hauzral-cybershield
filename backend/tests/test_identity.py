import os
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import token_hash
from app.db.tenant import runtime_role_is_safe, set_identity, set_tenant
from app.main import create_app

DATABASE = os.getenv("CS_TEST_RUNTIME_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE, reason="Dedicated restricted runtime DB required")
HEADER = {"X-CS-Request": "1"}
PASSWORD = "a-long-unusual-test-password"


@pytest.fixture
def identity():
    settings = Settings(
        _env_file=None,
        environment="test",
        database_url=DATABASE,
        auth_key=Fernet.generate_key().decode(),
        trusted_hosts=["testserver"],
        browser_origins=["http://testserver"],
    )
    # Use an isolated client address per test, not raw forwarded headers.
    factory = create_app(settings)
    with TestClient(factory, client=(f"test-{uuid4().hex}", 50000)) as client:
        yield client, factory


def call(client, method, path, token=None, **kwargs):
    headers = dict(HEADER)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(kwargs.pop("headers", {}))
    return client.request(method, f"/api/v1{path}", headers=headers, **kwargs)


def register(client, name="User", org=None):
    email = f"user-{uuid4().hex}@example.com"
    data = {"email": email, "password": PASSWORD, "full_name": name, "organization_name": org}
    response = call(client, "POST", "/auth/register", json=data)
    assert response.status_code == 201, response.text
    assert "HttpOnly" in response.headers["set-cookie"]
    return response.json(), email


def orgs(client, token):
    response = call(client, "GET", "/organizations", token)
    assert response.status_code == 200, response.text
    return response.json()


def invitation(client, token, org, email, role):
    response = call(
        client,
        "POST",
        f"/organizations/{org}/invitations",
        token,
        json={"email": email, "role": role},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_register_login_and_authentication(identity):
    client, _ = identity
    assert call(client, "GET", "/auth/me").status_code == 401
    account, email = register(client, "Owner", "Hauzral test")
    token = account["access_token"]
    assert "password_hash" not in account["user"] and "refresh_token" not in account
    assert call(client, "GET", "/auth/me", token).json()["email"] == email
    assert orgs(client, token)[0]["role"] == "owner"
    assert (
        call(
            client, "POST", "/auth/login", json={"email": email, "password": "invalid"}
        ).status_code
        == 401
    )
    logged = call(
        client, "POST", "/auth/login", json={"email": email.upper(), "password": PASSWORD}
    )
    assert logged.status_code == 200
    assert logged.json()["user"]["email"] == email


def test_csrf_and_registration_conflict(identity):
    client, _ = identity
    data = {"email": f"u-{uuid4().hex}@example.com", "full_name": "Test", "password": PASSWORD}
    assert client.post("/api/v1/auth/register", json=data).status_code == 403
    assert (
        call(
            client, "POST", "/auth/register", json=data, headers={"Origin": "https://evil.example"}
        ).status_code
        == 403
    )
    assert (
        call(client, "POST", "/auth/register", json={**data, "password": "weak"}).status_code == 422
    )
    assert (
        call(
            client, "POST", "/auth/register", json=data, headers={"Origin": "http://testserver"}
        ).status_code
        == 201
    )
    duplicate = call(client, "POST", "/auth/register", json=data)
    assert duplicate.status_code == 409


def test_refresh_replay_revocation_and_logout(identity):
    client, factory = identity
    account, _ = register(client)
    old_access = account["access_token"]
    old_refresh = client.cookies.get("cs_refresh")
    refreshed = call(client, "POST", "/auth/refresh")
    assert refreshed.status_code == 200, refreshed.text
    new_access = refreshed.json()["access_token"]
    assert client.cookies.get("cs_refresh") != old_refresh
    # Replaying a spent refresh token revokes the entire session family.
    replay = TestClient(factory)
    try:
        response = call(
            replay, "POST", "/auth/refresh", headers={"Cookie": f"cs_refresh={old_refresh}"}
        )
        assert response.status_code == 401
    finally:
        replay.close()
    assert call(client, "GET", "/auth/me", new_access).status_code == 401
    assert call(client, "GET", "/auth/me", old_access).status_code == 401
    account2, _ = register(client)
    assert call(client, "POST", "/auth/logout", account2["access_token"]).status_code == 204
    assert call(client, "GET", "/auth/me", account2["access_token"]).status_code == 401
    assert call(client, "POST", "/auth/refresh").status_code == 401


def test_simultaneous_refresh_replay_fails_closed(identity):
    client, factory = identity
    account, _ = register(client)
    raw = client.cookies.get("cs_refresh")

    # Avoid nesting separate lifespan contexts that recreate app state: use
    # independent requests on the live client with raw Cookie headers.
    def parallel():
        c = TestClient(factory, client=("parallel", 50001))
        try:
            r = call(c, "POST", "/auth/refresh", headers={"Cookie": f"cs_refresh={raw}"})
            return r.status_code, r.json()
        finally:
            c.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: parallel(), range(2)))
    assert sorted(status for status, _ in results) == [200, 401], results
    issued = next(body["access_token"] for status, body in results if status == 200)
    assert call(client, "GET", "/auth/me", issued).status_code == 401
    assert call(client, "GET", "/auth/me", account["access_token"]).status_code == 401


def test_invitations_permissions_and_cross_tenant_denial(identity):
    client, _ = identity
    owner, _ = register(client, "Owner", "Org A")
    outsider, outsider_email = register(client, "Outsider", "Org B")
    invitee, invitee_email = register(client, "Invitee")
    ot, xt, it = [x["access_token"] for x in (owner, outsider, invitee)]
    org_a = orgs(client, ot)[0]["id"]
    org_b = orgs(client, xt)[0]["id"]
    assert call(client, "GET", f"/organizations/{org_b}", ot).status_code == 404
    assert (
        call(client, "PATCH", f"/organizations/{org_b}", ot, json={"name": "No"}).status_code == 404
    )
    assert call(client, "GET", f"/organizations/{org_a}/members", xt).status_code == 404
    invi = invitation(client, ot, org_a, invitee_email, "viewer")
    assert (
        call(
            client, "POST", "/organizations/invitations/accept", xt, json={"token": invi["token"]}
        ).status_code
        == 404
    )
    joined = call(
        client, "POST", "/organizations/invitations/accept", it, json={"token": invi["token"]}
    )
    assert joined.status_code == 200, joined.text
    assert joined.json()["role"] == "viewer"
    assert (
        call(
            client, "POST", "/organizations/invitations/accept", it, json={"token": invi["token"]}
        ).status_code
        == 404
    )
    assert call(client, "GET", f"/organizations/{org_a}", it).status_code == 200
    assert call(client, "GET", f"/organizations/{org_a}/members", it).status_code == 403
    assert (
        call(client, "PATCH", f"/organizations/{org_a}", it, json={"name": "No"}).status_code == 403
    )
    user_id = invitee["user"]["id"]
    role = call(
        client, "PATCH", f"/organizations/{org_a}/members/{user_id}", ot, json={"role": "admin"}
    )
    assert role.status_code == 200, role.text
    assert call(client, "GET", f"/organizations/{org_a}/members", it).status_code == 200
    assert (
        call(
            client,
            "PATCH",
            f"/organizations/{org_a}/members/{owner['user']['id']}",
            it,
            json={"role": "viewer"},
        ).status_code
        == 403
    )
    assert (
        call(
            client,
            "POST",
            f"/organizations/{org_a}/invitations",
            it,
            json={"email": outsider_email, "role": "admin"},
        ).status_code
        == 403
    )
    assert (
        call(
            client, "DELETE", f"/organizations/{org_a}/members/{owner['user']['id']}", ot
        ).status_code
        == 403
    )
    assert (
        call(client, "DELETE", f"/organizations/{org_a}/members/{user_id}", ot).status_code == 204
    )
    assert call(client, "GET", f"/organizations/{org_a}", it).status_code == 404


def test_invitation_revocation_and_organization_creation(identity):
    client, _ = identity
    user, email = register(client)
    owner, _ = register(client, "Owner", "Workspace")
    ot, it = owner["access_token"], user["access_token"]
    oid = orgs(client, ot)[0]["id"]
    created = call(client, "POST", "/organizations", it, json={"name": "Another organization"})
    assert created.status_code == 201
    assert len(orgs(client, it)) == 1
    inv = invitation(client, ot, oid, email, "auditor")
    assert "token" not in call(client, "GET", f"/organizations/{oid}/invitations", ot).json()[0]
    assert (
        call(client, "DELETE", f"/organizations/{oid}/invitations/{inv['id']}", ot).status_code
        == 204
    )
    assert (
        call(
            client, "POST", "/organizations/invitations/accept", it, json={"token": inv["token"]}
        ).status_code
        == 404
    )


def test_mfa_enrollment_and_one_time_recovery(identity):
    client, _ = identity
    acct, email = register(client)
    token = acct["access_token"]
    setup = call(client, "POST", "/auth/mfa/setup", token, json={"password": PASSWORD})
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    factor = pyotp.TOTP(secret).now()
    result = call(client, "POST", "/auth/mfa/verify", token, json={"code": factor})
    assert result.status_code == 200, result.text
    codes = result.json()["recovery_codes"]
    assert len(codes) == 8 and len(set(codes)) == 8
    assert call(client, "GET", "/auth/me", token).json()["mfa_enabled"]
    login_data = {"email": email, "password": PASSWORD}
    challenge = call(client, "POST", "/auth/login", json=login_data)
    assert challenge.status_code == 401 and challenge.json()["error"]["code"] == "mfa_required"
    assert (
        call(client, "POST", "/auth/login", json={**login_data, "code": factor}).status_code == 401
    )
    recovered = call(client, "POST", "/auth/login", json={**login_data, "code": codes[0]})
    assert recovered.status_code == 200, recovered.text
    assert (
        call(client, "POST", "/auth/login", json={**login_data, "code": codes[0]}).status_code
        == 401
    )
    assert (
        call(
            client,
            "POST",
            "/auth/mfa/disable",
            token,
            json={"password": PASSWORD, "code": codes[1]},
        ).status_code
        == 204
    )
    assert not call(client, "GET", "/auth/me", token).json()["mfa_enabled"]
    assert call(client, "GET", "/auth/me", recovered.json()["access_token"]).status_code == 401


def test_throttle_persists_failed_login(identity):
    client, _ = identity
    email = f"unknown-{uuid4().hex}@example.com"
    for _ in range(12):
        result = call(client, "POST", "/auth/login", json={"email": email, "password": "incorrect"})
        assert result.status_code == 401
    response = call(client, "POST", "/auth/login", json={"email": email, "password": "incorrect"})
    assert response.status_code == 429 and int(response.headers["Retry-After"]) > 0


def test_raw_rls_and_secret_storage(identity):
    client, _ = identity
    a, email = register(client, "Alpha", "Alpha org")
    b, _ = register(client, "Beta", "Beta org")
    aid, bid = [orgs(client, x["access_token"])[0]["id"] for x in (a, b)]
    engine = create_engine(DATABASE, hide_parameters=True, pool_size=1)
    try:
        with Session(engine) as db:
            assert runtime_role_is_safe(db)
            assert db.execute(text("SELECT id FROM organizations")).all() == []
            set_identity(db, a["user"]["id"], email)
            assert [str(x) for x in db.scalars(text("SELECT id FROM organizations"))] == [aid]
            set_tenant(db, aid)
            assert (
                db.execute(
                    text("UPDATE organizations SET name='not allowed' WHERE id=:id"), {"id": bid}
                ).rowcount
                == 0
            )
            hashes = (
                db.execute(
                    text("SELECT access_hash FROM auth_sessions WHERE user_id=:id"),
                    {"id": a["user"]["id"]},
                )
                .scalars()
                .all()
            )
            assert token_hash(a["access_token"]) in hashes and a["access_token"] not in hashes
            assert (
                db.execute(
                    text("SELECT password_hash FROM users WHERE id=:id"), {"id": a["user"]["id"]}
                )
                .scalar_one()
                .startswith("$argon2id$")
            )
            db.commit()
        with Session(engine) as db:
            assert db.execute(text("SELECT id FROM organizations")).all() == []
            set_identity(db, a["user"]["id"], email)
            set_tenant(db, aid)
            with pytest.raises(DBAPIError):
                db.execute(
                    text(
                        "INSERT INTO memberships(organization_id,user_id,role_name) "
                        "VALUES (:org,:usr,'admin')"
                    ),
                    {"org": bid, "usr": a["user"]["id"]},
                )
            db.rollback()
            assert db.execute(text("SELECT * FROM identity_audit_events")).all() == []
            with pytest.raises(DBAPIError):
                db.execute(text("UPDATE identity_audit_events SET action='changed'"))
    finally:
        engine.dispose()


def test_access_expiry_and_bearer_only_logout(identity):
    client, factory = identity
    account, _ = register(client)
    token = account["access_token"]
    raw = client.cookies.get("cs_refresh")
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE auth_sessions SET access_expires_at=now()-interval '1 second' "
                    "WHERE access_hash=:hashed"
                ),
                {"hashed": token_hash(token)},
            )
        assert call(client, "GET", "/auth/me", token).status_code == 401
        # Even if an access credential expired, logout revokes its corresponding family.
        other = TestClient(factory)
        try:
            assert call(other, "POST", "/auth/logout", token).status_code == 204
        finally:
            other.close()
        assert (
            call(
                client, "POST", "/auth/refresh", headers={"Cookie": f"cs_refresh={raw}"}
            ).status_code
            == 401
        )
    finally:
        engine.dispose()


def test_elevated_database_role_refused():
    owner = os.getenv("CS_TEST_OWNER_DATABASE_URL") or os.getenv("CS_TEST_DATABASE_URL")
    if not owner:
        pytest.skip("Dedicated migration DB URL required")
    configuration = Settings(
        _env_file=None,
        environment="test",
        database_url=owner,
        auth_key=Fernet.generate_key().decode(),
        trusted_hosts=["testserver"],
    )
    with TestClient(create_app(configuration)) as client:
        assert client.get("/api/v1/ready").status_code == 503
        response = call(client, "POST", "/auth/refresh")
        assert response.status_code == 503


def test_production_cookie_secure_and_registration_switch():
    configuration = Settings(
        _env_file=None,
        environment="production",
        database_url=DATABASE,
        auth_key=Fernet.generate_key().decode(),
        trusted_hosts=["testserver"],
        browser_origins=["https://testserver"],
        registration_enabled=True,
    )
    with TestClient(
        create_app(configuration),
        base_url="https://testserver",
        client=("production-cookie-test", 50000),
    ) as client:
        response = call(
            client,
            "POST",
            "/auth/register",
            json={
                "email": f"secure-{uuid4().hex}@example.com",
                "full_name": "Cookie Test",
                "password": PASSWORD,
            },
        )
        assert response.status_code == 201, response.text
        cookie = response.headers["set-cookie"].lower()
        assert "secure" in cookie and "httponly" in cookie and "samesite=strict" in cookie
        assert "refresh_token" not in response.json()
    disabled = configuration.model_copy(update={"registration_enabled": False})
    with TestClient(create_app(disabled), base_url="https://testserver") as client:
        assert (
            call(
                client,
                "POST",
                "/auth/register",
                json={
                    "email": f"disabled-{uuid4().hex}@example.com",
                    "full_name": "Disabled",
                    "password": PASSWORD,
                },
            ).status_code
            == 403
        )


def test_mfa_storage_encrypted(identity):
    client, _ = identity
    account, _ = register(client)
    token = account["access_token"]
    result = call(client, "POST", "/auth/mfa/setup", token, json={"password": PASSWORD})
    secret = result.json()["secret"]
    engine = create_engine(DATABASE, hide_parameters=True)
    try:
        with engine.connect() as conn:
            encrypted = conn.scalar(
                text("SELECT mfa_pending_secret FROM users WHERE id=:id"),
                {"id": account["user"]["id"]},
            )
            assert encrypted and secret not in encrypted
    finally:
        engine.dispose()


def test_google_register_and_sign_in(monkeypatch):
    from app.services.auth.google import id_token

    settings = Settings(
        _env_file=None,
        environment="test",
        database_url=DATABASE,
        auth_key=Fernet.generate_key().decode(),
        trusted_hosts=["testserver"],
        browser_origins=["https://testserver"],
        google_client_id="client",
    )
    claims = {
        "aud": "client",
        "sub": uuid4().hex,
        "email_verified": True,
        "email": f"g-{uuid4().hex}@example.org",
        "name": "Test Person",
    }

    def verified(token, fetch, audience):
        assert audience == "client"
        return claims

    monkeypatch.setattr(id_token, "verify_oauth2_token", verified)
    with TestClient(
        create_app(settings), base_url="https://testserver", client=(uuid4().hex, 50000)
    ) as client:

        def login(**kwargs):
            return call(client, "POST", "/auth/google", json={"credential": "a" * 80, **kwargs})

        def begin():
            return call(client, "POST", "/auth/google/config").json()["nonce"]

        assert (
            call(
                client,
                "POST",
                "/auth/register",
                json={"email": claims["email"], "password": PASSWORD, "full_name": "Test Person"},
            ).status_code
            == 403
        )
        assert login().status_code == 401
        nonce = begin()
        claims["nonce"] = "wrong"
        assert login().status_code == 401
        claims.update(nonce=nonce, email_verified=False)
        assert login().status_code == 401
        claims["email_verified"] = True
        assert login().json()["error"]["code"] == "google_setup"
        created = login(password=PASSWORD)
        assert created.status_code == 200, created.text
        assert created.json()["user"]["email"] == claims["email"]
        assert login().status_code == 401
        claims["nonce"] = begin()
        assert login().json()["user"]["id"] == created.json()["user"]["id"]
        claims.update(nonce=begin(), sub=uuid4().hex)
        assert login(password=PASSWORD).status_code == 409
