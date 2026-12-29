from uuid import UUID

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.db.session import database_status
from app.main import create_app


@pytest.fixture
def client():
    config = Settings(
        _env_file=None, environment="test", database_url=None, trusted_hosts=["testserver"]
    )
    with TestClient(create_app(config)) as test_client:
        yield test_client


def test_health(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "cybershield-api", "version": "0.21.0"}


def test_readiness_without_database(client):
    response = client.get("/api/v1/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "database": "not_configured"}


def test_security_headers_and_request_ids(client):
    response = client.get("/api/v1/health", headers={"X-Request-ID": "not-trusted"})
    UUID(response.headers["X-Request-ID"])
    assert response.headers["X-Request-ID"] != "not-trusted"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert client.get("/api/v1/health").headers["X-Request-ID"] != response.headers["X-Request-ID"]


def test_unknown_route_is_structured(client):
    response = client.get("/api/v1/not-a-route")
    assert response.status_code == 404
    assert response.json()["error"]["request_id"] == response.headers["X-Request-ID"]


def test_invalid_host(client):
    response = client.get("/api/v1/health", headers={"Host": "untrusted.invalid"})
    assert response.status_code == 400


def test_default_cors_denies_unknown_origins(client):
    response = client.get("/api/v1/health", headers={"Origin": "https://untrusted.invalid"})
    assert "access-control-allow-origin" not in response.headers


def test_explicit_cors_origin():
    config = Settings(
        _env_file=None,
        environment="test",
        trusted_hosts=["testserver"],
        cors_origins=["https://dashboard.example.test"],
        browser_origins=["https://dashboard.example.test"],
    )
    with TestClient(create_app(config)) as client:
        response = client.get(
            "/api/v1/health", headers={"Origin": "https://dashboard.example.test"}
        )
        assert response.headers["access-control-allow-origin"] == "https://dashboard.example.test"


def test_production_rejects_missing_database():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="production", database_url=None)


@pytest.mark.parametrize("origin", ["*", "https://example.test/path", "https://x:y@example.test"])
def test_rejects_unsafe_cors(origin):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cors_origins=[origin])


def test_database_connection_probe_with_in_memory_engine():
    # Unit-test DB adapter behavior; production settings still require PostgreSQL.
    engine = create_engine("sqlite://")
    try:
        assert database_status(engine) == "connected"
    finally:
        engine.dispose()


def test_unavailable_database(monkeypatch):
    engine = create_engine("sqlite://")

    def connect():
        raise OperationalError("SELECT 1", {}, Exception("connection failed"))

    monkeypatch.setattr(engine, "connect", connect)
    try:
        assert database_status(engine) == "unavailable"
    finally:
        engine.dispose()


def test_production_docs_disabled():
    config = Settings(
        _env_file=None,
        environment="production",
        database_url="postgresql+psycopg://user@localhost/db",
        auth_key=Fernet.generate_key().decode(),
        browser_origins=["https://dashboard.example.test"],
        trusted_hosts=["testserver"],
    )
    with TestClient(create_app(config)) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/api/v1/health").status_code == 200


def test_large_declared_body_rejected(client):
    response = client.post(
        "/api/v1/auth/register", content=b"{}", headers={"Content-Length": "65537"}
    )
    assert response.status_code == 413


def test_identity_requires_configured_database(client):
    response = client.post("/api/v1/auth/refresh", headers={"X-CS-Request": "1"})
    assert response.status_code == 503


def test_streamed_limit(client):
    response = client.post("/api/v1/auth/register", content=iter([b"x" * 32768, b"x" * 32769]))
    assert response.status_code == 413
    assert response.headers["cache-control"] == "no-store"


def test_production_secrets(tmp_path, monkeypatch):
    monkeypatch.delenv("CS_DATABASE_URL", raising=False)
    monkeypatch.delenv("CS_AUTH_KEY", raising=False)
    key = Fernet.generate_key().decode()
    (tmp_path / "CS_AUTH_KEY").write_text(key)
    (tmp_path / "CS_DATABASE_URL").write_text("postgresql+psycopg://user@localhost/db")
    config = Settings(
        _env_file=None,
        _secrets_dir=tmp_path,
        environment="production",
        browser_origins=["https://example.test"],
    )
    assert not config.registration_enabled
    assert config.auth_key.get_secret_value() == key and key not in repr(config)
