"""Tests for the local demonstration client; no actual sockets."""

import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "network_fixture", Path(__file__).resolve().parents[2] / "network_lab" / "fixture.py"
)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


@pytest.mark.parametrize(
    "base",
    [
        "https://127.0.0.1:8000",
        "http://localhost:8000",
        "http://example.test:8000",
        "http://127.0.0.1:8000/private",
        "http://127.0.0.1:8000?secret=1",
        "http://user@127.0.0.1:8000",
    ],
)
def test_network_fixture_rejects_non_loopback(base):
    with pytest.raises(ValueError):
        fixture.local_api(base)


def test_network_fixture_validates_and_reuses_exact_ids(monkeypatch):
    from app.schemas.network import NetworkBatch

    calls = []

    def accept(base, credential, batch):
        assert fixture.local_api(base) == base
        assert credential == "test"
        NetworkBatch.model_validate(batch)
        calls.append(batch)
        return (
            {"accepted": 3, "duplicates": 0}
            if len(calls) == 1
            else {"accepted": 0, "duplicates": 3}
        )

    monkeypatch.setattr(fixture, "submit", accept)
    fixture.run("http://127.0.0.1:8000", "test")
    assert len(calls) == 2 and calls[0] == calls[1]
    assert fixture.local_api("http://[::1]:8000/") == "http://[::1]:8000"
