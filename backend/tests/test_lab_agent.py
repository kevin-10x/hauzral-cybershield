import importlib.util
from pathlib import Path

import pytest

source = Path(__file__).resolve().parents[2] / "agent" / "agent.py"
spec = importlib.util.spec_from_file_location("lab_agent", source)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:8000",
        "http://localhost:8000",
        "http://192.0.2.10:8000",
        "http://127.0.0.1:8000/other",
        "http://user:password@127.0.0.1:8000",
        "http://127.0.0.1:8000?redirect=1",
        "http://127.0.0.1",
    ],
)
def test_local_agent_denies_non_literal_loopback_or_unsafe_urls(url):
    with pytest.raises(ValueError):
        lab.local_api(url)


def test_local_agent_accepts_loopback_and_disables_redirect():
    assert lab.local_api("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert lab.local_api("http://[::1]:8000") == "http://[::1]:8000"
    assert (
        lab.NoRedirect().redirect_request(None, None, 302, "", {}, "http://external.test") is None
    )
    with pytest.raises(ValueError):
        lab.post("http://192.0.2.10:8000", "heartbeat", {"sequence": 1})


def test_synthetic_generation_is_explicit_and_fixed(monkeypatch):
    calls = []

    def post(base, path, payload, credential=None):
        calls.append((path, payload, credential))
        if path == "enroll":
            return {"credential": "csa_" + "A" * 43, "agent_id": "lab"}
        if path == "heartbeat":
            return {"agent_id": "lab", "sequence": payload["sequence"]}
        return {"accepted": 2, "duplicates": 0}

    monkeypatch.setattr(lab, "post", post)
    lab.run("http://127.0.0.1:8000", "test", 1)
    assert [path for path, _, _ in calls] == ["enroll", "heartbeat"]
    calls.clear()
    lab.run("http://127.0.0.1:8000", "test", 1, synthetic_events=True)
    assert [path for path, _, _ in calls] == ["enroll", "heartbeat", "events/batch"]
    payload = calls[-1][1]
    assert payload["synthetic"] is True
    assert [e["event_type"] for e in payload["events"]] == [
        "authentication_test_passed",
        "integrity_test_failed",
    ]
    assert all(set(e) == {"event_id", "event_type"} for e in payload["events"])
