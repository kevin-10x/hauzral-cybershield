import json
from datetime import date

from readiness import GATES, evaluate, summarize


def test_readiness():
    today = date(2026, 1, 1)
    metrics = summarize(
        [json.dumps({"message": "request_completed", "duration_ms": 50, "status": 200})]
        * 100
    )
    assert metrics["p95_ms"] == 50
    assert set(evaluate(metrics, {}, today)) == set(GATES)
    proof = {
        k: {
            "passed": True,
            "reference": f"LAB-{i}",
            "date": today.isoformat(),
            "owner": "a",
            "reviewer": "b",
        }
        for i, k in enumerate(GATES)
    }
    assert not evaluate(metrics, proof, today)
    proof["pilot_consent"]["owner"] = "B"
    proof["security_review"]["date"] = "2024-01-01"
    assert set(evaluate(metrics, proof, today)) == {"security_review", "pilot_consent"}
    assert "telemetry coverage" in evaluate(summarize(["bad"]), {}, today)
    assert "server errors" in evaluate(dict(metrics, server_errors=2), {}, today)
    assert "latency" in evaluate(dict(metrics, p95_ms=1200), {}, today)
