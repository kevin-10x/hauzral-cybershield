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


def test_signed_review():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from readiness import manifest, signed_review

    keys = [Ed25519PrivateKey.generate() for _ in range(2)]
    public = [
        key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        for key in keys
    ]
    commit = "a" * 40
    data = manifest(commit, b"logs", b"checks")
    signatures = [k.sign(data) for k in keys]
    assert signed_review(data, public, signatures)
    assert not signed_review(data, public[:1] * 2, signatures[:1] * 2)
    assert not signed_review(data, public, signatures[::-1])
    assert not signed_review(data, public, [])
    for changed in [
        manifest("b" * 40, b"logs", b"checks"),
        manifest(commit, b"log", b"checks"),
        manifest(commit, b"logs", b"changed"),
    ]:
        assert not signed_review(changed, public, signatures)


def test_duplicate_evidence():
    import pytest
    from readiness import unique_fields

    with pytest.raises(ValueError):
        json.loads('{"status":false,"status":true}', object_pairs_hook=unique_fields)


def test_release_cli(tmp_path):
    import subprocess
    import sys
    from datetime import UTC, datetime
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    logs = tmp_path / "requests"
    evidence = tmp_path / "evidence"
    logs.write_text(
        '{"message":"request_completed","duration_ms":5,"status":200}\n' * 100
    )
    evidence.write_text(
        json.dumps(
            {
                gate: {
                    "passed": True,
                    "owner": "operator",
                    "reviewer": "auditor",
                    "reference": f"REF-{i}",
                    "date": datetime.now(UTC).date().isoformat(),
                }
                for i, gate in enumerate(GATES)
            }
        )
    )
    cmd = [
        sys.executable,
        str(Path(__file__).with_name("readiness.py")),
        str(logs),
        str(evidence),
        "--commit",
        "1" * 40,
    ]
    assert subprocess.run(cmd, capture_output=True, check=False).returncode == 1
    payload = subprocess.check_output([*cmd, "--print-manifest"])
    for role in ("security", "operations"):
        key = Ed25519PrivateKey.generate()
        (tmp_path / f"{role}.pem").write_bytes(
            key.public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
            )
        )
        (tmp_path / f"{role}.sig").write_bytes(key.sign(payload))
    cmd.extend(["--trust-dir", str(tmp_path), "--signatures", str(tmp_path)])
    assert (
        json.loads(subprocess.check_output(cmd))["result"] == "manual sign-off required"
    )
    logs.write_text(logs.read_text().replace('"duration_ms":5', '"duration_ms":6'))
    changed = subprocess.run(cmd, capture_output=True, check=False)
    assert (
        changed.returncode == 1
        and "independent signatures" in json.loads(changed.stdout)["blockers"]
    )
