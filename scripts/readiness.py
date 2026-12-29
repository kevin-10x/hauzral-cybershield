"""Local operational evidence review. Does not connect to any deployment."""

import argparse
import json
import math
import re
from datetime import UTC, datetime
from pathlib import Path

GATES = (
    "security_review",
    "restore_drill",
    "tls_review",
    "payment_reconciliation",
    "support_rota",
    "privacy_review",
    "pilot_consent",
    "rollback_drill",
)


def summarize(lines):
    samples = []
    errors = invalid = 0
    for line in lines:
        if len(line) > 16384:
            invalid += 1
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise TypeError
            if row.get("message") != "request_completed":
                continue
            status = row["status"]
            elapsed = row["duration_ms"]
            if (
                type(status) is not int
                or not 100 <= status <= 599
                or type(elapsed) not in (int, float)
                or not math.isfinite(elapsed)
                or elapsed < 0
            ):
                raise ValueError
            samples.append(elapsed)
            errors += int(status >= 500)
        except (TypeError, ValueError, KeyError, OverflowError):
            invalid += 1
        if len(samples) > 100000:
            raise ValueError("Limit input to 100,000 requests")
    samples.sort()
    return {
        "requests": len(samples),
        "server_errors": errors,
        "invalid_rows": invalid,
        "p95_ms": samples[math.ceil(0.95 * len(samples)) - 1] if samples else None,
    }


def evaluate(metrics, evidence, today):
    blockers = []
    if metrics["requests"] < 100 or metrics["invalid_rows"]:
        blockers.append("telemetry coverage")
    if metrics["server_errors"] > metrics["requests"] * 0.01:
        blockers.append("server errors")
    if metrics["p95_ms"] is not None and metrics["p95_ms"] > 1000:
        blockers.append("latency")
    seen = set()
    for gate in GATES:
        entry = evidence.get(gate, {})
        try:
            reference = entry["reference"]
            age = (today - datetime.strptime(entry["date"], "%Y-%m-%d").date()).days
            if (
                not re.fullmatch(r"[A-Z0-9-]{4,64}", reference)
                or reference in seen
                or entry["passed"] is not True
                or not 0 <= age <= 30
                or not entry["reviewer"].strip()
                or not entry["owner"].strip()
                or entry["reviewer"].strip().casefold()
                == entry["owner"].strip().casefold()
            ):
                raise ValueError
            seen.add(reference)
        except (AttributeError, KeyError, TypeError, ValueError):
            blockers.append(gate)
    return blockers


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", type=Path)
    parser.add_argument("attestations", type=Path)
    args = parser.parse_args()
    if args.logs.stat().st_size > 67108864 or args.attestations.stat().st_size > 65536:
        parser.error("Input too large")
    with args.logs.open() as stream:
        metrics = summarize(stream)
    evidence = json.loads(args.attestations.read_text())
    if not isinstance(evidence, dict):
        parser.error("Expected JSON object")
    blockers = evaluate(metrics, evidence, datetime.now(UTC).date())
    print(
        json.dumps(
            {
                "metrics": metrics,
                "blockers": blockers,
                "result": "hold" if blockers else "manual sign-off required",
            },
            indent=2,
        )
    )
    raise SystemExit(1 if blockers else 0)
