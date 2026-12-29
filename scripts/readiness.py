"""Local operational evidence review. Does not connect to any deployment."""

import argparse
import hashlib
import io
import json
import math
import re
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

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


def manifest(commit, logs, attestations):
    if not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("Full lowercase commit required")
    return (
        "CyberShield readiness v1\n"
        + commit
        + "\n"
        + hashlib.sha256(logs).hexdigest()
        + "\n"
        + hashlib.sha256(attestations).hexdigest()
        + "\n"
    ).encode("ascii")


def signed_review(payload, keys, signatures):
    if len(keys) != 2 or len(signatures) != 2:
        return False
    try:
        public = [load_pem_public_key(k) for k in keys]
        if not all(isinstance(k, Ed25519PublicKey) for k in public):
            return False
        if public[0].public_bytes_raw() == public[1].public_bytes_raw():
            return False
        for key, signature in zip(public, signatures, strict=True):
            key.verify(signature, payload)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def unique_fields(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("Duplicate field")
        result[k] = v
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", type=Path)
    parser.add_argument("attestations", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--print-manifest", action="store_true")
    parser.add_argument("--trust-dir", type=Path)
    parser.add_argument("--signatures", type=Path)
    args = parser.parse_args()
    if args.logs.stat().st_size > 67108864 or args.attestations.stat().st_size > 65536:
        parser.error("Input too large")
    try:
        logs = args.logs.read_bytes()
        raw = args.attestations.read_bytes()
        metrics = summarize(io.StringIO(logs.decode("utf8")))
        evidence = json.loads(raw, object_pairs_hook=unique_fields)
        if not isinstance(evidence, dict):
            raise TypeError
        blockers = evaluate(metrics, evidence, datetime.now(UTC).date())
        payload = manifest(args.commit, logs, raw) if args.commit else None
        if args.print_manifest:
            if blockers or not payload:
                parser.error("Resolve evidence gaps and supply --commit before signing")
            print(payload.decode("ascii"), end="")
            raise SystemExit(0)
        roles = ("security", "operations")
        if not (
            payload
            and args.trust_dir
            and args.signatures
            and signed_review(
                payload,
                [(args.trust_dir / (role + ".pem")).read_bytes() for role in roles],
                [(args.signatures / (role + ".sig")).read_bytes() for role in roles],
            )
        ):
            blockers.append("independent signatures")
    except (OSError, TypeError, ValueError, RecursionError):
        parser.error("Unable to validate evidence or signature files")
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
