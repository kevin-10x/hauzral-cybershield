"""Offline synthetic EVE/Zeek JSONL conversion and durable loopback delivery."""

import argparse
import getpass
import json
import sqlite3
from pathlib import Path
from uuid import uuid4

if __package__:
    from .fixture import submit
else:
    from fixture import submit


def normalize(source, item, direction):
    if not isinstance(item, dict) or direction not in ("internal", "egress", "ingress"):
        raise ValueError("Invalid metadata")
    if source == "eve":
        kind = {
            "alert": "policy_test_failed",
            "flow": "flow_sample",
            "dns": "dns_sample",
            "tls": "tls_sample",
        }.get(item.get("event_type"))
    elif source == "zeek":
        kind = {"conn": "flow_sample", "dns": "dns_sample", "ssl": "tls_sample"}.get(
            item.get("_path")
        )
    else:
        raise ValueError("Unsupported format")
    transport = str(item.get("proto", "tcp" if kind == "tls_sample" else "")).lower()
    if not kind or transport not in ("tcp", "udp", "icmp"):
        raise ValueError("Unsupported record")
    if (kind == "tls_sample" and transport != "tcp") or (
        kind == "dns_sample" and transport == "icmp"
    ):
        raise ValueError("Invalid transport")
    return {
        "event_id": str(uuid4()),
        "event_type": kind,
        "transport": transport,
        "direction": direction,
        "sample_count": 1,
    }


def enqueue(db, source, lines, direction, source_id):
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS queue (source_id TEXT, payload TEXT)")
        size = db.execute("SELECT count(*) FROM queue").fetchone()[0]
        for line in lines:
            if len(line) > 16384 or size >= 1000:
                raise ValueError("Queue or line limit exceeded")
            row = normalize(source, json.loads(line), direction)
            db.execute("INSERT INTO queue VALUES (?,?)", (source_id, json.dumps(row)))
            size += 1


def flush(db, base, secret, source_id):
    from hashlib import sha256

    if sha256(secret.encode()).hexdigest() != source_id:
        raise ValueError("Source mismatch")
    count = 0
    while True:
        rows = db.execute(
            "SELECT rowid,payload FROM queue WHERE source_id=? ORDER BY rowid LIMIT 10",
            (source_id,),
        ).fetchall()
        if not rows:
            return count
        result = submit(
            base,
            secret,
            {"synthetic": True, "events": [json.loads(r[1]) for r in rows]},
        )
        values = [result.get(k) for k in ("accepted", "duplicates")]
        if not all(type(x) is int and x >= 0 for x in values) or sum(values) != len(
            rows
        ):
            raise RuntimeError("Incomplete acknowledgement, retained for retry")
        with db:
            db.executemany(
                "DELETE FROM queue WHERE rowid=? AND source_id=?",
                [(r[0], source_id) for r in rows],
            )
        count += len(rows)


def main():
    import os
    from hashlib import sha256

    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--confirm-synthetic", action="store_true", required=True)
    p.add_argument("--queue", type=Path, required=True)
    p.add_argument("--source", choices=["eve", "zeek"])
    p.add_argument("--direction", choices=["internal", "ingress", "egress"])
    p.add_argument("--input", type=Path)
    p.add_argument("--deliver", action="store_true")
    args = p.parse_args()
    if args.input and (
        not args.source or not args.direction or args.input.stat().st_size > 1048576
    ):
        p.error("Specify source, direction and a synthetic file up to 1 MiB")
    secret = getpass.getpass("Synthetic network credential: ")
    source_id = sha256(secret.encode()).hexdigest()
    with sqlite3.connect(args.queue) as db:
        if args.input:
            with args.input.open(encoding="utf8") as lines:
                enqueue(db, args.source, lines, args.direction, source_id)
        if args.deliver:
            print("Acknowledged", flush(db, "http://127.0.0.1:8000", secret, source_id))


if __name__ == "__main__":
    main()
