#!/bin/sh
set -eu
export CS_PUBLIC_HOST=soc.example.test CS_CERT=/tmp/example.crt CS_KEY=/tmp/example.key
export POSTGRES_PASSWORD=fixture CS_AUTH_KEY=fixture CS_DATABASE_URL=fixture CS_MIGRATION_DATABASE_URL=fixture
docker compose -f compose.yaml -f compose.enterprise.yaml config --format json | python3 -c '
import json,sys
s=json.load(sys.stdin)["services"]
assert all(not s[k].get("ports") for k in ("api","db","migrate"))
assert s["api"]["read_only"] and s["api"]["environment"]["CS_ENVIRONMENT"]=="production"
assert "CS_MIGRATION_DATABASE_URL" not in s["api"]["environment"]
assert not {"CS_DATABASE_URL","CS_AUTH_KEY"}.intersection(s["api"]["environment"])
assert {v["source"] for v in s["api"]["secrets"]}=={"CS_DATABASE_URL","CS_AUTH_KEY"}
assert not s["migrate"].get("environment")
assert "POSTGRES_PASSWORD" not in s["db"]["environment"]
assert [p["target"] for p in s["web"]["ports"]]==[8443]'
