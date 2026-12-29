#!/usr/bin/env bash
# Run against a dedicated migrated local test DB only.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "${CS_BROWSER_TEST:-}" == 1 ]] || { echo 'Disposable test database required'; exit 2; }
: "${CS_TEST_RUNTIME_DATABASE_URL:?Dedicated runtime DSN required}"
export CS_DATABASE_URL="$CS_TEST_RUNTIME_DATABASE_URL"
unset CS_MIGRATION_DATABASE_URL CS_TEST_OWNER_DATABASE_URL CS_TEST_DATABASE_URL
export CS_ENVIRONMENT=test CS_MPESA_SANDBOX=0 CS_REGISTRATION_ENABLED=true
CS_AUTH_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export CS_AUTH_KEY
(cd backend && exec python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log) &
api=$!
(cd frontend && exec node node_modules/vite/bin/vite.js --host 127.0.0.1 --strictPort --port 5173) &
web=$!
trap 'kill "$api" "$web" 2>/dev/null || true; wait || true' EXIT
for attempt in {1..45}; do
  kill -0 "$api" "$web"
  if curl -fs --max-time 3 http://127.0.0.1:5173/api/v1/ready >/dev/null; then
    kill -0 "$api" "$web"
    "${BROWSER_PYTHON:-python}" scripts/browser_smoke.py
    exit 0
  fi
  sleep 1
done
echo 'Test API failed readiness through the UI proxy' >&2
exit 1
