# Phase 23 · Continuous integration and recovery

API and web version 0.23.0 use the existing 0012_hardening schema. No new migration or data conversion is required. The desktop client remains at 0.21.0. The [release approval procedure](PHASE22.md) and [operational checklist](PHASE21.md) still apply.

## Validation on pushes and pull requests

All checkout, Python setup and Node setup actions are pinned to upstream release commits with a Node 24 runtime. When updating a pin, verify the release tag, commit and action.yml runtime. Checkout does not persist Git credentials. Node 24 is also used for web tests and the container build. The workflow has read-only repository permissions and no publishing or deployment step.

The backend job provisions restricted PostgreSQL access and runs unit, integration, migration consistency, readiness and Compose checks. It then exercises the application using the runner's Chrome and a separate Playwright environment. The browser script starts temporary API and Vite processes on 127.0.0.1, waits for the restricted-role readiness probe through the proxy and stops both processes on exit. The dedicated test database is modified. The sandbox gateway is disabled for this run.

To reproduce locally, install backend development dependencies and run npm ci in frontend. Use the dedicated disposable test database from the earlier validation instructions. Activate the backend Python environment and run from the repository root with a separate browser Python containing playwright==1.62.0.

    CS_BROWSER_TEST=1 BROWSER_PYTHON=/path/to/browser/bin/python CS_CHROMIUM_PATH=/usr/bin/chromium bash scripts/browser-ci.sh

Use a fresh test database or wait for the authentication throttle window between repeated walkthroughs. Keep ports 8000 and 5173 free.

## Restore rehearsal

After all writers stop, scripts/restore-ci.sh streams a custom-format dump inside the disposable CI environment into a randomly named database on the same PostgreSQL service. It compares the public table inventory and ordered JSON row fingerprints, requires a populated journal and checks that the restricted role sees no journal rows before tenant selection. It cleans up only the new database. A terminated Docker service can interrupt cleanup. The script expects a dedicated PostgreSQL test container and PG_TEST_CONTAINER, PG_TEST_OWNER, PG_TEST_DB and PG_TEST_RUNTIME. Never point it at shared infrastructure. No database dump or row values are uploaded.

A successful rehearsal checks that this fixture can be restored with existing roles. It does not exercise off-site backup access, key recovery, cross-region failover, live replication or recovery time commitments.

## Sandbox payment contract

OAuth and STK responses must be uncompressed application/json objects no larger than 16 KiB. Duplicate object fields, malformed tokens and redirects fail closed. Callback configuration must use HTTPS without credentials, query strings or fragments. Never send a live charge to validate this adapter. Tests intercept HTTP requests locally. A failed query leaves the previous invoice unchanged. A push whose outcome is uncertain still requires operator reconciliation. See the Phase 22 guide before retrying.

Live credentials, external sensor acceptance, independent review and customer pilot approval remain outside these checks. Passing CI authorizes no rollout.
