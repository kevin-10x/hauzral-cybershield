# Phase 3 validation — 2026-12-28

Build 0.3.0, migration 0003_command_center. Tests were run in the Codex workspace
against synthetic accounts in disposable loopback-only infrastructure, never customer data.

## Executed results

| Check | Actual result |
|---|---|
| Python package consistency | pip check passed |
| Backend lint and formatting | Ruff checks passed; 52 Python files formatted |
| Backend tests with PostgreSQL 16 | 36 passed, no skips/failures, 1 dependency deprecation warning |
| Native verify script without a database | 16 passed, 20 skipped (DB prerequisite); frontend tests and build passed |
| Fresh migrations and schema comparison | Upgrade head and alembic check passed; no new upgrade operations |
| Migration roundtrip | Downgrade to 0001 and re-upgrade to head passed |
| Provisioned-role downgrade | Downgrade 0003 to 0002 removes audit SELECT from the existing restricted login; re-upgrade and re-provision passed |
| Restricted role provisioning | Runtime role verification passed |
| Frontend tests | 18 passed across three files |
| Production frontend bundle | TypeScript typecheck and Vite build passed |
| Browser integration | Chromium desktop (1440px) / mobile (390px) passed |
| Diff checks | git diff --check passed |

The full backend suite includes the previous identity/security tests and new tests
for real dashboard counts, no fabricated telemetry, role-specific metric visibility,
stale settings versions, valid time zones, private preferences, membership-removal
cascade, cross-tenant request denials, raw RLS fences, audit permissions/pagination
and local calendar boundaries. Audit remains append-only; global identity events
are not visible in tenant queries.

Browser workflows: account registration, actual counts and audit activity, range
selection, null telemetry display, saving organization and personal settings,
reload persistence, light/dark appearance, invitation acceptance, viewer role
restrictions, mobile layout, switching two workspaces with different settings,
MFA, recovery-code login, refresh, logout. Reviewed screenshots of the dashboard,
light settings and mobile viewer. No browser page errors or horizontal page overflow
in tested layouts. The browser suite is reproducible with scripts/browser_smoke.py
and a dedicated migrated/provisioned test database.

## Decisions and limitations

- UTC and seven calendar days are the default (Africa/Nairobi is available).
- The measured MFA coverage is among active members, not a total cyber risk score.
  Time window filters audit history, not the current posture snapshot.
- Missing integrations show null counts rather than fabricated zero threats.
  Notification preferences persist, but delivery is not implemented.
- Audit reads show only permitted tenant events and limited fields; actor display names
  are current account names, not immutable historical snapshots. Pagination is bounded
  offset-based; concurrent event inserts can shift pages. No audit export/retention
  policy or tamper-evident external archive has been implemented.
- The API has not undergone independent penetration testing or high-volume/load testing.
  Email verification, password reset, production TLS, backups/restore, verified security
  integrations, provisioning hardening and incident tooling remain future work.
- The Starlette TestClient dependency emits a deprecation warning; tests pass.
- Docker Compose and remote GitHub Actions were not run in this environment. Native
  PostgreSQL, FastAPI, Vite and Chromium were verified instead. No deployment or push.
- Downgrade is a destructive configuration rollback (settings/preferences are dropped).
  Back up persistent data and the MFA encryption key before upgrading/downgrading.

Next: Phase 4 asset inventory and documented authorization, without active scanning.
