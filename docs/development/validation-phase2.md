# Phase 2 validation report

Version 0.2.0 — Identity and access management.
Previous Phase 1 artifacts and migration history have been retained.

## Executed checks
- Python 3.12.16, locked backend dependency installation, Ruff lint and formatting.
- PostgreSQL 16.16 temporary database: migration upgrade, Alembic consistency check
  (no pending operations), downgrade to 0001, re-upgrade and separate restricted role provisioning.
- Backend: **30 passed** in the final full PostgreSQL suite.
  Includes authentication, generic failures, CSRF, registration restrictions, 413 body cap,
  session expiry/rotation, concurrent refresh reuse, logout, secure cookie flags,
  authorization, cross-tenant denial, raw RLS and transaction-local context reset,
  immutable owner restrictions, invitation acceptance/revocation, MFA and encrypted secret
  storage, recovery-code replay rejection, rate limiting, and privileged runtime-role refusal.
- Frontend: **11 tests passed**; TypeScript checking and Vite production build passed.
- Desktop/mobile Chromium with real Vite/FastAPI/PostgreSQL: signup, invitations,
  viewer restrictions, TOTP enrollment, recovery-code login, reload/session refresh,
  logout, roadmap and responsive navigation. No uncaught browser errors.
- Inspected rendered identity screen. No real customer data, external security systems,
  live scans or public infrastructure were used.

## Limitations
- Docker/Compose unavailable; updated Dockerfiles and YAML were checked structurally only.
- GitHub Actions CI is configured but not run remotely. No repository was pushed or deployed.
- One test dependency deprecation warning (Starlette TestClient/httpx) persists.
- Email verification, automated invitation delivery, password reset, owner transfer,
  WebAuthn, forced organizational MFA policies, session cleanup and key rotation/recovery
  workflows are not yet implemented. Invitation tokens are manually shared.
- Login requires a correctly configured restricted DB login and encryption key.
- Multi-tab rotation uses browser Web Locks where available; concurrent unsupported-browser
  refreshes can result in safe forced reauthentication. One account per browser origin.
- Fixed-window throttling and declared-body-size checks are baseline controls; full
  streaming size/edge rate limits and production security review remain required.
- Local development only, not independently security-audited or production ready.
