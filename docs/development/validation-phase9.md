# Phase 9 validation — 2026-12-28

Version 0.9.0; migration 0009_vulnerability_management. Tests use disposable
PostgreSQL 16.16 and invented records, scoped lab asset approvals and loopback
clients. No customer data or live vulnerability assessment.

## Actual results

| Check | Result |
|---|---|
| Full PostgreSQL backend tests | 208 passed; no skipped or failed |
| Phase 9 backend tests | 35 passed (included in full suite) |
| Native verify without DB | 134 passed, 74 DB-dependent tests skipped; all 74 passed with PostgreSQL |
| Python dependency check | Passed |
| Ruff lint and formatting | Passed, 96 backend Python files formatted |
| Phase 8 → Phase 9 migration and re-provisioning | Passed |
| Alembic metadata comparison | Passed, no new upgrade operations |
| Downgrade to Phase 8, re-upgrade and restricted-role provisioning | Passed after fixing policy dependency order |
| Restricted runtime verification | Passed; 22 forced-RLS tables |
| Frontend unit tests | 44 passed across 9 files (5 new) |
| TypeScript/Vite build | Passed |
| Chromium browser integration | Passed at 1440px desktop and 390px mobile |
| Earlier migrations and archive integrity | Verified against saved Phase 8 archive |

252 backend/frontend tests passed (208 + 44) plus the browser integration.
The 35 new backend tests cover strict synthetic schemas and consent, fixed
classification, exact scope/revision/target/expiry, incompatible assets,
duplicates and conflicting sets, quota and concurrency, filters and overview,
linear remediation transitions, stale version conflict, immutable history,
scoped permission and RLS, deferred revision pointer safety, overdue logic,
retention and production write gate.

Browser: registered approved Demo server and recorded current
vulnerability_assessment authorization. Selected three invented findings and
explicit consent; dashboard showed 3 unclosed, 1 critical, 0 overdue, 0 closed.
Assessment provenance and severity filtering worked. Progressed the critical
finding through all four immutable history revisions; dashboard showed
2 unclosed, 0 critical, 0 overdue, 1 closed. Overview showed 2 synthetic lab
findings, while other module counts remained correct. Viewer access was
denied. Earlier registration, inventory, agent, event, alert, network, audit,
settings, workspace, MFA and sign-out workflows also passed. Desktop and mobile
screenshots reviewed; no horizontal overflow. Screenshots not packaged.

An initial downgrade was blocked by mutually dependent RLS policies. New
migration explicitly drops the cross-referential policies before table
removal; rollback/re-upgrade and schema/role verification then passed.
Existing Starlette TestClient deprecation warning and npm environment
configuration warning remain; no test failure.

## Decisions and limitations

- One immutable assessment per exact valid approval; fixed catalog only, no
  arbitrary findings, scanners, real vulnerability discovery, CVE ingestion,
  CVSS computation, remote commands or auto-remediation.
- Remediation is linear and closure terminal. Notes and history are immutable
  while retained. Aging/approval status computed from server timestamps.
  Expired/revoked/superseded authorization blocks recording, not review of
  retained fixtures. Closure is not real-world verification.
- Organization-locked bounds: 250 assessments / 1000 findings, 12 recording
  requests/min/org, 60/min/IP, existing 64 KiB ceiling. Owners/admins explicitly
  purge only whole expired-approval assessments whose findings have all been
  closed for 90 elapsed days. No silent eviction.
- Scoped human-only RLS and runtime grants add defense in depth to server role
  checks. Shared restricted runtime is not arbitrary-SQL defense. Attestation
  does not independently verify permission.
- Only local development/test recording and triage; no real data. No Docker
  Compose execution, remote CI, independent penetration testing, load testing,
  production readiness or legal compliance assessment. No public deployment
  or repository push. Preserve DB, private env, key and credentials on upgrade.

Next: Phase 10 — controlled synthetic threat intelligence (phase10-prompt.md).
