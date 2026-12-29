# Phase 4 validation — 2026-12-28

Version 0.4.0, Alembic revision 0004_asset_inventory.
All integration/browser checks used disposable PostgreSQL 16.16 and synthetic user,
organization, asset and authorization records. No customer DB or external asset was contacted.

## Actual test results

| Check | Result |
|---|---|
| Python dependency consistency | pip check passed |
| Backend Ruff lint and format | Passed; 59 Python files formatted |
| Full PostgreSQL backend suite | 58 passed, no skips or failures; 1 dependency deprecation warning |
| Native verify without DB | 32 passed, 26 DB-dependent tests skipped |
| Fresh migrations through Phase 3 then Phase 4 | Passed |
| Migration schema comparison (alembic check) | Passed; no new upgrade operations |
| Phase 4 downgrade to 0003 then upgrade/re-provision | Passed with disposable schema, destructive inventory rollback |
| Restricted PostgreSQL runtime grants | Provisioning verified; cross-tenant and immutable-field checks passed |
| Frontend unit tests | 24 passed across 4 files |
| Production frontend build | TypeScript typecheck and Vite build passed |
| Browser integration | Passed on Chromium desktop (1440px) and mobile (390px) |
| Prior migration integrity | Phase 1–3 files byte-identical to the delivered Phase 3 archive |
| Diff checks | Passed |

82 automated unit/integration tests passed (58 backend + 24 frontend).
The backend suite includes 22 new Phase 4 checks: single-target validation,
normalization, attestation, documented scope/expiry validation, lifecycle, search,
pagination, stale concurrent writes, revision supersession, scheduled-to-active-to-expired
status, revocation, archival, dashboard counts, viewer/analyst/auditor/admin permissions,
foreign tenant IDs, direct RLS, composite tenant FK, immutable scope/purpose and denied
runtime asset deletion. Previous identity and Command Center tests passed with the
intended asset dashboard contract update.

Browser suite extends the existing identity, invitation, MFA, recovery, settings and
workspace-switching flows with registration, declared address fields, recording an
authorization, editing and superseding the approval, revocation, irreversible
archive, recorded history, list/search, actual inventory count and viewer denial.
Verified mobile rendering without page overflow; inventory rows render as cards on
mobile. Reviewed desktop inventory, authorization detail and mobile inventory screenshots.
An earlier mobile overflow and an accessible category label issue were identified and fixed;
the final browser run passed with no page errors.

## Decisions and limitations

- Owners and admins manage assets and approvals; analysts/auditors read inventory and
  documentation; viewers cannot see asset details or the inventory count.
- Authorization is a documentary attestation from a permitted user, not independent
  verification of ownership, evidence, scope or consent. No real device has been connected.
  No DNS lookups, scanning, agent enrollment, remote commands or collection.
- Permitted scopes are fixed and bounded to a single asset revision with target snapshot.
  Validity is limited to current/future intervals ending no more than 365 days after
  creation. All meaningful asset edits supersede previous authorization records, even
  cosmetic name/owner/category changes. A no-op edit preserves revision.
- Archive is irreversible at the application level in this build. History remains
  readable but the approvals are ineffective. Explicit revocation remains possible.
- Expiry and revision status are calculated on each read (no background scheduler).
  UI status is a snapshot until refresh. No independent approval workflow, attachment
  evidence store, idempotency key, bulk import, asset restoration, alerting or live health.
- Search and offset pagination are bounded but are not a fixed snapshot during concurrent
  changes. No high-volume load testing, external tamper-evident archive, retention policy
  or independent security assessment. RLS is defense in depth, not arbitrary-SQL isolation.
- Existing Starlette TestClient deprecation warning remains. Docker Compose and remote
  CI were not executed here. Native development servers and PostgreSQL were verified.
  Do not deploy publicly or process customer data. No Git push or deployment performed.
- Back up before migrating a real development database; rollback drops Phase 4 tables.
  Keep the original encryption key, DB data and private config. Re-provision grants.

Next: **Phase 5 — endpoint enrollment and authenticated heartbeats** (explicitly
authorized lab assets only); see phase5-prompt.md.
