# Phase 10 validation — 2026-12-28

Version 0.10.0; migration 0010_threat_intelligence. All database and browser
checks used disposable PostgreSQL 16.16 with invented lab indicators, scoped
synthetic endpoint/network records and loopback clients. No real customer data,
external intelligence feeds or active checks against network targets.

## Actual results

| Check | Result |
|---|---|
| Full PostgreSQL backend tests | 238 passed, no skipped or failed |
| Phase 10 backend tests | 30 passed (included in full suite); 52 targeted intelligence/system/workspace tests passed |
| Native verify without DB | 157 passed, 81 DB-dependent tests skipped; all 81 passed with PostgreSQL |
| Python dependency check | Passed |
| Ruff lint and formatting | Passed; 103 backend Python files formatted |
| Phase 9 → Phase 10 migration | Passed |
| Alembic metadata comparison | Passed, no new upgrade operations |
| Downgrade to Phase 9, re-upgrade and role provisioning | Passed in disposable DB |
| Restricted runtime verification | Passed; 24 forced-RLS tables |
| Frontend unit tests | 48 passed across 10 files; 4 new |
| TypeScript/Vite production build | Passed |
| Chromium browser integration | Passed at 1440px desktop and 390px mobile |
| Earlier migrations and archive integrity | Verified against Phase 9 |

286 automated backend/frontend tests passed (238 + 48), plus browser
integration. The 30 new backend cases cover strict source/fixture schemas,
confirmation, bounded lifetime, immutable sequential revisions and cap,
exact endpoint/network provenance, cross-revision deduplication, expiry,
old records, original authorization expiry, revoked source, production
asset exclusion, historic evidence after event deletion, bounded evaluation,
concurrency, role/tenant/machine denial, failed fabricated DB insertion and
immutable runtime grants, Origin protection and production write gate.

Browser: actual local clients submitted authorized synthetic endpoint and
network fixtures for a declared test server. Published three invented
indicators in the UI. First manual evaluation created three matches
(one endpoint, two network; two warnings). Rerun created zero, reporting
three existing matches. Network and info filters worked, and evidence
showed exact approval and reference. Published a disabled second network
policy revision; latest active indicator count became two, three historical
matches remained, and evidence still showed the original reference/revision.
History marked the older revision superseded. Overview showed three matches
and earlier telemetry counts unchanged. Viewer denied. All earlier Phase 1–9
browser flows including asset, settings, audit, endpoint, events, alerts,
network, vulnerabilities, MFA, workspace and logout passed. Screenshots
reviewed; no horizontal overflow. Screenshots are not packaged.

Formatting corrections were made before checks. Existing Starlette
TestClient deprecation and npm environment-configuration warnings remain;
no failed tests.

## Decisions and limits

- Six fixed fictional categories, immutable provenance enum and LAB-prefixed
  reference; 1,7,14,30 elapsed days. Ten revisions per kind; final reserved
  for disabling. No arbitrary addresses, domains, hashes, real IOC values,
  external feed connectors, real threat assertions or network requests.
- Manual retrospective 24-hour matching, active/current unexpired indicator,
  original current source credential and exact authorization for registered
  test/development asset and current revision/target. Matches may refer to
  authorized fixtures received before indicator publication. Original event
  retention is reported; history remains without reconstructing source data.
- Role/tenant checks, org lock, RLS policy and composite provenance constraints,
  immutable grants. RLS is defense in depth for scoped queries, not arbitrary
  SQL defense. 12 publish/min/org, 6 evaluate/min/org, 60/min/IP per operation.
- 100 new matches per run, 1000 retained matches/org; 60 revision records/org.
  No automatic eviction or evidence purge endpoint in this phase; match
  creation stops at capacity. No automatic alert or incident creation.
- Local development only. No production publishing/evaluation or real
  customer processing. No independent penetration test, capacity benchmarking,
  Docker Compose execution, remote CI, public deployment or compliance claim.
  Preserve database, private environment, original key and credentials;
  downgrade destroys the new intelligence history. Back up/export first.

Next: Phase 11 — synthetic incident management (phase11-prompt.md).
