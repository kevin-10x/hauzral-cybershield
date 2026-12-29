# Phase 7 validation — 2026-12-28

Version 0.7.0; migration 0007_detection_alerts. All integration and browser
checks used disposable local PostgreSQL 16.16 databases and synthetic lab
users, authorized assets, enrollment credentials and fixed test events.
No customer data or external devices were contacted.

## Actual results

| Check | Result |
|---|---|
| Full PostgreSQL backend suite | 134 passed, no skips/failures; one dependency deprecation warning |
| Native verify without DB | 82 passed, 52 DB-dependent tests skipped; all 52 passed in the full suite |
| Python dependency check | Passed |
| Ruff lint/format | Passed; 81 Python files |
| Phase 1–6 migration chain plus Phase 7 upgrade | Passed in disposable DB |
| Alembic schema comparison | Passed, no new upgrade operations |
| Phase 7 downgrade to 0006, re-upgrade and role provisioning | Passed in disposable DB; downgrade deletes detection/alert history |
| Restricted runtime role verification | Passed; 16 forced-RLS tables |
| Frontend unit suite | 35 passed in seven files |
| TypeScript/Vite production build | Passed |
| Chromium browser integration | Passed at 1440px and 390px |
| Previous migrations | 0001–0006 byte-identical to Phase 6 archive |
| Archive and diff checks | Passed |

169 backend/frontend tests passed (134 + 35), plus the browser workflow.
The suite includes 23 new backend tests for the bounded rule grammar, no-op
and stale revisions, exact UTC and tenant/asset boundaries, thresholds,
historical revision linkage, unique alerts under concurrent evaluations,
bounded evidence, capacity and revision limits, state workflow, audit and
permissions, RLS/grants, synthetic-only production gate, throttle, and event
retention compatibility. All prior Phase 6 tests continue to pass.

The browser used the actual Python client to enroll to a documented local
test asset, send an authenticated heartbeat and ingest two fixed synthetic
events. It configured a rule, evaluated and created one alert, repeated the
run without creating a duplicate, displayed retained evidence, acknowledged
and resolved the alert, filtered/reset the alert explorer, disabled the rule
with a second revision, and displayed both history entries. Viewer access
was denied. Earlier registration, asset authorization, agent revocation,
workspace/settings, MFA and session workflows also passed. Desktop and
mobile screenshots were visually reviewed; no horizontal page overflow at
390px. An initial ambiguous test locator for the resolved status was fixed;
the product transition itself had succeeded. Rule editor select styling was
aligned with the existing UI. Screenshots are not included in the archive.

## Decisions and limitations

- Only fixed synthetic event types already supported by Phase 6. Human-
  initiated evaluation examines retained records from the prior 24 hours,
  grouped by asset and fixed UTC-aligned 5/15/60 minute windows. Boundary
  windows may be partial; no sliding windows or scheduled/ingestion-triggered
  evaluation, actual attacks, real logs, live monitoring or automatic response.
  The production evaluation path is disabled. High priority is a lab rule's
  configured priority, not proof of compromise.
- Enabled current revisions may evaluate earlier retained events. Each
  tenant/rule/revision/asset/window has at most one alert, even after
  resolution. New rule revisions may legitimately match prior windows.
  Counts and first threshold evidence are immutable when the alert is
  created; later arrivals do not update it. No reopen or deletion workflow.
- Boundaries: 25 rules/org, 20 revisions/rule (last reserved for disabling),
  1–20 event threshold, 10,000 retained events examined, 50 new alerts/run,
  1,000 retained alerts/org, six evaluations/min/org and 60/min/IP. Explicit
  backpressure rather than silent eviction. No alert archive policy yet.
  These engineering limits are not production throughput benchmarks.
- Evidence snapshots survive authorized Phase 6 event retention and show
  whether the source row remains. No claim of evidentiary chain of custody,
  legal deletion policy or comprehensive evidence retention. Asset display
  labels can change independently of the original stable asset identity.
- Human role checks, scoped privileges, composite provenance references,
  forced row-level policies, transactional organization locking, optimistic
  versions and audit provide defense in depth; not protection from arbitrary
  SQL execution. Machine identities cannot manage rules or alerts.
- No notification delivery, external SIEM integration, independent penetration
  test, production load/resilience evaluation, Docker Compose or remote CI
  run. The existing Starlette TestClient deprecation warning remains.
  No public deployment or repository push. Do not process customer data.
- Keep existing private environment and encryption key, back up the database,
  apply migration and re-provision the restricted app role before operating.
  A downgrade is destructive to detection and alert data. The existing
  Phase 6 local agent protocol and version remain unchanged.

Next: Phase 8 — authorized passive network telemetry using lab fixtures;
see phase8-prompt.md.
