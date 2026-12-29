# Phase 6 validation — 2026-12-28

Version 0.6.0; migration 0006_security_events. All tests used synthetic users,
assets, authorizations, agent enrollments and event types in disposable local
PostgreSQL 16.16 instances. No customer data or external device was contacted.

## Actual final results

| Check | Result |
|---|---|
| Full PostgreSQL backend tests | 111 passed, no skips/failures; 1 dependency deprecation warning |
| Native verify without DB | 66 passed, 45 DB-dependent tests skipped; the full DB run above passed all 45 |
| Python dependency check | Passed |
| Ruff lint and formatter | Passed; 74 files formatted |
| Phase 1–5 migrations then Phase 6 upgrade | Passed (disposable schema) |
| Alembic schema comparison | Passed, no new upgrade operations |
| Phase 6 → 0005 downgrade then upgrade and re-provision | Passed in disposable DB; destructive to event history |
| Restricted role verification | Passed (12 forced-RLS tables) |
| Frontend unit tests | 31 passed across six files |
| Frontend TypeScript/Vite production build | Passed |
| Browser integration | Passed on Chromium at 1440px and 390px |
| Previous migrations | Revisions 0001–0005 byte-identical to delivered Phase 5 ZIP |
| Diff and archive integrity | Passed |

142 automated backend/frontend tests passed (111 + 31). The full suite now confirms
Phase 5's previously unconfirmed DB cases too. Phase 6 adds 24 backend test cases,
including strict synthetic schema, unknown fields/data rejection, UUIDv4, batch bounds,
explicit cleanup confirmation, fixed synthetic client opt-in, accepted/duplicate counts,
atomic ID conflict, literal asset search, time/type/severity filters, pagination,
dashboard counts, no false heartbeat update, concurrent retry and quota race,
scope rechecks after edit/archive/revoke/expiry, role restrictions, machine RLS with
same- and cross-tenant agents, denied runtime update and live-row deletion, expired
credential retention eligibility, accounting, audit, 4 KiB limit, rate and production gate.

Browser flow used actual Python local agent, not mocked event responses. Enrolled
through UI-generated token, accepted sequence 1 and two fixed synthetic events,
verified overview count, 2 stored/2 last day/1 informational/1 warning, warning
filter, missing asset search, reset, disabled purge with no eligible records, responsive
layout, and viewer restrictions. Prior registration, asset, MFA, invitation, preference,
workspace and session workflows also passed without page errors. Visually reviewed
desktop and mobile event screenshots; not included in the archive. The early browser
run exposed a select accessible-name issue and the next run an ambiguous assertion;
both corrected and final browser execution passed. Retention deletion used a separate
integration test with synthetic aged timestamps and expired credential, not fabricated
UI data.

## Decisions and limitations

- The platform deliberately accepts only six explicitly synthetic event types. The
  client defaults to heartbeat-only; --synthetic-events sends two invented examples.
  Source identity is scoped authenticated agent metadata, not attestation or evidence
  of real security activity. No genuine device logs, arbitrary payload, network scan,
  commands, remote installation, threat detection or alert generation.
- Server assigns UTC receipt time and severity; client IDs random UUIDv4 and
  deduplication per agent. No event occurrence time, durable client retries or signatures.
  Reuse of an ID with a different type rejects the whole batch. Each event remains
  immutable until the authorized retention pathway deletes it.
- 4 KiB body, up to 20 records per request, six batches/min per credential,
  120/min per IP. The 10,000 stored records/org quota is transactional with the
  existing organization lock; duplicates consume no extra quota. Explicit backpressure
  rather than silent eviction. Quota covers event rows, not aggregate audit or DB bytes.
  No production resource/capacity benchmarking or distributed queue.
- Retention is manual owner/admin confirmation, only after 30 elapsed days (720 hours)
  AND source credential expiry; human delete RLS enforces both. No automatic retention,
  arbitrary cutoff, or customer/legal retention policy. Purge deletes permanently;
  the audited action does not record raw event content. Accounting mismatch fails closed
  on purge. Data owner maintenance must preserve count and provenance.
- Current declared asset name may change; original revision is recoverable via retained
  agent/enrollment/approval IDs. Read filters/offset pagination are bounded; not a
  stable snapshot during concurrent writes. Counts measure retained synthetic records.
  An event labelled warning is not a detected threat or proof of protection.
- RLS is defense in depth for restricted app queries, not arbitrary SQL execution
  defense. New events cannot be modified by runtime; purge is deliberately limited.
  No independent penetration test, production TLS, durable secret storage, load test,
  lawful retention/backup review or remote-source deployment. Machine ingestion
  disabled in production setting. Docker Compose and remote CI were not executed.
- Existing Starlette TestClient deprecation warning persists. No repository push or
  public deployment. Do not process customer data in this build.
- Back up previous DB and retain original private env/key/credentials; migrate and
  rerun restricted-role provisioning. Downgrade removes event and usage history.

Next: Phase 7 — versioned detection rules and synthetic alert correlation; see
phase7-prompt.md.
