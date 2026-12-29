# Phase 5 validation — 2026-12-28

Version 0.5.0, Alembic revision 0005_endpoint_agents. All database and browser
integration tests used synthetic accounts, asset declarations and explicit local
test authorization, never a customer database or external device.

## Actual execution results

| Check | Result |
|---|---|
| Earlier full backend suite, disposable PostgreSQL 16.16 | 77 passed, no skips |
| Earlier database migration and restricted provisioning | Phase 4 → Phase 5 upgrade, alembic check, downgrade to 0004 and re-upgrade/re-provision passed in disposable DB |
| Earlier browser integration | Passed prior workflows and actual foreground local Python agent enrollment, accepted heartbeat, online count, revocation, viewer restriction and responsive layout |
| Final backend suite without DB | 52 passed, 35 database-dependent tests skipped, 1 existing dependency warning |
| Final pip check, Ruff lint/format | Passed; 67 Python files formatted |
| Final frontend unit tests | 28 passed across five files |
| Final frontend build | TypeScript and Vite passed |
| Offline Phase 5 upgrade/downgrade SQL generation | Passed |
| Historical migration bytes | Revisions 0001–0004 identical to source Phase 4 archive |
| Diff and archive integrity checks | Passed |

The first full PostgreSQL run covered enrollment, credential hashes, concurrent
single-use consumption, replay rejection, expiry, authorization/revision invalidation,
revocation, RBAC, direct RLS, cross-tenant isolation, limits, and measured counts;
all previous Phase 1–4 tests passed. The browser test used the lab agent itself,
observed a successful sequence 1 and the measured online count change to one, then
revocation changed it to zero. It retained the earlier identity and asset workflows.
After the first full run, extra local client checks and two database integration
tests (approval expiry cap/concurrent heartbeat and production configuration)
were added. The workspace resumed without its disposable PostgreSQL or Chromium
processes/files; the final verification therefore reran all non-database checks,
including the eight local client tests, but did not reproduce the complete final
87-test backend suite or browser run. The final DB-dependent skip count is explicit;
the two additional DB tests still require confirmed execution on a disposable DB.
Do not interpret skipped tests as passes.

## Decisions and limitations

- Enrollment is a one-time opt-in for one precise registered asset revision and
  existing unexpired endpoint_telemetry approval. No independent proof of ownership,
  hardware identity or approval evidence. OS family/version are self-reported.
- Token at most 10 minutes; credential at most 30 days, both capped by approval.
  Scope, revision, archive and revocation are checked on every heartbeat. Credentials
  are hashed, not retrievable after initial disclosure. No automatic rotation or
  persistence on the client; revoke and reissue to restart.
- Online means accepted heartbeat within 120 seconds. Status is calculated at request
  time and reflects the last UI refresh, not endpoint safety, malware status or trust.
  The summary counts historical agent records as enrolled; online excludes invalid,
  revoked or expired records. No security events, alerts, assessments or live protection.
- Local agent requires explicit YES consent, disables proxy and redirects, accepts
  literal HTTP loopback only, sends no commands, files, process data or secret material
  beyond the protocol credential. Linux verified; Windows/macOS not individually
  executed. No background installer, remote transport or automatic device discovery.
  Issuance and machine protocol disabled in production mode; production TLS,
  remote identity and secure durable credential storage are not implemented.
- RLS guards accidental unscoped queries; not a defense against arbitrary SQL access.
  Rate/body limits are not independently load-tested. No independent penetration test,
  telemetry retention workflow, disaster recovery exercise, or remote CI execution.
  Docker Compose not executed. No push or deployment. Starlette TestClient warning
  persists. Do not deploy publicly or connect customer devices.
- Back up the original DB and maintain private config and the original Fernet key.
  Upgrade and rerun restricted-role provisioning; downgrade destroys Phase 5 history.

Next: Phase 6 — bounded synthetic event ingestion, see phase6-prompt.md.
