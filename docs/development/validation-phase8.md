# Phase 8 validation — 2026-12-28

Version 0.8.0; migration 0008_network_telemetry. All database and browser
tests used disposable PostgreSQL 16.16 instances and synthetic users,
lab authorizations, credential records and fixtures. The included client
communicated only with the loopback API; no real traffic, external network
targets or customer data were accessed.

## Actual results

| Check | Result |
|---|---|
| Full PostgreSQL backend test suite | 173 passed, no skips/failures; one existing dependency deprecation warning |
| Native verify without DB | 110 passed, 63 DB-dependent tests skipped; all 63 passed with PostgreSQL |
| Python dependency check | Passed |
| Ruff lint and formatting | Passed; 89 backend files and separate network fixture client |
| Phase 1–7 migrations followed by Phase 8 upgrade | Passed |
| Alembic metadata comparison | Passed; no new upgrade operations |
| Phase 8 → 0007 downgrade, re-upgrade and role provisioning | Passed in disposable DB; destructive to new records |
| Restricted runtime verification | Passed; 19 forced-RLS tables |
| Frontend unit suite | 39 passed across eight files |
| TypeScript/Vite production build | Passed |
| Chromium browser integration | Passed at 1440px desktop and 390px mobile |
| Previous migrations | 0001–0007 byte-identical to Phase 7 archive |
| Diff and ZIP integrity | Passed |

212 backend/frontend tests passed (173 + 39), plus browser integration.
32 network-specific cases cover strict fixture schema/UUIDv4, bounds and
unknown properties, explicit confirmation, scope eligibility including
production asset denial, stale revisions, source count quota, normalized
severity and receipts, exact provenance, duplicate retries and changed
metadata rejection, literal search and filters, pagination, dashboard
separation, audit, asset edit/archive, approval and source revocation,
expiry, concurrent duplicate and quota races, human permissions, machine
RLS and source/tenant separation, denied update/delete, eligible retention
and accounting mismatch, protocol separation, wire cap, throttle and
production gate. Seven additional tests cover the opt-in client's safe
loopback URL restrictions and identical fixture retry behavior.

The browser registered a declared test server, saved current passive
monitoring authorization, issued a scoped credential in the UI, and used
the actual local fixture client to submit three invented records plus
the identical retry (3 accepted, then 3 duplicate). The dashboard showed
one ready source, three retained records, three last-day records and
one synthetic warning; TCP/UDP/ICMP one record each, nine invented samples
summed. The UDP filter showed only the DNS test metadata, reset restored
three rows, source-scoped filter worked, credential was removed from the
UI on Done, purge was disabled with no eligible rows, and revocation
changed ready count to zero while preserving three records. Overview
showed the measured network fixture count without changing endpoint
events or detection alerts. Viewer access denied. Prior Phase 1–7 workflows,
workspace switching, MFA, logout and preferences passed. An early browser
run had an ambiguous test locator matching an option and a record label;
test was scoped to the result list and passed on rerun. Desktop/mobile
screenshots were reviewed internally and are not included.

## Decisions and limitations

- Lab prerequisites include a registered test/development asset, exact
  current passive_network_monitoring approval tied to its asset revision,
  declared single target, and explicit consent. Source identity is
  credential provenance, not proof of device identity, ownership or live
  packet capture. Network source credentials are returned once, reusable
  until earlier of seven days/approval expiry and permanently revocable.
  No automatic rotation, live sensor heartbeat or source deletion.
- Only four fixed synthetic types, compatible TCP/UDP/ICMP, direction and
  bounded invented sample_count are accepted; no addresses, domains, ports,
  traffic contents, real logs or arbitrary payload. Server receipt time
  and derived warning/info. The client uses literal loopback, disabled
  proxy and redirects, private terminal prompt, no retained secret.
  Production issuance and ingestion disabled. No actual Suricata/Zeek
  integration or active scanning, no automatic cross-module alerts.
- Limits: 100 historical sources/org; 10,000 retained rows/org; 20
  events/request; 4 KiB actual body; 6 batches/min/credential, 120/min/IP.
  Exact per-source UUID idempotency and count quota transactional with
  existing org lock. No silent eviction or source archive. Manual purge
  after 30 elapsed days and credential expiry, with count consistency and
  audit. No production retention/erasure or legal compliance claim.
- Forced RLS, narrow machine asset/approval read fence, scoped grants,
  composite provenance, organization lock and app authorization are
  defense in depth for ordinary scoped queries; not arbitrary-SQL defense.
  Shared restricted database runtime still needs independent review.
- No actual packet capture, SIEM, live network analytics, production TLS,
  secure durable secret storage, load/resilience benchmarks, independent
  penetration test, Docker Compose run or remote CI run. Existing Starlette
  TestClient dependency deprecation warning remains. No public deployment
  or repository push. Do not process customer data in this build.
- Preserve database, private env, Fernet key and credentials on upgrade;
  back up before migration and re-provision. Downgrade removes new
  network history. Existing endpoint agent protocol/version unchanged.

Next: Phase 9 — authorized vulnerability management with bounded lab
fixtures; see phase9-prompt.md.
