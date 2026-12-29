# API design

## Implemented
- GET /api/v1/health → 200 {status: "ok", service: "cybershield-api", version: "0.10.0"}
- GET /api/v1/ready → 200 {status: "ready", database: "connected"} if connectivity
  succeeds; 503 {status: "not_ready", database: "unavailable" | "not_configured"} otherwise.
- GET /docs and /openapi.json in development only.
- Application HTTP errors: {error: {code, message, request_id}}; request IDs server-generated.

## Phase 2 implemented
- POST /auth/register, /auth/login, /auth/refresh and /auth/logout.
- GET /auth/me; POST /auth/mfa/setup, /auth/mfa/verify, /auth/mfa/disable.
- GET/POST /organizations; GET/PATCH /organizations/{id}.
- GET /organizations/{id}/members; PATCH/DELETE /organizations/{id}/members/{user_id}.
- GET/POST /organizations/{id}/invitations; DELETE /organizations/{id}/invitations/{invite_id}.
- POST /organizations/invitations/accept.

All mutation requests require X-CS-Request: 1; foreign browser Origins are rejected.
Authenticated endpoints require Authorization: Bearer <access_token>. Refresh uses the
HttpOnly cs_refresh cookie, not a JSON refresh token. Token rotation is serialized and reuse
revokes the family. No password or MFA secret is returned in account responses.
The error envelope remains {error: {code, message, request_id}}; challenge code mfa_required
is returned only after a correct password. API documentation shows the X-CS-Request header.

## Phase 3 implemented

All routes below are relative to /api/v1/organizations/{organization_id}.

| Method | Route | Required permission |
|---|---|---|
| GET | /dashboard/summary | dashboard:read |
| GET | /audit-events | audit:read |
| GET | /settings | settings:read |
| PATCH | /settings | settings:manage |
| GET | /preferences/me | settings:read |
| PATCH | /preferences/me | settings:read (own membership only) |

Dashboard summary returns organization ID and name, generated_at, time zone, window_days,
window_start, identity posture, activity and telemetry. Posture includes total/active members,
active MFA enrollment and percent, active privileged accounts and those without MFA, plus
pending non-expired invitations. Unauthorized posture/activity fields are null, not zero.
Activity includes count, a calendar-day series and eight latest events. Phase 4 changes
telemetry.assets to {status: "inventory_only", count: <registered asset count>} for roles
with inventory:read, or {status: "restricted", count: null}. Phase 5 changes telemetry.endpoints to {status: "heartbeat_only", count: <online endpoint count>}
for endpoints:read, or {status: "restricted", count: null}. Phase 6 adds telemetry.events
{status: "synthetic_only", count: <retained synthetic record count>} for events:read, or
{status: "restricted", count: null}. Phase 7 telemetry.threats is {status: "synthetic_alerts", count: <open + acknowledged
lab alerts>} for detections:read, otherwise restricted/null. Incidents and vulnerabilities
remain not_connected.
Audit results include event ID, action, actor name when retained, and occurred_at only.
Global authentication events, subject IDs, account email and secret values are not returned.
Both read routes accept optional window_days (7, 30, 90), defaulting to the saved settings.
Audit list accepts limit 1–100 (default 25) and offset 0–10000 (default 0), returning items,
offset and has_more. Offset pagination is not a stable snapshot over concurrent insertions.

PATCH /settings example:

```json
{"timezone":"Africa/Nairobi","dashboard_window_days":30,"expected_version":0}
```

PATCH /preferences/me example:

```json
{"theme":"dark","in_app_notifications":true,"email_digest":false,"expected_version":0}
```

Version 0 represents unsaved defaults; subsequent writes must use the returned version.
A conflicting write returns 409 settings_conflict. Unknown/invalid fields are rejected.
Time zones must be recognized by Python and the database. GET defaults do not write rows.
Settings and preferences return the scoped IDs, values, version, and updated_at; preferences
also return notification_delivery_enabled: false. Mutation headers and login requirements
are the same as Phase 2.

## Phase 4 implemented

All routes are scoped under /api/v1/organizations/{organization_id}.

| Method | Route | Permission |
|---|---|---|
| GET | /assets | inventory:read |
| GET | /assets/summary | inventory:read |
| POST | /assets | inventory:manage |
| GET | /assets/{asset_id} | inventory:read |
| PATCH | /assets/{asset_id} | inventory:manage |
| POST | /assets/{asset_id}/archive | inventory:manage |
| GET | /assets/{asset_id}/authorizations | inventory:read |
| POST | /assets/{asset_id}/authorizations | authorizations:manage |
| POST | /assets/{asset_id}/authorizations/{authorization_id}/revoke | authorizations:manage |

Asset list: search (max 120 chars; case-insensitive literal substring of name, hostname,
IP or owner reference), state registered (default)/archived/all, category optional,
limit 1–100 (default 25), offset 0–10000. Stable order by creation timestamp then ID;
offset paging may shift if concurrent records are added. Return {items, offset, has_more}.
Summary returns organization_id, generated_at, registered, documented, archived,
monitoring_status="not_connected". Documented counts registered assets with at least one
active, non-revoked approval matching the current asset revision, not verified ownership.

POST /assets example:

```json
{"name":"Office workstation","category":"workstation","environment":"production","owner_reference":"IT team","hostname":"ws-01.example.test","ip_address":"192.0.2.10"}
```

Category: workstation, server, mobile, network_device, cloud_service, application, other.
Environment: production, staging, development, test, other. Hostname and IP are optional;
only a single hostname or address can be recorded. No URL, wildcard, port, CIDR, multicast,
broadcast or unspecified IP. No DNS or network requests. PATCH takes the same complete
payload plus expected_version; a real change increments the version, no-op does not.
Archive takes {expected_version}; becomes permanently archived and is excluded from
registered counts. No runtime delete/restore endpoint.

POST /assets/{asset_id}/authorizations takes the following (choose an expiry that is
in the future and within 365 days at request time):

```json
{"scope":"endpoint_telemetry","purpose":"Approved endpoint health inventory","evidence_reference":"IT-2026-001","expires_at":"2027-01-28T10:00:00Z","attested":true,"expected_version":1}
```

Single enumerated scope: inventory_review, endpoint_telemetry, passive_network_monitoring,
vulnerability_assessment. The last three require a declared target; all are documentary
at creation; Phase 5 separately checks endpoint scope before enrollment. Optional timezone-aware valid_from defaults to server time; no retrospective start.
Expiry is strictly after start and within 365 days from recording. Evidence is an internal
reference (letters, numbers, period, underscore, hyphen), not an uploaded document.
The server sets approver ID, snapshots target/name and binds the approval to asset version.
Returned status: active, scheduled, expired, revoked, superseded, archived (evaluated at
request time; revocation takes precedence). No active approval after archive or revision
change. Revoke payload is {expected_version, reason}; version refers to the approval, not
the asset. Approval list is bounded with the same limit/offset constraints. Authorization
record has immutable creation details; the runtime role may update revocation columns only.

All mutations require X-CS-Request: 1, authenticated membership/permission and a locked
organization row. Stale expected_version yields 409 asset_conflict. Unknown or foreign
organization or record IDs yield 404, missing permission 403, invalid payload 422.
Asset mutations append scoped audit actions; raw purpose, evidence, addresses and
revocation reason are not copied to the audit feed. Active security monitoring remains disconnected.

## Phase 5 implemented

Human routes under /api/v1/organizations/{organization_id}/endpoints require existing
Bearer sessions and membership. Mutations also require X-CS-Request: 1.

| Method | Suffix | Permission |
|---|---|---|
| GET | (base) | endpoints:read |
| GET | /summary | endpoints:read |
| GET | /eligible | endpoints:manage |
| GET | /enrollments | endpoints:read |
| POST | /enrollments | endpoints:manage |
| POST | /enrollments/{identifier}/revoke | endpoints:manage |
| POST | /{identifier}/revoke | endpoints:manage |

Lists return items, offset, has_more (limit 1–100, default 25; offset 0–10000).
Endpoint/eligible lists accept search up to 120 characters. Eligible approvals are
current, documented endpoint_telemetry for registered assets with no effective enrollment
or live credential. Issue payload: asset_id, authorization_id, expected_version (asset),
consent_confirmed=true. Response 201 includes scoped IDs, asset revision, issuance/expiry,
version, status and one-time enrollment_token. Ten-minute maximum token lifetime; expiry
is also capped by exact approval expiry. Token is never returned by list endpoints.
Revoke payload: expected_version (record), reason (3–250 characters). Revocation is
irreversible. A stale record or competing enrollment yields 409; unauthorized or foreign
IDs yield 403/404 as applicable. Issuance, enrollment and revocation are audited without
copying secrets or reasons into audit activity.

Machine API (separate from user authentication):

| Method | Route | Authentication |
|---|---|---|
| POST | /api/v1/agents/enroll | One-time enrollment token in JSON body |
| POST | /api/v1/agents/heartbeat | Authorization: Agent followed by issued credential |

Enrollment JSON requires enrollment_token, consent=true, platform (linux, windows, macos,
other), and agent_version (bounded release string, e.g. 0.5.0). The response 201 includes
agent_id, credential (disclosed once), expires_at and heartbeat_interval_seconds=30.
Credential expires at the earlier of 30 days or the approval expiry. Server derives asset,
organization and authorization entirely from the matched token, never from caller IDs.

Heartbeat body: `{"sequence":1}`. The integer must be positive and strictly greater than
the previous accepted sequence. Response 200 includes agent_id, sequence and received_at.
Unknown, expired, revoked or no-longer-authorized credentials are rejected (401); stale
sequences yield 409. Validation errors 422 do not echo secret payloads. Machine bodies are
capped at 4096 bytes (413); rate limits return 429. Enrollment: 10/5 min per token and
120/5 min per IP; heartbeat: 12/min per credential and 600/min per IP. Limits are fixed
windows, not a comprehensive network abuse defense. Issuance and machine routes return 503
in production configuration.

Endpoint rows return scoped asset/enrollment/approval IDs, platform/version, enrollment,
credential expiry, last_seen, last_sequence, version and revocation metadata, no hashes
or plaintext. Effective states: online (heartbeat within 120 seconds), offline,
never_seen, revoked, credential_expired, authorization_invalid. Enrollment history
states: pending, consumed, revoked, expired, authorization_invalid. Summary reports
all enrolled records, each status total, pending_enrollments, generated_at and the
120-second window. Counts are measured at request time; no live protection is implied.
No hardware attestation, remote commands or automatic rotation. Phase 6 separately
adds a synthetic-only event route, below.

## Phase 6 implemented — synthetic lab events

All human routes require a verified Bearer session and membership under
/api/v1/organizations/{organization_id}/events. The machine route is separate.

| Method | Route | Authorization |
|---|---|---|
| POST | /api/v1/agents/events/batch | Agent credential, exact current approval |
| GET | (organization event base) | events:read |
| GET | /summary | events:read |
| POST | /retention/purge | events:retain + X-CS-Request: 1 |

Example machine request body (illustrative UUIDv4 values):

```json
{"synthetic":true,"events":[{"event_id":"18ded305-fdaf-488e-93eb-1c91ae0e782d","event_type":"authentication_test_passed"},{"event_id":"599fa8d8-5ea5-4a85-9848-22e0dc472af2","event_type":"integrity_test_failed"}]}
```

The credential uses the existing Authorization: Agent scheme. Every batch rechecks the
exact enrollment, asset revision, active endpoint_telemetry authorization and credential
expiry/revocation under the organization lock. No caller-supplied tenant or asset.

Allowed types: authentication_test_passed/failed, integrity_test_passed/failed,
policy_test_passed/failed. Severity is derived server-side (info for passed; warning for
failed); timestamps use the database receipt clock. No raw messages, event clocks,
arbitrary logs, secrets, personal data or machine actions. Each batch contains 1–20
unique UUIDv4 IDs, strict synthetic=true, and no extra fields. Machine bodies are bounded
at 4 KiB, including chunked requests. Rate: 6 batches per agent/minute and 120 per IP/minute.

Response 200: {accepted, duplicates, received_at}. Identical IDs/types per agent are
idempotent across retries; a reused ID with a different type rejects the entire batch
(409 event_id_conflict). No fresh rows committed on conflict or quota failure
(409 event_quota). The per-organization cap of 10,000 stored rows includes expired
but not purged records. Previously accepted duplicate-only requests remain valid at quota.
401 for inactive/unknown credentials; 422 invalid schema; 413 size; 429 limit; 503 if
production mode. Ingest does not advance heartbeat state.

GET returns {items, offset, has_more}, each with server ID, scoped IDs, current
declared asset_name, client_event_id, event_type, severity, received_at and synthetic=true.
Optional filters: search (literal asset-name substring, max 120 chars), event_type,
severity (info/warning), asset_id, agent_id, hours (24/168/720), limit (1–100/default
25), offset (0–10000). Newest receipt time then ID; offset not a fixed snapshot.
Summary: organization_id, generated_at, stored, info, warning, last_24h,
purge_eligible, retention_days=30, storage_limit=10000.

POST retention/purge accepts {"confirm":true} only. Owner/admin role, org lock,
and DB RLS restrict deletion to records at least 30 days old AND whose originating
credential has expired. No custom cutoff, single-record delete or automatic job.
Returns organization_id, deleted, remaining and cutoff. Purge is permanent; the
quota counter is decremented atomically, accounting drift fails closed. Audits write
events.batch_accepted for a nonempty fresh batch and events.retention_purged for actual
deletions (actor and tenant, no payload or secrets). The purge response reports counts.
See docs/architecture/events.md. Phase 7 preserves minimal immutable alert-evidence
snapshots independently of the source event purged here; evidence detail reports retained=false.

## Phase 7 implemented — versioned synthetic detections

All routes below are under /api/v1/organizations/{organization_id}. Human Bearer
session and verified membership required. Mutation requests additionally require
X-CS-Request: 1. Machine credentials cannot enter these routes or access their tables.

| Method | Route | Permission |
|---|---|---|
| GET | /detections/rules | detections:read |
| POST | /detections/rules | detections:manage |
| PATCH | /detections/rules/{rule_id} | detections:manage |
| GET | /detections/rules/{rule_id}/history | detections:read |
| POST | /detections/evaluate | detections:evaluate |
| GET | /alerts | detections:read |
| GET | /alerts/summary | detections:read |
| GET | /alerts/{alert_id} | detections:read |
| POST | /alerts/{alert_id}/transition | alerts:triage |

Rule payload (JSON):
```json
{"name":"Synthetic integrity failure","event_type":"integrity_test_failed","event_severity":"warning","window_minutes":15,"threshold":1,"alert_severity":"high","enabled":true}
```

Type is one of Phase 6's six synthetic test types or null. Severity filter is info,
warning or null; at least one predicate required and both must agree when present.
Window 5, 15 or 60 min; threshold strict integer 1–20; priority low/medium/high;
enabled boolean; name 2–100 chars plain text. No arbitrary expressions, regex or code.
POST returns 201 and revision 1. PATCH accepts full payload plus expected_version;
no-op preserves revision. 409 for stale revision, rule quota (25), or revision quota
(20, final reserved for disabling). History returns current_version and immutable
prior rule snapshots, including author and timestamps. List limit 1–100/default 25,
offset 0–1000. No deletion endpoints. Disable by revision.

POST evaluate has no payload. It holds the organization lock, evaluates current enabled
versions over synthetic records received within the preceding 24 hours, including events
before rule creation. Groups per asset in UTC-aligned half-open windows; both boundary
windows can be partial. One alert per org/rule/version/asset/window. Creation of a new
revision may intentionally create another alert for the same prior events. Evidence
stores the first threshold number of matches (stable by received_at then ID), with
observed matched_count at evaluation. No automatic updates to prior alerts, no scheduler,
no ingest trigger or actual protection. Max 10,000 events and 25 rules per eval; 50
new alerts/run and 1,000 retained alerts/org (including resolved). Explicit capacity
and pending flags; deterministic oldest-first selection. Rate limit 6 runs/min/org,
60/min/client IP. Production evaluation returns 503. Response: organization_id,
evaluated_at, range_start, enabled_rules, scanned_events, matched_windows, existing_alerts,
created_alerts, more_pending, quota_reached. Existing count is matching windows already
recorded, not total alert rows.

Alert list returns items, offset, has_more; optional search (asset or rule name literal,
120 chars), state open/acknowledged/resolved, severity low/medium/high; limit 1–100,
offset 0–1000. Summary is measured: total, open, acknowledged, resolved, high_unresolved,
enabled_rules, alert_limit and rule_limit. Each alert binds historical rule version,
name/priority, asset ID/current name, correlation window, matched_count, threshold,
creation time and evaluator ID, state and optimistic version, actor/time for transitions.
Detail includes up to 20 immutable threshold evidence rows with synthetic event ID,
agent ID, type, severity, receipt time and retained flag. The snapshot deliberately
survives Phase 6 source purge; it is constrained to a real retained event on creation.

Transition takes {"action":"acknowledge","expected_version":1} then
{"action":"resolve","expected_version":2}. No reopen, auto-close, deletion or arbitrary
response action. Wrong state/stale version 409. Audit actions record rule creation,
revision, alerts generated and each alert transition. Foreign or missing IDs 404,
role denial 403, invalid payload 422. Quota is explicit and no alert auto-eviction.

## Remaining planned routes (not routable)
| Area | Routes |
|---|---|
| Network | Synthetic lab source and telemetry routes implemented; live integration planned |
| Cases | GET/POST /incidents; GET/PATCH /incidents/{id}; POST /incidents/{id}/notes; POST /incidents/{id}/assign |
| Assessments | POST /scans; GET /scans/{id}, /vulnerabilities, /findings |
| Intelligence | GET /threat-intelligence/indicators; POST /ai/analyze, /ai/incidents/{id}/summarize; GET /ai/analyses |
| Response | POST /response/actions, /response/actions/{id}/approve, /response/actions/{id}/cancel |
| Governance | GET/POST /policies; POST /reports; GET /reports/{id} |
| Billing | GET /subscriptions/current; POST /billing/checkout, /billing/mpesa/callback |

All planned routes are under /api/v1. Require membership-derived tenant context and
permission checks, not trusting a client-supplied org identifier. Enforce pagination,
bounded uploads, audit records, idempotency keys for mutating jobs, and consistent errors.
Agent API identities must be isolated from user sessions; payment callbacks need provider
verification and idempotency before any subscription changes.

## Phase 8 — authorized network fixtures (implemented)

Base: /api/v1/organizations/{organization_id}/network. Human bearer auth;
mutations require X-CS-Request: 1 and approved Origin when present.
- GET /summary: source count, ready count, stored, last_24h, warning, transport
  counts (tcp/udp/icmp), sum of invented sample_count, purge eligibility, limits;
  live_capture false. Overview telemetry.network = synthetic_only + retained count
  or restricted + null.
- GET /eligible?search=&limit=25&offset=0: network:manage; current documented
  passive_network_monitoring authorization on test/development registered assets.
- GET /sources?search=&limit=25&offset=0: network:read; current status, immutable
  provenance, expiry, no credential/digest.
- POST /sources (201): network:manage, {name, asset_id, authorization_id,
  expected_version, consent_confirmed: true}; secret credential returned once.
  Invalid/superseded scope or source quota 409; production 503.
- POST /sources/{id}/revoke: network:manage, {expected_version, reason}; terminal
  revocation, 409 stale/already revoked, 404 unknown/out of scope.
- GET /events: network:read, search, event_type, transport, direction, severity,
  source_id, hours=24|168|720, limit=1..100, offset=0..10000, stable descending
  receipt-time/ID order; response items/offset/has_more (not snapshot pagination).
- POST /retention/purge: network:retain, {confirm: true}; age >= 30 days and
  source credential expired; returns deleted/remaining/cutoff; accounting mismatch 409.

Machine POST /api/v1/network-sources/events/batch:
Authorization: Network csn_<43 base64url characters>. No human/agent credential.
Strict example (invented):
```json
{"synthetic":true,"events":[{"event_id":"38df628a-4255-487c-923e-1984d03d2b21","event_type":"dns_sample","transport":"udp","direction":"egress","sample_count":3}]}
```
Allowed event_type: flow_sample, dns_sample, tls_sample, policy_test_failed.
TCP/UDP for DNS; TCP for TLS. transport tcp|udp|icmp, direction
ingress|egress|internal, sample_count strict integer 1..1000. 1..20 UUIDv4
records, unique IDs per batch; no unknown properties. No IP/port/domain/payload
fields or caller-controlled identity/time/severity. Server receipt time and
warning only for policy_test_failed. Response accepted, duplicates, received_at.
401 inactive/wrong credential or revoked/expired/superseded approval; 409
metadata conflict/quota; 413 >4 KiB actual body, 422 invalid schema, 429
throttle, 503 production disabled. No automatic alert generation.

## Phase 9 · Vulnerabilities (synthetic only)

Human endpoints under `/api/v1/organizations/{organization_id}/vulnerabilities`:
- GET /catalog: vulnerabilities:read; fixed type, title, severity, target days,
  defensive lab guidance.
- GET /eligible: vulnerabilities:manage; unused current exact-scope approvals.
- GET /assessments: vulnerabilities:read; search, limit (1–100), offset (0–1000).
- POST /assessments (200): vulnerabilities:manage; strict
  {asset_id, authorization_id, expected_version, synthetic: true,
  consent_confirmed: true, findings: [fixture_type, ...]}; 1–6 unique catalog
  types. Returns {assessment, duplicate}. Idempotent for same set on same
  valid approval; conflict for different set, stale/ineligible scope or quota.
- GET /summary: vulnerabilities:read; status and unclosed severity counts,
  overdue counts, limits and purge eligibility, live_assessment=false.
- GET /findings: vulnerabilities:read; search (asset/title), severity, state,
  fixture_type, assessment_id, overdue=true|false, limit (1–100), offset
  (0–1000); items/offset/has_more.
- GET /findings/{id}: vulnerabilities:read; detail and immutable revisions.
- POST /findings/{id}/transition: {action: start|record_remediated|close,
  expected_version: 1..4, note: "Plain lab note"}; remediate permission for
  first two, manage permission for close. Returns updated history.
- POST /retention/purge: vulnerabilities:retain; {confirm: true}; returns
  deleted_assessments, deleted_findings and cutoff.

Mutations use authenticated browser Origin/CSRF protections. Unknown or
out-of-scope records 404, permission failure 403, invalid schema 422,
stale state/authorization or quota 409, throttle 429, production recording/
transition 503. No machine submission API or real vulnerability collection.

## Phase 10 · Defensive synthetic threat intelligence

All routes use `/api/v1/organizations/{organization_id}/intelligence`.
- GET /catalog: intelligence:read; six fixed kinds with exact source family,
  event type and severity.
- GET /indicators: intelligence:read; latest revision of each published kind,
  status active|expired|disabled. Maximum six rows.
- POST /indicators/{fixture_type}: intelligence:manage, strict
  {expected_revision: 0..9, source_kind: "lab_catalog"|"lab_review",
  source_reference: "LAB-REVIEW-01", enabled: boolean, valid_days: 1|7|14|30,
  synthetic: true}. Returns immutable revision, actor, publication and expiry;
  stale revision, exhausted history or final enabled revision 409.
- GET /indicators/{fixture_type}/history: intelligence:read; exact immutable
  revisions newest first; older marked superseded.
- POST /evaluate: intelligence:evaluate; {confirm: true}. Returns organization,
  evaluated_at, range_start, active_indicators, eligible_events,
  existing_matches, created_matches, remaining_candidates, quota_reached.
  Manual retrospective 24-hour authorized lab evaluation, 100 new/run.
- GET /summary: intelligence:read; current indicator status totals, retained
  matches, endpoint/network/warning counts, limits and live_feeds=false.
- GET /matches: intelligence:read; search asset/title/reference, fixture_type,
  source_family endpoint|network, severity info|warning, limit 1..100 and
  offset 0..1000; items/offset/has_more.
- GET /matches/{id}: intelligence:read; exact historical indicator revision,
  actor/reference, exact asset revision/approval/source/event and timestamps,
  retained flag. No real threat assertion.

Origin/CSRF controls on mutations; 403 missing permission, 404 missing or
foreign tenant, 422 invalid schema, 409 conflicting revision, 429 throttle,
503 production publish/evaluate. No machine submission or external fetch.
