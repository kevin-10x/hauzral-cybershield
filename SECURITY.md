# Security policy

## Scope
Phase 7 implements identity, organization management, a measured Command Center, declared asset inventory, and local opt-in endpoint enrollment and authenticated heartbeats, and a bounded synthetic event and detection pipeline. This is a development build, not a protective product.
Do not expose the development server publicly or connect real customer infrastructure yet.

## Authorized use
Only monitor assets for which the organization has documented authorization. Verify scope,
owner, expiration and approval before collecting telemetry or starting assessments.
No arbitrary remote commands, unauthorized access, exploit execution or disruptive testing.

## Reporting
Privately notify the project maintainer through the existing authorized communication channel.
Provide an affected version, a minimal reproduction in an authorized environment, impact, and
suggested mitigation. Do not publish private data or credentials. A dedicated vulnerability
reporting address and response SLA must be established before public release.

## Secrets and data
Never commit real secrets. Use local environment files for development and a managed secret
store in production. Rotate exposed credentials. Minimize telemetry and redact sensitive values;
do not collect passwords, authentication tokens or personal messages. Protect encrypted backups
and enforce configured retention and lawful deletion processes.

## Response
Record evidence and access scope, notify authorized maintainers and preserve relevant logs.
Disruptive defensive actions require authorized approval and recorded justification. Production
release requires threat-model review, tenant isolation tests, authentication and permission
tests, independent security assessment, and documented incident handling and recovery procedures.

## Identity and tenant controls (Phases 2–3)
Use the separate restricted PostgreSQL login; never run authentication with the migration owner.
The API checks runtime role/RLS configuration before handling identity requests. Store the
Fernet key outside Git and protect it alongside backups. Access tokens live only in browser
memory; refresh tokens are HttpOnly, SameSite=Strict and Secure in configured production mode.
Revocation and rotation are verified with the database. MFA setup uses time-based codes,
encrypted secrets and one-time hashed recovery codes. Audit events are append-only to the runtime role. The Phase 3 read grant is fenced by
forced RLS: only the authorized transaction tenant is readable, never global identity events.
Application roles separately require audit:read. Settings are tenant scoped and preferences
are fenced by tenant and current user; settings writes enforce expected versions. Database RLS is defense in depth against accidentally unscoped queries,
not a substitute for application authorization or a defense against arbitrary SQL execution.
Email verification, password reset, independent testing, production TLS/reverse-proxy
configuration, recovery procedures and capacity/load testing are prerequisites for release.

## Asset inventory controls (Phase 4)
Register only assets that the organization owns or manages. Do not enter passwords, tokens,
personal contact information or confidential evidence. Scope is a fixed purpose category
for one recorded target and revision, not blanket permission for a network range. Approval
records are attestations by owners/admins, not externally verified grants. The API requires
an unexpired interval and explicit attestation at creation, tracks revocation, and makes
approvals ineffective after changes or archive. Scoped SELECT/INSERT and column-level UPDATE
grants, forced RLS, composite tenant foreign keys and append-only audit records protect
against accidental cross-tenant access and approval rewriting. Inventory alone does not
enroll, discover, verify or scan devices; Phase 5 requires a distinct, explicit workflow. Production remains prohibited
until independent review and the stated release controls.

## Endpoint controls (Phase 5)
Owner/admin issuance requires an exact current endpoint_telemetry approval and consent
attestation; machine enrollment requires explicit local consent. Tokens expire in no more
than ten minutes and can be consumed once. Distinct opaque machine credentials are
hashed at rest, disclosed once, and expire in no more than 30 days or the exact approval
expiry. Every heartbeat rechecks the recorded revision, scope, expiry, archive and
revocation while holding the organization lock. A strictly increasing counter and server
receipt time reject replay. Human endpoint reads and writes are role scoped; machine
bootstrap matches a digest without accepting tenant/asset selectors. Forced RLS and
composite foreign keys are defense in depth. Machine routes have a 4 KiB body cap and
committed rate limits. Do not log secrets or share tokens in URLs or arguments.

The local agent sends self-reported OS family/version and heartbeat sequence only; it
has no remote commands, scanners, or file/process collection. It accepts literal loopback
HTTP only, disables proxy/redirects and retains no credential on disk. Production issuance
and machine protocol fail closed. TLS, remote identity, durable secure storage/rotation,
edge limits and independent testing remain prerequisites. Heartbeats cannot prove
device ownership, hardware identity, security health or compliance.

## Synthetic security events (Phase 6)
Event ingestion is available only in development/test and requires the same precise live
endpoint authorization. It accepts only UUIDv4 IDs and enumerated synthetic test types,
not raw logs, messages, arbitrary timestamps, credentials or personal information. Severity
and receipt time come from the service. Duplicate IDs are per agent; changed types reject
the complete batch. A composite FK and forced RLS fence tenant and source; event rows
cannot be updated by the runtime. Batches have a 4 KiB body cap, 20-event limit and committed
per-agent/IP request limits. A transactional 10,000-record per-organization quota limits storage.

Only owners/admins may explicitly purge old records; DB policy also requires age at least
30 days and source credential expiry. This avoids accepting a duplicated ID while its
originating credential is valid. No automatic purge; quota blocks new events when full.
Audit logs record successful fresh batches and actual purge actions, not raw event payloads.
A lab event and warning are not evidence of an incident. Do not connect real sources or
customer endpoints; production transport, durable credentials, actual log sanitization,
retention requirements, independent testing and capacity review remain pending.

## Synthetic detection engine (Phase 7)
No arbitrary expressions or executable rule language. Rules require at least one
allowlisted event filter, strict bounded threshold/window, priority and explicit enabled
state. Every mutation checks role, tenant and org lock. Versions are immutable; alert
creation deduplicates per rule/version/asset/window under the same lock as event ingest
and purge. Evaluation is explicitly human-triggered, 24-hour bounded, local-only and
rate-capped; no prompts, scans, remote operations or automatic defensive actions.

Rule/alert/evidence tables are forced human-tenant RLS; machines cannot read them.
Alert immutable provenance references an exact historical rule revision and tenant asset.
Evidence insertion is fenced to the matched retained source and same window; minimal
synthetic evidence snapshots survive the original event's retention deletion and are
marked accordingly. No raw payloads. Runtime cannot update revisions/evidence or delete
detections/alerts. Owner/admin manage rules; analyst may evaluate and triage; auditor reads;
viewer denied. Only open → acknowledged → resolved with optimistic version checks.
A lab alert's priority is configuration, not a real threat determination. Release remains
prohibited pending independent review, real source sanitization, capacity and retention
policy, transport and deployment hardening.

## Authorized synthetic network telemetry (Phase 8)
Only development/test issuance and ingestion, test/development declared assets
with current passive_network_monitoring approval. Independent, hashed, scoped
network credentials expire within seven days or earlier approval expiry.
No source/tenant selector in submitted data. Every request locks and rechecks
exact authorization, asset revision, archive and credential revocation/expiry.
Fixed synthetic-only schema, server-derived severity/time, 4 KiB actual body
cap, max 20 UUIDv4 events/batch, 6/min/credential and 120/min/IP; duplicate ID
with changed metadata rejects the entire batch. 100 source histories and
10,000 retained events per organization, no silent deletion. Tenant-scoped
human role checks and forced RLS, exact composite provenance, restricted
column grants and machine read fences; not arbitrary-SQL defense.
Explicit owner/admin purge after 30 elapsed days and original credential expiry;
source history retained. No packet capture, discovery, raw logs, addresses,
domains, credentials, traffic contents, active monitoring or Suricata/Zeek
connection. The loopback fixture script sends invented data only. A ready
source and warning fixture are not a live sensor or actual threat. No production
deployment until independent privacy, security, retention, transport, capacity
and authorization review. See docs/architecture/network.md.

## Authorized synthetic vulnerability inventory (Phase 9)
Only recorded fictional findings, no scanning or actual vulnerability
discovery. Explicit consent, exact registered test/development asset approval,
scope and revision checks, human-only forced RLS and composite provenance.
Fixed enum catalog with server severity and deadline; a single assessment per
exact approval, identical set deduplicated, changed set conflicts.
Org lock, bounded storage and recording throttle. Finding version advances
only by one with immutable, actor-linked history and deferred current-revision
foreign key; runtime cannot edit or delete individual notes or findings.
Owner/admin create and close; analyst can start/record remediation; auditor
reads; viewers and machines denied. Administrative tracking is not authorization
to re-test. Production creation and transitions disabled. Owner/admin cleanup
requires explicit confirmation, every finding closed for 90 elapsed days and
approval expired; cascades whole assessment and history, audits counts. No actual
CVE/CVSS claims, verification of remediation or customer-data readiness.
Independent review and production hardening still required.

## Defensive synthetic intelligence (Phase 10)
Fixed fictional catalog and constrained invented LAB references only.
Immutable revisions with actor, source enum, exact expiry, optimistic
revision check and terminal disabled revision cap. Manual 24-hour matching
only against retained authenticated fixtures from current approved
test/development asset sources. Original source credential, exact current
authorization and asset snapshot must remain valid. Human role checks and
organization lock, composite indicator/approval provenance and forced RLS
fence evidence insertion. Matches deduplicated across revisions; retention
flag reflects source-event deletion, snapshots immutable. No updates/deletes
for the new runtime tables. Separate read/manage/evaluate roles; viewers and
machines denied. Publishing 12/min/org, matching 6/min/org, both 60/min/IP;
100 new/run, 1000 retained/org and 60 revisions total per org. No automatic
eviction or real-feed claims. No external requests, probes, live IOCs, real
detections, automated response or public production deployment.

## Phase 21 release boundary

See docs/PHASE21.md for the current controls, verification and release blockers. Synthetic observations, local content review, statistical recommendations and simulated workflow decisions do not authorize any live action. Protect the operator machine, SQLite spool, file digests, backup media and service secrets. Do not expose local agent clients or run the development desktop binary in a customer environment. Production writes to the new operations workflows remain disabled.
