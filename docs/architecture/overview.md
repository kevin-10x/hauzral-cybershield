# System architecture

## Current implementation
Browser → same-origin Vite proxy or Nginx → FastAPI /api/v1 → PostgreSQL connection probe.
Phase 2 adds account and organization management, revocable identity sessions, MFA and RLS.
Migration ownership is separate from the restricted application role. Phase 3 adds authenticated
tenant-scoped identity aggregates, calendar-day audit charts, audit history, shared settings and
private member preferences. Browser components request only real metrics; telemetry counts
remain null until integrations exist. Phase 4 adds Assets and asset_authorizations, declared inventory totals, revision-bound
permission records, expiry/revocation and archive. The target declaration is not verified
by network access. Phase 5 adds endpoint_enrollments and endpoint_agents, a separate
machine trust boundary, single-use scoped enrollment, hashed credentials and minimal
heartbeat receipt tracking. Only the explicitly consenting local lab client connects;
no live security events or assessment data are stored. Phase 6 introduces a credential-scoped
synthetic event pipeline, immutable event rows, per-agent idempotency, bounded storage
and a tenant-scoped explorer with manual retention. No raw log collection. Phase 7
adds a human-triggered, bounded correlation service over synthetic retained data,
versioned rule snapshots, idempotent alert creation and triage. No real detections.
Phase 8 adds a separate network fixture source boundary, explicit lab-only scope,
normalized metadata, transactional idempotency/retention and network dashboard.
Phase 9 adds human-only synthetic vulnerability inventory bound to exact asset approval,
server classification and immutable remediation revisions, measured dashboard and retention.
Phase 10 adds human-curated fictional indicators with immutable provenance, expiration
and bounded, manually triggered matching of the original authorized source fixtures.

## Target architecture
React web and Tauri desktop client → TLS ingress → FastAPI modular monolith.
Agents enroll through single-use scoped credentials, send authenticated heartbeats and
bounded event batches. Separate ingestion workers normalize telemetry, queue jobs and
write tenant-scoped events. Internal adapter services integrate Wazuh, Suricata, Zeek,
Greenbone and threat-intelligence feeds only on specifically authorized infrastructure.
PostgreSQL stores users, membership, assets, policy, findings and cases.
OpenSearch is planned for high-volume indexed events, object storage for evidence, and
Redis/Celery for jobs. External model providers receive minimized, redacted incident evidence
only under tenant configuration and consent. AI recommendations are evidence-linked, not
autonomous commands. Defensive actions use approval, scope checks and audit records.

## Trust boundaries
Browser ↔ ingress/API; cross-tenant database access; device collector ↔ ingestion;
job queue ↔ worker; external intelligence/AI provider; privileged actions ↔ asset.
Every boundary validates authentication, authorization, input, limits and failure behavior.

## Product divisions
Command Center (web/desktop), Endpoint, Network, Intelligence, Guardian (assessment),
Sentinel (intelligence). Shared tenancy and audit model. Phase 10 has local heartbeats, synthetic events/alerts, network, vulnerability and intelligence fixtures; no live security integration.
