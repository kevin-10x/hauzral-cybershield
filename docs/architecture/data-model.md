# Data model: implemented revisions and planned targets

Revision 0001 introduced platform_metadata. Revision 0002_identity implements users,
organizations, roles, permissions, role_permissions, memberships, auth_sessions,
recovery_codes, invitations, auth_throttles and identity_audit_events. The following
original target schema is retained as a design reference; see identity.md for actual Phase 2 fields.

Revision 0003_command_center adds the following actual schema:

| Table | Actual fields and constraints |
|---|---|
| organization_settings | organization_id UUID PK/FK CASCADE, timezone VARCHAR(100), dashboard_window_days INT CHECK 7/30/90, version INT CHECK >=1, updated_at TIMESTAMPTZ |
| member_preferences | (organization_id,user_id) composite PK and FK to memberships CASCADE, theme VARCHAR(10) CHECK dark/light/system, in_app_notifications BOOLEAN, email_digest BOOLEAN, version INT CHECK >=1, updated_at TIMESTAMPTZ |

Both tables enforce forced RLS. Member preferences are scoped by tenant **and** user.
The audit table gains (organization_id, occurred_at) index and forced RLS, scoped SELECT and
append-only INSERT. Global audit records remain inaccessible through the runtime read policy.
No telemetry tables are introduced in Phase 3.

Revision 0004_asset_inventory adds the following actual schema:

| Table | Actual fields and constraints |
|---|---|
| assets | UUID PK, organization_id FK CASCADE, unique (organization_id,id), name, category, environment, owner_reference, optional hostname/IP, registered/archived state, version >=1, created_by FK to users, created_at/updated_at, archived_at (consistent with state) |
| asset_authorizations | UUID PK, (organization_id,asset_id) composite FK CASCADE, asset_version, immutable asset_name/target_hostname/target_ip_address snapshot, enumerated scope, purpose, evidence_reference, approved_by FK to users, valid_from/expires_at (expiry > start), created_at, version >=1, revoked_at/revoked_by FK/revocation_reason (all-null or all-present) |

Both tables have forced tenant RLS, indexed tenant/state/creation and authorization
tenant/asset/revision/expiry. Insert policies bind actor IDs to verified transaction identity;
runtime can only update permitted columns, cannot delete either table, cannot alter approval
creation fields or update a revoked approval, and cannot update an archived asset.
The application computes effective status from revision, archive, expiry and revocation;
there is no background expiry process. Permissions are recorded, not independently verified.
No agent, telemetry, scans or findings table is introduced by revision 0004.

Revision 0005_endpoint_agents adds the following actual schema:

| Table | Actual fields and constraints |
|---|---|
| endpoint_enrollments | UUID PK, organization_id/asset_id composite FK, exact authorization_id via composite tenant/asset/approval FK, asset_version, unique 64-char token_hash, issued_by FK, issued_at/expires_at, consumed_at, revocation metadata, version; unique (organization_id,asset_id,id) |
| endpoint_agents | UUID PK, organization_id/asset_id/enrollment_id composite FK, unique enrollment_id and credential_hash, enrolled_at, credential_expires_at, agent_version, enumerated platform, last_seen, BIGINT last_sequence >= 0, revocation metadata, version |

Existing asset_authorizations gains unique (organization_id,asset_id,id). Both new
tables use forced RLS, scoped machine bootstrap by hashed credential, human tenant scope,
column-limited mutation grants and no runtime DELETE. One organization lock serializes
consumption, issuance, heartbeat and revocation against asset/approval changes. No new
security event store. See endpoints.md for the trust boundary.

## Revision 0006_security_events (actual Phase 6 schema)

| Table | Actual fields and constraints |
|---|---|
| security_events | UUID PK, organization_id/asset_id/agent_id composite FK to endpoint_agents, client_event_id UUID, unique (agent_id,client_event_id), event_type VARCHAR(40) fixed enum, severity VARCHAR(10) consistency CHECK, received_at TIMESTAMPTZ; indexes (org,received_at,id), (org,event_type,received_at) |
| security_event_usage | organization_id UUID PK/FK CASCADE, stored_count INT CHECK 0..10000 |

endpoint_agents gains UNIQUE (organization_id,asset_id,id). All new rows are synthetic;
no generic payload field or user-provided time. Forced RLS fences human reads to tenant,
machine reads/inserts to matched agent credential, and human DELETE to the age- and
credential-expiry predicate. No event UPDATE grant. Usage count is changed atomically
with events under the organization lock; human purge checks it against actual rows.
Previous endpoint/approval records remain unchanged. See events.md.

### Original target schema (design reference, not actual schema)

| Table | Core columns |
|---|---|
| organizations | id UUID PK, name, slug UNIQUE, status, created_at |
| users | id UUID PK, normalized_email UNIQUE, password_hash, full_name, active, created_at |
| memberships | id UUID PK, organization_id FK, user_id FK, role_id FK, UNIQUE(org,user) |
| roles | id UUID PK, organization_id FK, name, UNIQUE(org,name) |
| permissions | id UUID PK, code UNIQUE, description |
| role_permissions | role_id FK, permission_id FK, composite PK |
| sessions | id UUID PK, user_id FK, refresh_token_hash, family_id, expires_at, revoked_at |
| assets | id UUID PK, organization_id FK, hostname, os, ip_address, status |
| agents | id UUID PK, organization_id FK, asset_id FK, version, last_seen, revoked_at |
| agent_credentials | id UUID PK, organization_id FK, agent_id FK, credential_hash, expires_at |
| asset_authorizations | id UUID PK, organization_id FK, asset_id FK, approved_by, scope, expires_at |
| security_events | id UUID PK, organization_id FK, asset_id FK, source, severity, event_time, payload |
| detection_rules | id UUID PK, organization_id FK, definition, enabled, revision |
| alerts | id UUID PK, organization_id FK, event_id FK, severity, status |
| incidents | id UUID PK, organization_id FK, title, priority, status, assigned_to |
| incident_alerts | organization_id FK, incident_id FK, alert_id FK, composite PK |
| incident_notes | id UUID PK, organization_id FK, incident_id FK, author_id FK, content |
| scan_jobs | id UUID PK, organization_id FK, asset_id FK, authorization_id FK, status |
| vulnerabilities | id UUID PK, cve_id UNIQUE, title, cvss_score, description |
| findings | id UUID PK, organization_id FK, scan_id FK, vulnerability_id FK, status |
| threat_indicators | id UUID PK, type, value, source, confidence, expires_at |
| response_actions | id UUID PK, organization_id FK, incident_id FK, action_type, status |
| action_approvals | id UUID PK, organization_id FK, action_id FK, approved_by, decision |
| security_policies | id UUID PK, organization_id FK, name, configuration |
| ai_analyses | id UUID PK, organization_id FK, incident_id FK, model, result, created_at |
| audit_logs | id UUID PK, organization_id FK, actor_id, action, resource, occurred_at |
| notifications | id UUID PK, organization_id FK, user_id FK, message, read_at |
| subscriptions | id UUID PK, organization_id FK, plan_id FK, status, expires_at |
| plans | id UUID PK, name, price_minor, currency, limits |
| payments | id UUID PK, organization_id FK, amount_minor, currency, reference UNIQUE, status |
| reports | id UUID PK, organization_id FK, report_type, storage_key, status |

Use UTC timestamptz, explicit enum/check constraints, tenant+resource composite unique
keys/foreign keys, pagination indexes and migrations. Index security events by tenant and
timestamp; high-volume payloads move to isolated OpenSearch indexes. Audit records are
append-only to application roles. Store only hashed session/agent credentials and never
store plaintext secrets in platform_metadata.

## Revision 0007_detection_alerts (actual Phase 7 schema)

| Table | Actual fields and constraints |
|---|---|
| detection_rules | UUID PK, organization_id FK, unique (org,id), created_by, created_at, current_version 1–20 |
| detection_rule_revisions | composite PK (org,rule_id,revision), tenant/rule composite FK, name, enum event type/severity predicates (at least one, compatible), window_minutes 5/15/60, threshold 1–20, alert_severity low/medium/high, enabled, created_by, created_at |
| security_alerts | UUID PK, tenant/asset FK, exact composite rule revision FK, unique (org,asset,id), unique (org,rule_id,rule_version,asset_id,bucket_start), bucket_start/end, matched_count, evaluated_by/created_at, state/version, ack/resolve actor and timestamp; state/chronology CHECKs |
| alert_evidence | composite PK (alert_id,event_id), tenant/asset/alert composite FK, event_id/agent_id snapshots, enum event_type/severity with compatible CHECK, received_at; verified against source by INSERT RLS, intentionally no FK to purgable event rows |

Forced RLS restricts all tables to verified human tenant context. Revisions/evidence
have no runtime UPDATE or DELETE grants; rules update only current_version; alerts update
only state/version and acknowledgement/resolution fields. Neither agent access nor alert
deletion is enabled. Evidence persists even if its source event is purged. See detections.md.

## Phase 8 — authorized synthetic network telemetry (implemented)

- network_sources: id, org, asset, exact authorization and asset revision, immutable
  display name, unique credential digest, issue actor/time, expiry, optional revocation
  actor/time/reason, version 1 or 2; unique tenant/asset/id and composite approval FK.
- network_events: id, tenant/asset/source, UUIDv4 client event ID unique per source,
  enumerated event_type/transport/direction, server severity and received_at,
  bounded integer sample_count; composite source FK, tenant time/source indexes.
- network_event_usage: organization PK, stored_count 0–10000.

See revision 0008_network_telemetry and network.md. Tables use forced RLS.
No stored packet payload, network address, domain name, port or raw log fields.

## Phase 9 — authorized synthetic vulnerability management (implemented)

- vulnerability_assessments: id, organization, asset, exact approval and asset
  revision, creator and DB time; asset display name/evidence reference are read
  from the immutable linked authorization snapshot;
  unique org/asset/authorization and composite approval FK.
- vulnerability_findings: id, organization, assessment, fixed fixture type,
  server severity, due timestamp and creation time inherited from assessment, version 1–4; unique
  org/assessment/type, composite assessment FK, severity/type check, indexes.
- vulnerability_remediation_revisions: organization, finding, revision, actor,
  DB time, short note; immutable composite PK, composite finding FK. State
  is derived from revision. Deferred exact composite current-revision FK
  guarantees each version pointer has a matching history row upon commit.

All new tables have forced RLS. Runtime update only on finding version;
assessment-level deletion is fenced to retention eligibility and cascades
findings and history. See vulnerabilities.md and 0009_vulnerability_management.

## Phase 10 — defensive synthetic intel (implemented)

- intelligence_indicators: immutable UUID, organization, fixed fixture type,
  revision 1–10 (final disabled), lab provenance enum and LAB-prefixed
  reference, enabled, fixed validity period, creator, creation and expiry
  DB times. Unique organization/type/revision and organization/type/ID.
  Current revision = highest revision for its organization/type.
- intelligence_matches: immutable UUID, organization/type/exact indicator
  revision ID, asset ID/revision/exact authorization ID, original source
  and event IDs, event receipt timestamp, matching time and human actor.
  Unique organization/type/event across all revisions. Composite foreign
  keys fence indicator and asset authorization provenance. Event FK omitted
  deliberately: evidence survives source retention deletion; insertion RLS
  requires the retained event and exact scope. Catalog implies source family,
  event type and severity, not arbitrary payloads.

Both tables use forced human-tenant RLS with SELECT/INSERT only. See
0010_threat_intelligence and intelligence.md.
