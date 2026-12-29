# Architecture decisions

- ADR-001: Modular monolith before microservices; simpler tests and tenant consistency.
- ADR-002: PostgreSQL + SQLAlchemy 2 + Alembic; no create_all or seed side effects.
- ADR-003: React + Vite with same-origin reverse proxy; no unrestricted CORS.
- ADR-004: UUID tenant-owned resources and explicit membership checks in future endpoints.
  Foreign keys must include the tenant identifier where cross-tenant joins are possible.
  Add RLS with transaction-local tenant context and non-owner application role; verify
  isolation in tests. Platform-wide service access uses explicitly scoped separate accounts.
- ADR-005: No active security integrations until identity and authorization scope are verified.
- ADR-006: Human approval for privileged actions; AI never gains unrestricted shell access.
- ADR-007: Development stack bound to loopback. Production deployment is a separate phase.
- ADR-008: Health is liveness; readiness reports database connectivity only, not security posture.

- ADR-009: Opaque high-entropy hashed access/refresh credentials, server-side revocation and
  refresh-family rotation; no browser localStorage/sessionStorage credentials.
- ADR-010: Role/permission catalog seeded by migration, membership checked per request,
  separate migration owner and runtime login; forced RLS on tenant-owned identity tables.
- ADR-011: Authenticator TOTP with encrypted secrets, monotonic counter and one-time recovery
  codes. Manual enrollment rather than QR rendering in Phase 2.
- ADR-012: Invitation tokens displayed once; no email transport or email verification yet.

- ADR-013: Report measured identity posture and audit events independently from security
  telemetry. Unconnected modules use null counts; restricted aggregates also use null.
- ADR-014: Persist shared organization settings separately from private membership
  preferences. Defaults do not create DB rows; optimistic versions reject stale writes.
- ADR-015: Audit records stay append-only; scoped reads use a forced RLS tenant predicate
  and explicit audit permission. Global audit records remain non-readable by the runtime.
- ADR-016: UTC and seven calendar days are organization defaults, configurable with valid
  IANA zones. Date filters include today and the preceding local calendar dates.

- ADR-017: Asset inventory is declaration-only; lack of agent evidence is not an indication
  of health or compromise. Registered counts are measured, and restricted counts are null.
- ADR-018: Documented permission is a fixed-scope record bounded to one asset revision,
  immutable target snapshot, approver account, reference and expiry. Every material edit
  supersedes previous permission, archive makes it ineffective; neither erases history.
- ADR-019: Inventory writes serialize using the existing organization lock and require
  expected versions. Column-level runtime grants limit approval updates to revocation.
- ADR-020: Evidence references only, no uploads, automatic ownership verification, active
  scanning, remote commands or enrollment. A later phase must independently gate operations.

- ADR-021: Distinct opaque machine credentials, one-time disclosure and hash-only storage.
  Bind enrollment to an exact approved asset revision; verify authority on each heartbeat.
- ADR-022: Serialize machine operations and human scope changes by organization row lock;
  reject replay by monotonically increasing sequence. Use server receipt timestamps.
- ADR-023: Online is a 120-second heartbeat observation, not trust, health or protection.
  Self-reported platform/version are not hardware identity. No active telemetry collection.
- ADR-024: Lab-only foreground client, literal loopback, no persistence/proxies/redirects.
  Disable enrollment and machine endpoints in production; remote TLS and deployment deferred.

- ADR-025: Synthetic-only enum event schema with no arbitrary payload; UUIDv4 client
  ID, server-derived severity and database receipt timestamp.
- ADR-026: Per-agent deduplication with immutable event rows and atomic batches;
  conflict on an existing ID with different type. Continue using the organization lock.
- ADR-027: Transactional 10,000-row tenant event quota, 1–20 events per batch, 4 KiB
  body and committed request limits. Duplicate-only batches consume no quota.
- ADR-028: Explicit owner/admin purge of events at least 30 days old with expired
  source credentials; preserves deduplication while the source can authenticate.
  No silent deletion or runtime record rewrites. RLS is defense in depth.

- ADR-029: Fixed enum event type/severity, minimum count, 5/15/60-minute window,
  static priority; immutable versioned configuration. No user expressions or code.
- ADR-030: Human-triggered 24-hour retained-event correlation per asset and aligned
  UTC window, one alert per rule revision/asset/window. Historical alerts immutable
  except optimistic, audited state transitions. No automatic scheduler or remediation.
- ADR-031: Preserve bounded threshold evidence (event/agent IDs, type/severity/time)
  even when the original event has been purged. Show retention status explicitly.
- ADR-032: Caps on rule revisions, rules, alerts, evaluation input/output and frequency;
  no automatic alert eviction. Final revision reserved for disabling the rule.

## Phase 8 decisions
Separate credential family and source history rather than reuse endpoint agents;
exact current passive-monitoring authorization on test/development assets.
Normalized synthetic metadata only; independent network events/quota; no assertion
of actual threats or automated correlation into the endpoint detection engine.
Fixed 7-day maximum credential lifetime, permanent revocation, 100-source history
cap, 10,000 event cap, 30-day age + credential expiry manual retention.
Ready is scope validity, never liveness; UI transport counts are fixture rows.

## Phase 9 decisions
- Single immutable fixture assessment per exact current asset approval; retry
  with the identical set is idempotent, different sets require a new approval.
- Six fixed invented categories; deterministic severity and remediation
  planning target; no CVE or CVSS claims, no active probing.
- Linear administrative state machine with immutable actor/time/note revisions.
  Analyst can record progress; owner/admin closes. Closure is terminal and not
  real-world verification. Approval expiry affects new assessments, not
  administrative review of existing findings.
- Org-locked quotas: 250 assessments and 1000 findings; no automatic eviction.
  Only confirmed whole-assessment cleanup after every finding has been closed
  90 elapsed days and the exact approval expired.

## Phase 10 decisions

- No live feed or arbitrary indicator values. Six fixed fictional categories,
  lab source enum, constrained invented reference. New publications append rather
  than overwrite; 10 revisions/kind, last revision reserved for disabling.
- Valid from database publication through configured expiry (1/7/14/30 elapsed
  days). Only current active indicator matches. Retrospective 24-hour
  window, original source current, test/development asset and exact approval.
- Match snapshot preserves original revision and exact source/approval.
  Deduplicate same event/category across all revisions; historical matches
  remain even after expiration and source retention. Never create alerts or
  assert a verified threat. No external requests or background scheduler.
- Maximum 100 new matches per run, 1000 retained per organization, no silent
  eviction. Manual evaluator and separate publishing permissions.
