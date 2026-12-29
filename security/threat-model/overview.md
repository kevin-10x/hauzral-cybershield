# Initial threat model

| Threat | Control planned or implemented |
|---|---|
| Cross-tenant disclosure | Membership authorization, scoped transactions and RLS implemented for identity; extend composite tenant constraints to future assets |
| Unauthorized configuration changes | Shared settings permission, expected-version conflict checks, audit of organization setting changes; Phase 3 |
| Member preference disclosure | Own membership only, composite tenant/user RLS and cascading membership removal; Phase 3 |
| Audit disclosure or tampering | Scoped audit:read permission, forced RLS, limited event output, no runtime update/delete; Phase 3 |
| Misleading security metrics | Real identity aggregates; restricted or unconnected values remain null, never fabricated zero findings; Phase 3 |
| Password attacks | Argon2id, database throttling, optional TOTP MFA, rotating sessions; tested in Phase 2 |
| Asset scope drift | Approval bound to immutable target snapshot and asset revision; change/archive invalidates, expiry/revocation evaluated on read; Phase 4 |
| Misrepresented authorization | Explicit owner/admin attestation, bounded scope and date, evidence reference; independently verified authorization still pending |
| Asset disclosure/tampering | RBAC, composite tenant FK, forced RLS, column-limited writes, expected version and audit; Phase 4 |
| Agent impersonation | One-time, approval-bound enrollment, hashed and expiring credentials, replay rejection, revocation and repeated scope checks; Phase 5 |
| Telemetry poisoning | Implemented: authorized agent identity, strict enum, unique IDs, derived severity and server receipt time, size and rate limits; synthetic only, source assertions not attestation |
| Unauthorized assessment | Phase 9 permits only fixed synthetic records bound to current exact-scope approval and explicit consent. No scanning functionality. Independent authorization verification pending. |
| Finding tampering or misleading severity | Fixed server and DB classification, composite tenant provenance, human-only RLS, deferred immutable revision FK, optimistic linear state transitions and audited bounded retention. Synthetic only. |
| Intelligence poisoning or false positives | Phase 10 accepts fixed fictional types and LAB-prefixed provenance references only; requires active exact scope, rechecks original authorized source, versions and deduplicates evidence. Real IOC verification and feed trust remain out of scope. |
| AI prompt injection | Treat event content as hostile input, evidence redaction, no privileged tools; Phase 12 |
| Dangerous actions | Least privilege, approval, dry run, audit, rollback; Phase 13 |
| Secret exposure | Example-only config, ignored secret files, redacted application logging; baseline established |
| Browser injection | React escaping, narrow CORS, host allowlist, API security headers; partial baseline |
| Compromised dependencies | Pinning, SBOM, vulnerability scanning and signed releases; hardening pending |
| Service exhaustion | Phase 5 machine cap and fixed-window limits; Phase 6 event limits; Phase 7 rule, revision, alert, input, result and evaluation frequency caps; Phase 8 independent source history, event quota and machine rate/body caps; Phase 9 assessment/finding quotas and recording throttle; Phase 10 bounded revisions, evidence, manual evaluation and throttling; upstream/distributed limits and capacity tests pending |
| Privacy and data retention | Phase 6 strict synthetic types, manual 30-day expired-credential cleanup and audited deletion; production encrypted storage and policy/legal retention pending |

Phase 10 is only for local development. No independent hardware attestation; stolen active
credentials can imitate heartbeats until revocation/expiry. Client is foreground loopback-only,
production protocol disabled, no remote execution or data collection. See endpoint trust model. A successful liveness response is not proof of protection or compliance. Identity and scoped authorization tests are separate from readiness.
