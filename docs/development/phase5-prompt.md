# Codex implementation prompt — Phase 5 only

Continue Hauzral CyberShield from Phase 4; inspect actual repository and test results
before editing. Preserve historical migrations, user accounts and declared assets.
Implement an enrollment/control-plane foundation and minimal consent-based agent,
not scanning, autonomous response or remote command execution.

1. Specify the threat model, agent trust boundary and supported local OS before coding.
   Use a new reversible revision (0005) with tenant+asset composite FK, agent identity,
   credential hash, expiry/revocation, last heartbeat, software version and an explicit
   one-time enrollment token. Tokens are short-lived, scoped to one registered asset
   and generated with cryptographic randomness; return them only once.
2. Only authorized organization operators can issue/revoke an enrollment token. Require
   current documented endpoint_telemetry scope, matching revision and asset target,
   valid interval, not revoked or archived, and validated user authorization. The record
   is an attestation, not proof of external ownership: use only an explicitly authorized
   lab and document additional consent checks before real installation. Re-check scope
   on every enrollment/heartbeat, deny stale/revoked credentials and archive changes.
3. Separate agent authentication from human sessions. No agent can read other assets,
   other organization data or issue its own credentials. Bind agent ID to token/asset,
   validate payload schema and cap request size/rate, use TLS in production. Hash token
   material and never log it. Implement heartbeat replay protection and status based on
   measured last_seen, no fabricated online endpoints. Explicitly record revocation.
4. Implement minimal opt-in local heartbeat/inventory metadata only with a documented
   allowlist. No commands, shell access, process injection, credential collection,
   file reads, persistence installation, network scanning, packet capture or arbitrary
   remote operations. Use simulated heartbeats and disposable local test infrastructure.
5. Implement enrollment/revoke UI, agent list and measured dashboard connection status.
   Test one-time use, concurrent enrollment, token expiry, invalidated authorization,
   cross-tenant RLS, denial cases, retention of history, migration roundtrip and mobile UI.
   Update API/schema, security docs, test report and Phase 6 prompt.

Do not deploy, push, contact external devices or enable active collection without explicit
authorization. Stop before the Phase 6 security event ingestion pipeline.
