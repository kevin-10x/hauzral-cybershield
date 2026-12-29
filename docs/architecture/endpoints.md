# Endpoint trust boundary — Phase 5
- Human operators authenticate through existing sessions; owners/admins issue and revoke
  enrollment/agent credentials; owners, admins, analysts and auditors read metadata.
- A token authorizes exactly one registered asset revision and one current documented
  endpoint_telemetry approval. The operator and enrolling local user explicitly attest
  consent. No independent ownership verification, hardware attestation or active protection.
  The optional foreground client targets only a literal loopback API (Linux tested),
  sends its OS family and release version only, and never reads machine files or secrets.
- Enrollment secrets and agent credentials are separate high-entropy domains, hashed at rest,
  one-time disclosure. Bootstrap RLS selects only a matching digest, then derives tenant
  scope from the matched record; no client-supplied tenant or asset ID on machine routes.
  Shared restricted DB role remains defense in depth; no arbitrary SQL isolation.
- An organization row lock serializes issuance, consumption, revocation, asset updates,
  and heartbeat checks, preventing invalidation races. Each request rechecks the exact
  approval, asset revision, expiry, snapshot and current state. Heartbeats strictly increase
  the sequence and use server receipt time. No payload, command or policy download.
- Machine auth uses an Agent authorization scheme, not browser Bearer/cookies. Cap JSON
  body (4 KiB, including chunked requests), rate-limit via existing committed counters,
  suppress secrets in responses/errors/logs. The local client disables redirects/proxies.
  Phase 5 routes are development/test only; no production TLS or service deployment.
- Threats: token theft (short TTL, one use, revoke, private transfer); agent credential theft
  (limited lifetime, revoke, exact approval recheck, no privileges beyond heartbeat);
  replay (monotonic counter with org lock); spoofed metadata (self-reported, not attested);
  floods (limits, load testing/edge limits remain pending); lost response (revoke/reissue).
