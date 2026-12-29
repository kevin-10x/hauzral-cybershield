# Phase 6 coding prompt — Security event ingestion (local lab)

Continue from the verified Phase 5 project. Inspect existing models, exact authorization
and machine authentication, tests, and migration history first. Implement only a defensive
event ingestion pipeline for explicitly authorized, synthetic lab events. Preserve all
previous migrations, tenant policies and user workflows. Add a new migration and scoped
event table, bounded schemas, per-agent idempotency and rate limits, normalized server
receipt timestamps, and a tenant-scoped paginated query/dashboard. Recheck the exact
active endpoint authorization and credential on every ingest. Derive tenant and asset
from authenticated machine identity; never accept caller-supplied tenant selectors.
Reject arbitrary payloads, secrets, personal data, commands and unapproved event types.
Document retention and size/volume bounds; do not silently erase previous history.
Keep the endpoint client opt-in, foreground, loopback-only, and never collect genuine
device data without further explicit authorization and review. No exploit testing,
scanner, command execution, remote collection, detections or automated responses in
this phase. Add negative tests for scope expiry, revocation, replay, tenant isolation,
schema size, idempotency, race conditions and permissions, plus end-to-end synthetic
event flow. Run migrations, restricted provisioning, lint, tests and build, record actual
results and limitations, and save a new archive. Stop before Phase 7.
