# Security event trust boundary — Phase 6

## Pipeline
Local opt-in agent → POST /api/v1/agents/events/batch → body/schema bounds →
separate Agent credential and committed throttle → exact current approval and
organization row lock → idempotent normalization → quota and atomic PostgreSQL
insert/audit → human tenant-scoped read, filters and summary → explicit retention.

No machine command, scan, actual device telemetry, arbitrary payload or detection.
A warning merely describes an invented failed demo test, not actual damage or risk.

## Normalization and identity
Each input is a random UUIDv4 event ID and one of six fixed event types. The batch
requires synthetic=true and a maximum of 20 distinct IDs. The server derives severity,
source/tenant/asset, and receipt timestamp. It does not accept arbitrary timestamps,
metadata, filenames, host information or log messages. Store immutable typed rows.
Composite tenant/asset/agent FK prevents a mismatched source. Machine SELECT and INSERT
RLS only permit its own credential-matched agent; human access requires membership
and endpoint-specific permission. No machine read/list or delete API.

## Reliability and limits
An organization lock serializes ingestion with scope invalidation, credential revocation,
other batches and retention. The unique constraint on agent_id/client_event_id is a
second defense. Exact retries return duplicate counts, even at quota. If any reused
ID has a different type, reject the batch without committing fresh events. Client IDs
are user assertions, not durable signatures or a guarantee that an event actually
happened. The demo client intentionally sends no real observations. Ingest does not
advance heartbeat status. No queue, retry daemon or event-derived alerts in this phase.

Use fixed 10,000-row tenant quota, 1–20 events per batch, 4 KiB body and 6 requests/min
credential, 120/min IP. Existing committed throttle handles failed auth attempts.
The usage row is updated in the same transaction as inserted or purged records,
under the org lock. No runtime event UPDATE; no arbitrary SQL protection from RLS.
Database owners must not mutate history or usage outside controlled DB maintenance.

## Lifecycle and retention
Human read/list/summary for owner/admin/analyst/auditor, viewer denied. The event row
continues to exist after authorization or agent revocation, expiry or asset archive.
Operator search displays the current declared asset name, not an independently observed
hostname. Owners/admins may confirm a purge of only rows received at least 30 days
earlier and originating from already expired agent credentials, never a custom cutoff.
No automatic deletion; old retained records remain visible and count against quota.
This protects deduplication for the whole usable credential lifetime. Purge records
an audit action and returns deletion/remaining counts. Drift between usage and actual
rows causes purge to fail rather than deleting inconsistently. Back up before cleanup
and migrations. No legally assessed customer retention or backup workflow.

## Release limits
Local synthetic demonstration only; production machine endpoint yields 503. HTTP
loopback client, no persistence or durable retransmission, no hardware attestation.
No queues, high-volume benchmark, distributed ingestion, real detection, provenance
signatures or independent security audit. Capacity errors are explicit. No public deployment.

Phase 7 retention interaction: alert evidence stores bounded immutable snapshots of
synthetic event IDs, agent IDs, type/severity and timestamp. This is separate alert
history: source event deletion does not erase a linked snapshot, and its original
retained flag becomes false. See detections.md; no raw payloads were copied.
