# Authorized network telemetry — Phase 8 synthetic lab

## Trust boundary and source lifecycle

Owner/admin → choose an explicitly registered test/development asset → confirm
documented, currently valid passive_network_monitoring authorization bound to the
exact asset revision, declared single hostname/IP and approval ID → issue separate
network source credential → consenting local operator submits fixed fixtures →
normalize and store → permitted human reviews metadata and provenance.

The source is an inventory record, not a deployed sensor. The credential
(csn_ prefix) has 256 bits of random token entropy, is returned on
creation only (no retrieval), and stored as a SHA-256 digest. It is reusable for
fixture ingestion until the earlier of seven elapsed days or approval expiry.
Issuance and ingestion are disabled in production. No credential in a URL, query,
log, event payload or CLI argument. The included fixture client is foreground,
interactive and loopback-only with proxies and redirects disabled. Its three
invented records are retried with the same IDs to exercise deduplication.
Revocation is permanent with an expected version and reason; issue a new
source rather than rotating a secret in place. Source names/provenance are
immutable, including revoked and expired records; cap 100 retained sources/org.
No source deletion or automatic archive. Ready means credential and exact
authorization valid, not that a sensor is online.

Ingestion authenticates the digest without accepting caller-supplied
tenant/asset/source/time selectors. It locks the organization row also used
by asset/authorization mutations, then reloads and rechecks the exact approval
scope, current asset revision and declared target, test/development environment,
validity interval, revocation and archive. A newer approval never silently
extends an older source. Every record has server UTC receipt time and severity.
Each source has its own UUIDv4 event-ID namespace: identical metadata retry
deduplicates; a changed event type, transport, direction or count for an existing
ID rejects the full batch atomically. Source identity is credential provenance,
not cryptographic attestation of device or actual network activity.

## Fixed schema and limits

Four fixture types: flow_sample, dns_sample, tls_sample, policy_test_failed.
Transport tcp/udp/icmp; DNS requires TCP/UDP and TLS requires TCP. Direction
ingress/egress/internal; sample_count is strict integer 1–1000, invented,
not actual packet, byte or connection count. The service assigns warning only
for policy_test_failed; all others info. Batch requires synthetic: true, 1–20
records, unique UUIDv4 IDs, 4 KiB actual machine body limit, 6 submissions/minute
per credential and 120/min/IP with committed throttles. Unknown fields rejected:
no IPs, ports, domain names, paths, packet bytes, traffic contents, arbitrary
logs, TLS identities or credentials. No scanning or target probing. The service
does not contact asset targets.

Separate network_events table and quota accounting, at most 10,000 retained
records/org. Quota and inserts commit under the organization lock. Refuse
overflow, never evict silently. Human list/summary queries tenant scoped, with
search, filter by transport/direction/type/severity/source/time window, paginated
records; transport chart counts event rows, sum of invented sample_count values
labelled separately. No ingestion into Phase 6 endpoint-event table or Phase 7
rule evaluation. No claims of actual network security findings.

Explicit owner/admin purge may remove only rows at least 30 elapsed days
old whose source credential expired; revoked-but-not-expired is not sufficient.
Purge checks transactional accounting against actual count and is audited.
No automatic purge, arbitrary cutoff or production legal retention policy.
Source record stays, so provenance survives even if all of its fixture rows
were purged. Replays with expired credential remain rejected.

## Isolation

Three forced-RLS tables: network_sources, network_events, network_event_usage.
Composite foreign keys bind tenant asset and exact authorization/source IDs.
Machine lookup permits only matching digest; network event reads for
deduplication and inserts require exact tenant/source/asset and current
authorization. Network credentials do not authorize endpoint/event/detection
API routes. Restrictive policies narrow existing asset/approval reads for
this machine context; deny unrelated memberships/settings/invitation/audit reads
and asset writes. Identity/agent/network GUCs reset on context change. Runtime
may insert but not modify events, may only purge eligible records, may only
change source revocation columns. Restricted runtime shares the previous role
and organization lock; RLS is not arbitrary-SQL or compromised-database defense.
Human network:read = owner/admin/analyst/auditor; network:manage and
network:retain = owner/admin. Browser mutations verify request header and
Origin. Audit source issue/revoke, fresh ingest and actual purge without secrets.

## Future adapter review (not implemented)

Suricata and Zeek integration remains a design target only. Before any genuine
passive telemetry, independently review operator authorization, privacy and
data minimization, metadata allowlist/redaction, source authentication/TLS and
credential storage/rotation, collection boundaries, source clock/provenance,
tenant isolation, resource/queue/backpressure, retention/erasure, replay,
availability, error handling, operator UX and measured test coverage. Production
capture/installation/forwarding is not enabled. No live logs or third-party devices.
