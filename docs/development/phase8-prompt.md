# Phase 8 coding prompt — Authorized passive network telemetry (local lab)

Continue from the verified Phase 7 project and preserve all migration history and
existing authorization controls. Implement a bounded defensive network-telemetry
ingestion and inventory adapter for explicitly synthetic/owner-supplied authorized lab
fixtures only. Do not capture live packets, scan, probe, enumerate networks, collect
credentials or traffic contents, issue remote commands, or enable public deployment.
Use normalized fixed-schema event metadata and provenance, exact current documented
passive_network_monitoring scope, separate tightly scoped credentials/permissions,
idempotency, size and rate limits, tenant isolation and retention. Provide an honest
network telemetry dashboard with no fabricated findings, explicit source/availability
labels and synthetic fixture tests. Document how later independent production review
would evaluate passive Suricata/Zeek integration without claiming it is currently live.
Test negative authorization, source identity, schema bounds, deduplication, retention,
tenant isolation and end-to-end synthetic display. Run migrations/provisioning,
backend tests, frontend tests/build and browser checks; document actual verification
and limits. Save a new archive. Stop before Phase 9.
