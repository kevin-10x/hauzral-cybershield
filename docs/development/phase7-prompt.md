# Phase 7 coding prompt — Versioned synthetic detection rules

Use the verified Phase 6 project. Preserve all existing migration files, permissions,
scope and retention policies. Implement only defensive rule evaluation over authenticated,
predefined synthetic events stored in Phase 6. Do not collect original host data, accept
arbitrary code or regex execution, build exploitation features, initiate scans, commands,
network traffic or automatic responses. Use a small allowlisted rule grammar (event type,
severity, time window and count), versioned tenant-owned configuration, authorization,
bounded evaluation and idempotent alert generation with evidence references. Support
rule management for owners/admins, read permissions, alert search, and audited acknowledgement.
Distinguish synthetic alerts from live threats. Test cross-tenant access, expiry/resolution,
rule conflicts, duplicate alert prevention, retention interactions and bounded evaluation.
Run migrations, restricted provisioning, lint, tests and build, and save a new archive.
Document actual results and known limits. Stop before Phase 8.
