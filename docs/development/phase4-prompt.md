# Codex implementation prompt — Phase 4 only

Continue Hauzral CyberShield from Phase 3 without rewriting existing migrations or
removing functionality. Inspect repository status, identity/tenant dependencies, settings,
API conventions, tests and existing documentation before making changes.

Implement an authorized asset inventory, not security scanning.

1. Add Alembic revision 0004 with tenant-owned asset records (UUID, display name, asset
   category, environment, owner/contact reference, optional declared hostname/IP,
   inventory state, version, created/updated timestamps). Add documented authorization
   records with organization+asset composite foreign keys, approver identity, explicit
   purpose and allowed scope, validity interval, status, revision and revocation reason.
   Enforce constraints and indexes. Avoid collecting credentials or sensitive data.
2. Seed least-privilege inventory:read, inventory:manage and authorizations:manage
   permissions. Implement tenant-scoped, bounded list/detail/create/update/archive and
   authorization create/revoke routes. Derive tenant from verified membership and require
   permission for every operation. Use forced RLS and a separate restricted runtime role.
   Record audit events without leaking private authorization evidence.
3. Distinguish a declared asset from a verified authorization, agent enrollment or
   monitored endpoint. Do not perform DNS lookups, scanning, connectivity probes,
   commands or active collection. Reject unsafe or out-of-scope inputs without network
   activity. Do not automatically authorize assets simply because they were registered.
4. Make the Assets & endpoints page functional with search, pagination, edit forms,
   authorization status and expiration display. Update the dashboard asset count to
   measured inventory only; continue to mark other unconnected modules unavailable.
5. Add cross-tenant and permission-denial tests, raw RLS isolation tests, migration
   roundtrip and stale-write tests, authorization expiration/revocation, UI and
   responsive-browser checks. Keep existing Phase 1–3 tests passing and update docs,
   API, schema, validation and next-phase prompt.

Use local disposable test infrastructure only. Report exact executed checks and
remaining limitations. Stop before Phase 5 (endpoint enrollment and agents).
Do not push, deploy or contact external assets without explicit authorization.
