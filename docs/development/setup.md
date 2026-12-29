# Development setup and verification

Follow the root README for native or Compose setup. Use a separate local database for testing.
Phase 5 local agents require verified account membership and recorded asset authorization. Active security integrations are still deferred.

## Phase 1 tasks and acceptance
1.1 Repository layout and documentation.
1.2 Application factory, typed settings, versioned routes and error envelopes.
1.3 PostgreSQL engine/session factory and versioned baseline metadata migration.
1.4 React application shell, navigation and explicit planned modules.
1.5 Same-origin live service health checks; timeout and unavailable state handling.
1.6 Local-only Compose stack; migration job, database volume, reverse proxy.
1.7 Structured logging, server-generated request IDs, security headers, explicit CORS/hosts.
1.8 Backend tests, frontend tests and build, GitHub Actions workflow.
1.9 Acceptance: native smoke test, offline migration SQL, real migration and container smoke
when PostgreSQL and Docker are available. Review validation report for actual execution status.

Never run the migration or tests against a real customer database.
Production TLS, identity, rate limits, body-size limits, secret management, database role
separation and independent security checks are required before public release.


## Phase 2 update
Follow the root README for separate owner/runtime credentials, Alembic revision
0002_identity, provisioning the restricted role, and setting the Fernet key before
starting the API. No database or key means identity endpoints fail closed; the system
health endpoints remain available. Use the Phase 2 validation checklist and the
Phase 3 coding prompt for subsequent development.

## Phase 3 update
Apply revision 0003_command_center and rerun restricted-role provisioning after upgrading
from Phase 2. Do not change historical migrations or reset the database. Back up Phase 3
configuration before downgrade. Review validation-phase3.md and phase4-prompt.md.

## Phase 4 update
Apply revision 0004_asset_inventory via alembic upgrade head and rerun restricted-role
provisioning before starting Phase 4. Keep existing .env, database and Fernet key private.
Do not run against real customer databases. Downgrade to Phase 3 drops all asset and
authorization history. See validation-phase4.md and phase5-prompt.md.

## Phase 5 update
Back up before applying revision 0005_endpoint_agents and rerun restricted runtime
provisioning. Retain the database and original private credentials/key. Downgrade drops
endpoint and enrollment history. Use agent/README.md for the local opt-in demonstration;
never enroll customer endpoints with this build. See validation-phase5.md.

## Phase 6 update
Apply revision 0006_security_events and rerun the restricted-role provisioning script.
Do not reset the DB or expose production endpoints. Use a disposable lab database
to run the tests and local foreground agent with --once --synthetic-events. The module
is synthetic only; no real device logs. Downgrade destroys event rows and their quota
accounting. Consult validation-phase6.md and phase7-prompt.md.

## Phase 7 update
Apply new revision 0007_detection_alerts using migration-owner configuration;
re-provision the restricted runtime role. Keep original database and key; downgrade
destroys the new rule, alert and evidence records. Run local synthetic events first
then create a bounded rule and click Run evaluation. See validation-phase7.md and
phase8-prompt.md.

## Phase 8 update
Back up Phase 7, apply revision 0008_network_telemetry and re-provision the
restricted runtime role. Retain existing database, credentials and auth key.
Downgrade destroys Phase 8 source and network event history. Using only a
disposable lab, record passive network monitoring permission on a test or
development asset, issue a source credential, and run network_lab/fixture.py
with explicit consent. No production sources or genuine traffic. See
validation-phase8.md and phase9-prompt.md.

## Phase 9 update
Back up Phase 8, apply revision 0009_vulnerability_management and re-provision
the restricted runtime privileges. Preserve private environment, encryption
key, database and original credentials. Downgrade removes only Phase 9
assessment, finding, and remediation history; export/backup first.

## Phase 10 update
Back up Phase 9, stop the API, apply revision 0010_threat_intelligence and
re-provision the restricted runtime. Preserve the DB, private environment,
original key and credentials. Downgrade removes the new indicator and match
history only; back up/export first.
