# Engineering roadmap

1. Foundation (built): repository, API, database, UI, Compose, tests and documentation.
2. Identity (built): sessions, MFA, organizations, role permissions, tenant boundaries.
3. Command Center (built): authenticated dashboards, identity metrics, audit and settings.
4. Asset management (built): declared inventory, documented authorization and audit.
5. Endpoint agents (built, local lab only): scoped enrollment, authenticated heartbeats and endpoint management.
6. Event pipeline (built, synthetic lab only): bounded authenticated ingestion, normalization, deduplication, explorer, quota and retention.
7. Detection (built, synthetic lab only): versioned rule editor, bounded manual correlation, evidence-linked alerts and triage.
8. Network (built, synthetic lab only): exact passive-monitoring authorization, scoped source credentials, normalized fixtures, retention and dashboard. Live Suricata/Zeek integration remains planned.
9. Vulnerabilities (built, synthetic lab only): scoped assessments, fixed severity/targets, versioned remediation, retention and dashboard. Live assessment integration remains planned.
10. Threat intelligence (built, synthetic lab only): fixed categories, immutable provenance revisions, expiry, authorized matching, bounded evidence and dashboard. Live feeds remain planned.
11. Incidents: cases, evidence, assigned owners and auditable status.
12. AI: redaction, evidence-linked analysis, model abstraction and human verification.
13. Response: pre-approved defensive action catalog, approval and rollback.
14. Email and file security: phishing detection and integrity alerts.
15. Desktop application: Tauri wrapper and authorized endpoint agent management.
16. Compliance and reports: risk controls, evidence and export.
17. Commercial platform: transparent subscriptions, verified M-Pesa payments.
18. Hardening: independent review, isolation, limits, dependency review and resilience.
19. Deployment: TLS, observability, backups and restoration, incident exercises.
20. Commercial launch: controlled pilots and measured readiness.

Each phase requires verified functionality, negative authorization tests, documentation
and review before moving on. Never describe a placeholder route or module as implemented.

## Phase 2 implementation prompt
Inspect the repository, installed dependencies and test results before editing. Implement
only secure identity and organization management. Add reversible Alembic migrations for
users, organizations, roles, permissions, memberships and hashed refresh sessions.
Design a transaction-safe login/refresh/logout lifecycle using reviewed libraries and
short-lived credentials. Validate email, throttle authentication, hash passwords with
Argon2id, rotate refresh credentials, and implement MFA with recovery controls.
Enforce server-side role checks and tenant scoping on every tenant operation; add RLS
with a restricted application role and integration tests proving cross-tenant requests
are denied. Do not create default admin credentials or enable active monitoring.
Update UI with working login and organization selection, preserving accurate status.
Run lint, tests, migrations and build; document executed checks, failures, and limitations.
Stop before Phase 3. Do not publish or push without approval.
