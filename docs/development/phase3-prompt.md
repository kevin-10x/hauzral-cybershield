# Phase 3 — authenticated Command Center

Inspect the current repository and Phase 2 validation before making changes. Implement
only Phase 3: the real authenticated Command Center and organization preferences.

1. Reuse the identity dependency, permission catalog and transaction-scoped tenant RLS.
   Add no public customer-data routes and do not trust browser tenant context implicitly.
2. Design versioned organization settings, theme/notification preferences and a dashboard
   summary contract. Add reversible Alembic migrations if needed. Use tenant scope on
   every persistent tenant-owned row and extend RLS/grants with negative tests.
3. Implement API-powered dashboard views and empty states; do not make up security
   scores, endpoint counts, incidents or detected threats. Clearly identify unconnected
   telemetry sources. Add user-/organization-specific settings according to permissions.
4. Maintain the existing dark responsive design, login and organization switcher.
   Implement accessible loading, failure, refresh and permission-denied states.
5. Verify backend lint/tests, PostgreSQL migration consistency and raw RLS, frontend
   type checking and tests/build, mobile and desktop browser smoke tests.
6. Document exactly what is implemented, any skipped checks and remaining limitations.
   Do not perform network scans, deploy or push to GitHub without explicit approval.

Stop before Phase 4 asset management.
