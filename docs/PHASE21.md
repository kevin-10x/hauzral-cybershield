# Phase 21 · Hardening and release evidence

The baseline is the Phase 20 archive. This guide uses the latest 20-workstream checklist. The older numbering in PHASE20.md describes the previous delivery. The product remains a synthetic lab. No release approval, deployment, production traffic or customer adoption is implied.

## Checklist

| Phase | Available and exercised | Boundary or next evidence |
|---|---|---|
| 1 · Foundation | FastAPI, PostgreSQL, React, Docker builds and CI definitions | CI commands ran locally. Hosted CI did not run. |
| 2 · Identity | Sessions, MFA, organization permissions and cross-tenant tests | Review identity recovery and onboarding before real use. |
| 3 · Command Center | Browser-tested navigation, settings, overview and audit | Status labels distinguish build from rollout. |
| 4 · Assets | Inventory, versioned authorization and revocation | Lab assets only. |
| 5 · Agents | Enrollment, heartbeat and synthetic telemetry | Interactive local client only. No real endpoint collection. |
| 6 · Pipeline | Normalization, deduplication, database storage and a bounded network delivery queue | Endpoint ingestion remains synchronous. No distributed broker. |
| 7 · Detection | Rules, revisions, correlation and triage | Synthetic fixtures. |
| 8 · Network | Offline EVE and Zeek JSON ingestion, retry and deduplication | No running sensors or packet capture. |
| 9 · Vulnerabilities | Synthetic findings, remediation revisions and evidence | No active scans. |
| 10 · Intelligence | Atomic catalog feed import and matching | No external feed subscriptions. |
| 11 · Incidents | Case assignment, state, evidence and history | Append-only journal with bounded capacity. |
| 12 · AI | Local summaries, recommendations, human review and statistical triage | Nine synthetic examples, no trained production model or untrusted tools. |
| 13 · Response | Separate requester and approver, simulated isolation and rollback | No remote command or device actions. |
| 14 · Email and file | Message metadata heuristics and local SHA-256 file comparison | No mailbox connector, background monitor or malware verdict. |
| 15 · Desktop | Tauri source with restricted navigation to the existing agent management UI | Native window and signed installer validation remain open. |
| 16 · Compliance | Control assessments, gaps and JSON evidence | Illustrative mapping only. No certification. |
| 17 · Commercial | Subscriptions, entitlements, sandbox STK reservation and status checks | Provider calls mocked. Live payment acceptance, refunds and settlement remain open. |
| 18 · Hardening | RLS, journal guard, request limits, concurrent writes, privilege and recovery checks | No independent penetration test or production capacity evaluation. |
| 19 · Infrastructure | Compose overlay, nginx TLS syntax, structured logs, readiness and restore rehearsal | No live deployment, external alerting, certificate lifecycle or high availability validation. |
| 20 · Launch | Local readiness evaluator and pilot process | On hold. No customer contact, live pilot or launch. |

## Upgrade and rollback

Back up the database and existing encryption key separately. Stop writers during migration. Preserve all earlier revisions. From backend with the migration owner and dedicated runtime DSNs configured, run the following.

    alembic upgrade head
    python -m scripts.provision_runtime
    alembic check

The new head is 0012_hardening. It adds restrictive journal policies and a transaction-local insert trigger. A missing predecessor, changed evidence, changed file baseline or self-approval fails at the database layer. Billing rows are hidden from analysts and auditors by RLS. Administrators can use subscription state for timeline entitlement. The API only returns full invoices to the owner. The trigger is defense in depth. Authentication, full transition legality and factor checks still depend on trusted application code.

The runtime check requires 25 forced-RLS tables, journal protections, and no schema creation, journal update, delete or trigger privilege. GET /api/v1/ready verifies the restricted role. GET /api/v1/health only checks the process. PostgreSQL 16 is the supported target. Use a dedicated database with no public CREATE grant. Do not grant the application role ownership to bypass a failed check.

Downgrading to 0011_operations removes the new guards and does not delete the journal. Restore matching application and provisioning code together. The older application does not understand every new record kind. Rehearse rollback on a copy and restore the pre-upgrade backup if full compatibility is needed.

## Handling integrations

- See network_lab/README.md for the two import examples and delivery queue. Verify scope before enqueueing. Use test data only.
- In Threat intelligence, review and paste docs/example-feed.json under Import a synthetic indicator feed. POST /api/v1/organizations/{organization_id}/intelligence/feed accepts one to six distinct fixture types in one transaction. Set expected_revision to the current value before resubmitting. Only owners and admins can publish. Matching is still a separate human decision.
- Email & file security uses the operations endpoint and existing role, confirmation and optional step-up checks. Use invented sender and reply domains, one link, a subject and an extension. The service retains warning categories and fixed advice. File bytes and filenames stay in the browser. File digests are stored and should be treated as sensitive. Only compare trusted samples under 16 MiB. An unchanged digest does not certify safety.
- The SOC accepts an optional Kubernetes v1 Pod JSON file up to 64 KiB in the browser. It projects four flags across normal, init and ephemeral containers. Unknown root status is flagged for review. Verify the two cloud declarations separately. The raw JSON is never submitted by the importer.
- See desktop/README.md for the console and its TLS prerequisite. No native device permissions are granted.
- See PHASE20.md for the six sandbox settings and local simulation walkthrough. A sandbox push now commits a dispatching reservation before network I/O. The owner must refresh after an ambiguous outcome. Check the test provider manually using the stored reference. Only after five minutes can the owner enter the matching reference to close an unverified reservation. Closure grants no entitlement and cannot reverse a payment. Never repeat an ambiguous payment blindly. Only authenticated sandbox queries with matching checkout and merchant IDs can activate sandbox plans. No callback can activate them. This protocol is unsuitable for live charging without settlement reconciliation.

## Operator checks

Use sh scripts/check-enterprise.sh to validate the merged, fixture-only Compose configuration. The enterprise overlay takes secrets from the Compose process environment and mounts them in /run/secrets. Export the values through a secret manager. Avoid committing environment files. The API receives only its restricted DSN and key. The migration job receives both database DSNs. The database receives POSTGRES_PASSWORD_FILE. The production configuration defaults registration off and leaves synthetic writes disabled. The TLS listener is 8443. External access and sign-in must be independently approved before any rollout.

In a separate trusted environment, collect JSON request log lines without container prefixes and run

    python scripts/readiness.py requests.jsonl attestations.json

An empty JSON object gives a hold report. The tool checks a local sample of 100–100,000 requests, allows at most 1% server errors and uses a proposed p95 ceiling of 1,000 ms. These are illustrative review thresholds. Adjust only against an agreed service objective. A missing or malformed sample fails closed. Output contains counts and gate names, never payloads. Use the following shape for each gate, replacing every value with actual reviewed evidence.

    {"restore_drill":{"passed":false,"owner":"operations","reviewer":"security","date":"YYYY-MM-DD","reference":"REPLACE-ME"}}

Required gates are security_review, restore_drill, tls_review, payment_reconciliation, support_rota, privacy_review, pilot_consent and rollback_drill. Each needs a different reference, two distinct reviewers by role and a date within 30 days. The evaluator checks structure and freshness only. It cannot authenticate reviewers or prove a pilot occurred. Even a clean result requires manual approval.

Before a customer pilot, agree on written scope, incident notification and deletion procedures, assign support coverage and a rollback owner, independently validate isolation, verify payment reconciliation and rehearse recovery. Stop on cross-tenant exposure, unexplained charges, loss of evidence or unresolved critical incidents. Keep real customer details out of the lab. A separate authorized operator must approve any deployment.

## Local validation record

| Run | Result |
|---|---|
| Full PostgreSQL 16 suite | 259 passed, no skips. One Starlette TestClient deprecation warning. |
| Frontend | 53 Vitest tests across 12 files passed. TypeScript and Vite production build passed. |
| Operations readiness script | One test passed including missing, stale, duplicate-role and poor service scenarios. |
| Native Linux | Tauri compilation and one origin policy test passed. Unsigned development build included. |
| Chromium | Full desktop and mobile script passed including simulated subscription, Kubernetes flags, incident analysis, email review and changed file detection. |
| Data protection | Downgrade to 0011 and re-upgrade, Alembic comparison, restricted provisioning and privilege tests passed. A separate dump restore matched all 200 journal entries and exposed none without tenant context. |
| Dependency checks | pip check, pip-audit on pinned Python dependencies and npm audit including development dependencies passed. Rust dependencies were locked but not independently audited. |
| Infrastructure | Merged Compose fixture validation, server image import and head check, local image builds and nginx configuration checks. No services were published. |

Run pytest -q from backend with all three test DSNs described in PHASE20.md. From the root run pytest -q scripts/test_readiness.py and sh scripts/check-enterprise.sh. From frontend run npm ci, npm audit, npm test and npm run build. Use a current Node 22.12+ or 24 LTS version. For desktop use cargo test --locked and cargo build --locked in desktop. Browser checks require the disposable loopback setup in scripts/browser_smoke.py. Do not run them against a shared service.

The local HTTP trace during verification contained 693 completed requests with zero 5xx responses. It includes development probes and repeated browser runs. It is not a load test or service-level guarantee. The release evaluator returned hold with no signed evidence supplied. No external provider credentials or customer data were used.
