# CyberShield 0.20.0 · operations lab

The uploaded Phase 10 archive is the baseline. The release follows the requested sequence from Phase 13 onwards. Old planning documents describe a different sequence. This build is for isolated synthetic exercises. Keep real telemetry, personal data, production credentials and payment details out of it.

## Upgrade

Follow the README for the Python 3.12 and Node 22+ environments. Back up PostgreSQL first. With the owner URL available only to the migration job, run from backend

```sh
alembic current
alembic upgrade head
python -m scripts.provision_runtime
alembic check
```

The ten original revisions remain intact. One additive revision, 0011_operations, stores all new workflows as append-only JSONB snapshots. The restricted service login receives SELECT and INSERT. Mandatory RLS checks the active tenant and human membership. The runtime check requires 25 protected tables. Deploy matching code and schema together. Downgrading to 0010_threat_intelligence drops all new records. Restore the old code and provision its runtime again if rolling back. Test restoration separately using pg_dump -Fc and pg_restore --exit-on-error into an empty database with equivalent roles. Keep dumps encrypted and access controlled.

## Walkthrough

1. Start locally as described in the README. Create a workspace, invite an analyst and an administrator, and generate synthetic evidence using the Phase 7, 9 or 10 examples. Go to SOC Command Center, open the evidence list and confirm one source. The list is limited to 100 rows per type ordered by ID. Each reference can open one case. Priority uses finding severity or a synthetic medium default. Assign to an active owner, administrator or analyst. Inspect History to see the source IDs and original snapshot. The journal never reconstructs deleted telemetry.
2. Use Analyze for closed-vocabulary guidance. Only source category and priority enter the local provider. The server attaches the evidence reference. Another operator must verify or reject the recommendation. Score ranks severity and same-asset case count against nine invented nearest-neighbor examples. The result shows votes, up to ten related IDs and the evidence version. Votes are advisory and uncalibrated. No LLM, customer training data or execution tools are involved.
3. Request isolation after verification. A different administrator or owner can approve or deny. Approval records a simulated isolation flag for this case only. Rollback clears it. Pending and simulated actions block resolution. There is no network, endpoint or shell actuator.
4. Under Reports & compliance, owners or admins can record a gap or review against the illustrative NIST CSF 2.0 RS.AN-03 mapping after verification. Export the current review as JSON. This is an internal assessment, not a certification.
5. Before enabling the permanent operations MFA policy, enroll every writer under Identity & access. The owner must present a fresh TOTP. Each subsequent operations change requires an unused six-digit code. Wait for the next code after enrollment or sign-in. The policy covers the operations POST endpoint only. It does not change earlier modules.
6. Under Cloud and container assessment, declare the six synthetic configuration flags. Each finding maps to a fixed recommendation. This is manual posture review without cloud accounts, registry downloads or cluster access. The SOC queue shows retained snapshots, approval counts, resolved cases and total gaps across assessments. Refresh for new activity.
7. Open Subscription as owner. Select a plan and confirm the purchase, then select simulate success on the pending record. The sample Team and Enterprise plans cost KES 2,500 and 9,500 for 30 days. They enable the latest 100 or 1,000 incident revisions respectively for owner/admin timeline export. Cancellation is immediate. There is no recurring debit. Historical active records retain their original status after expiry. The effective plan controls entitlement.

## HTTP and trust boundaries

Use the existing bearer flow under /api/v1/organizations/{organization_id}/operations. GET lists the workspace and legal actions. GET /{record_id} lists immutable revisions. GET /exports/timeline returns the paid incident timeline. POST requires X-CS-Request header value 1 and the configured browser origin when supplied. Example bodies follow.

```json
{"action":"open","choice":"match:REPLACE_WITH_RETAINED_UUID","confirm":true}
{"action":"analyze","record_id":"REPLACE_WITH_CASE_UUID","version":1,"confirm":true}
```

Supply factor only for step-up. Use choice for assignment IDs and plan names. Read and write checks reuse intelligence:read and intelligence:evaluate. Auditors are read-only, viewers and machine principals have no access. Billing records are owner-only at the API layer. The database trusts the backend to set identity and enforce workflow decisions. RLS does not protect against arbitrary SQL from a compromised runtime. Organization locking serializes writers. Refresh on conflict. Limits are 500 records per tenant, 200 versions per record and 60 operations requests per actor per minute. Capacity exhaustion requires administrative planning. No automatic deletion or rollover is implemented.

## M-Pesa

Default mode is offline simulation. Only in an isolated development environment, CS_MPESA_SANDBOX=1 selects the fixed Safaricom sandbox with shortcode 174379 and test MSISDN 254708374149. Inject CS_MPESA_KEY, CS_MPESA_SECRET, CS_MPESA_PASSKEY and CS_MPESA_CALLBACK through a secret manager. Use a controlled HTTPS callback sink. The application ignores unsolicited callbacks. Check payment uses OAuth and a provider STK query, matching both checkout and merchant IDs. A failed transport does not grant access. Check with the sandbox before retrying an ambiguous timeout. No production URLs, real customer numbers, live settlement, refunds, webhook processing or automated reconciliation are implemented. Provider interaction was mocked only.

## Enterprise configuration

The optional compose.enterprise.yaml overlay requires Compose with !override support, CS_PUBLIC_HOST (DNS name only), CS_CERT and CS_KEY paths plus the normal database and auth secrets. Validate with sh scripts/check-enterprise.sh using fixtures. Inspect the merged configuration with docker compose -f compose.yaml -f compose.enterprise.yaml config --quiet. It exposes TLS 8443 only. The API runs read-only with dropped capabilities, registration off and a restricted-role health probe. Production disables all new lab writes. Provision identities separately. Keep migration credentials away from the API. BuildKit can mount an optional trusted CA bundle using --secret id=build_ca,src=/path/to/ca-bundle for local proxy environments.

This single-host configuration still needs site-specific certificate rotation, external secret storage, monitoring, high availability, backup scheduling, capacity testing and independent review. No production rollout was attempted.

## Verification record

The Phase 10 frontend baseline passed 48 tests. The backend baseline passed 237 with one database configuration check skipped. That check then passed separately after setting CS_TEST_DATABASE_URL. Phase checks ran in order against disposable PostgreSQL 16.

| Phase | Passing checkpoint |
|---|---|
| 11 | Incident conflict, tenant, role, assignment denial, history and frontend build |
| 12 | Three cumulative operations tests including redaction and second-person review |
| 13 | Four cumulative tests including approval, simulated isolation and rollback |
| 14 | Five cumulative tests including gap and attestation authorization |
| 15 | Compose isolation, restricted role probe and dump restore to a separate database |
| 16 | Synthetic nearest-neighbor ranking and case association |
| 17 | MFA activation, missing factor and replay denial |
| 18 | Posture rules, unexpected URL and invalid type rejection |
| 19 | SOC counts after resolution and auditor visibility |
| 20 | Two targeted subscription and mocked Daraja tests |

Final backend run passed 251 tests with no skips and one Starlette TestClient deprecation warning for httpx. The frontend passed 48 Vitest tests and TypeScript/Vite production compilation. The new interface has browser coverage in scripts/browser_smoke.py. Chromium passed the full script including case creation, analysis, scoring and posture assessment with desktop and mobile widths. Browser payment testing remains outstanding.

Ruff checks and formatting, pip check, Alembic metadata comparison, Phase 10 downgrade and re-upgrade, restricted runtime provisioning, both local image builds and nginx -t with a temporary test certificate passed. npm audit --omit=dev reported zero vulnerabilities. These checks do not constitute a penetration test or an independent audit.

To reproduce the full backend run, point CS_TEST_RUNTIME_DATABASE_URL and CS_TEST_DATABASE_URL at the dedicated restricted login and CS_TEST_OWNER_DATABASE_URL at its migration login, then run pytest -q in backend. Use npm ci, npm test and npm run build in frontend. With disposable local services on ports 5173 and 8000 and Playwright installed, run CS_BROWSER_TEST=1 CS_CHROMIUM_PATH=/usr/bin/chromium python scripts/browser_smoke.py from the project root. Do not use a shared or production database.
