# Hauzral CyberShield

A hybrid defensive cybersecurity platform under **Hauzral Technologies**.

**Version 0.23.0 · Phase 23 integration checks. See [verification, checklist and limitations](docs/PHASE23.md).** FastAPI, React/TypeScript, PostgreSQL 16,
and Alembic. This development build has working account registration, sign-in,
organization creation, invitations, roles, rotating sessions, TOTP MFA and recovery codes.
Phase 3 adds measured organization identity posture, time-filtered audit activity, persisted
organization settings, private member preferences and dark/light/system themes.
Phase 4 adds declared asset inventory, filtered and paginated asset management, documented
revision-bound authorization records, expiry, revocation, archive and measured inventory totals.
Phase 5 adds consent-bound, one-time endpoint enrollment, revocable machine credentials,
authenticated heartbeats and a measured endpoint management console. The foreground lab client
is loopback-only; it sends minimal self-reported metadata and heartbeat sequences. No discovery,
remote execution, real security event collection, live vulnerability assessment or AI analysis is enabled.
Phase 6 adds authenticated synthetic test-event batches, strict schema and server-derived
severity/time, per-agent deduplication, tenant-scoped storage and event explorer,
transactional storage quotas and authorized retention cleanup.
Phase 7 adds immutable rule revisions, on-demand bounded correlation of synthetic
records, deduplicated lab alerts, immutable threshold evidence and auditable
acknowledgement/resolution. No real threat detection or automated response.
Phase 8 adds separately scoped network source credentials, authorized test/development
asset binding, normalized synthetic fixture batches, idempotency, quotas, retention,
transport distribution and a responsive network dashboard. No live network integration.
Phase 9 adds scoped synthetic assessments, server-assigned severity and deadlines, immutable
remediation revisions, filtering, storage limits and a responsive vulnerability dashboard.
No live discovery, scanning, CVSS calculation or automatic remediation.
Phase 10 adds a fixed invented threat-indicator catalog, immutable provenance revisions,
expiration, manual matching of authorized retained endpoint/network fixtures and a dedicated
intelligence dashboard. No live threat feeds, IOC lookup or automated response.

Do not deploy publicly or process real customer data yet. No default account is created.

## Quick start (Docker Compose, local only)

Install Docker Engine and Compose v2. Copy the root `.env.example` to `.env`.
Generate **two different** random passwords, for example by running `openssl rand -hex 24`
twice. Generate and retain a Fernet-compatible key using Python's standard library:

```bash
python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

Set these entries in the private root `.env`, replacing every placeholder:

```dotenv
POSTGRES_PASSWORD=YOUR_OWNER_HEX_PASSWORD
CS_MIGRATION_DATABASE_URL=postgresql+psycopg://cybershield:YOUR_OWNER_HEX_PASSWORD@db:5432/cybershield
CS_DATABASE_URL=postgresql+psycopg://cybershield_app:YOUR_RUNTIME_HEX_PASSWORD@db:5432/cybershield
CS_AUTH_KEY=YOUR_GENERATED_FERNET_KEY
```

The migration URL is for schema ownership and provisioning only. The API receives only the
restricted runtime login. The first Compose startup migrates the database and provisions this login.

```bash
docker compose up --build
```

Open http://127.0.0.1:5173 and choose **Create an account**. API docs: http://127.0.0.1:8000/docs.
The two published ports bind to loopback; PostgreSQL stays on the private Compose network.
Stop with `docker compose down` (keeps data). Do not delete volumes to upgrade.

**Upgrading Phase 1:** retain its DB volume and original owner password. Backup first.
Add the separate runtime credentials and permanent auth key, then run the Compose migration
job and restart. Do not reuse the owner account as the runtime login.

**Upgrading Phase 2:** keep the existing database, runtime credentials and Fernet key. Back up
first; stop the old API, upgrade Alembic to head, and rerun
`python -m scripts.provision_runtime` with the migration owner DSN before starting the new API.
The Compose migration job performs both operations. Do not delete the old volume.
Downgrading below Phase 3 drops settings and preferences; export/backup before rollback.

**Upgrading Phase 3:** retain the existing database, runtime credentials, original Fernet key
and private .env. Back up first, stop the old API, run `alembic upgrade head`
(revision `0004_asset_inventory`) and rerun `python -m scripts.provision_runtime` with the
migration owner DSN. The Compose migration job performs both; do not delete volumes.
Downgrading Phase 4 destroys inventory and approval history. Do not downgrade without backup.

**Upgrading Phase 4:** back up the database, stop the previous API, retain your private .env,
original Fernet key and both database credentials. Run `alembic upgrade head` (revision
`0005_endpoint_agents`) and rerun `python -m scripts.provision_runtime` with the migration owner
DSN. The Compose migration job runs both. Keep the existing volume. Downgrade to Phase 4
destroys enrollment and agent history; back up and revoke/reset test agents first.

**Upgrading Phase 5:** back up first, stop the old API, keep the original database,
private .env, Fernet key and both database credentials. Apply `alembic upgrade head`
(revision `0006_security_events`) and rerun `python -m scripts.provision_runtime`
with the migration owner DSN before starting the API. Compose performs both operations.
Downgrade to Phase 5 deletes event and usage history; do not downgrade without backup.

**Upgrading Phase 6:** back up your development database and stop the previous API.
Keep the existing volume, private .env, original Fernet key and owner/runtime logins.
Apply `alembic upgrade head` (revision `0007_detection_alerts`) and rerun
`python -m scripts.provision_runtime` using the migration-owner configuration.
Compose performs both. Downgrade to Phase 6 drops all detection and alert history.

**Upgrading Phase 7:** back up the development database and stop the old API. Keep
the existing volume, private .env, original Fernet key and owner/runtime credentials.
Apply `alembic upgrade head` (revision `0008_network_telemetry`) and rerun
`python -m scripts.provision_runtime` with the migration-owner configuration.
Compose performs both. Downgrade drops Phase 8 source, event and quota history.

**Upgrading Phase 8:** back up the development DB, stop the old API and retain its
volume, private .env, Fernet key and owner/runtime credentials. Apply
`alembic upgrade head` (revision `0009_vulnerability_management`) and rerun
`python -m scripts.provision_runtime` with migration-owner configuration.
Compose performs both. Downgrade to Phase 8 destroys the new assessment,
finding and remediation history; it does not remove earlier modules.

**Upgrading Phase 9:** back up the development database and stop the previous API.
Keep the existing volume, private .env, original Fernet key and credentials.
Apply `alembic upgrade head` (revision `0012_hardening`) and rerun
`python -m scripts.provision_runtime` with migration-owner configuration.
Compose performs both. Downgrading to Phase 10 removes the operations journal. Back up first.

**Upgrading from Phase 20:** Follow [the current migration instructions](docs/PHASE21.md). The original Phase 20 notes are historical.

## Native development (verified in this workspace)

Requirements: Python 3.12, Node.js 22.12+ or 24 LTS, npm and a dedicated PostgreSQL 16 database.
Create a local dedicated database with a database owner capable of running migrations and
creating a restricted login. Never use a customer database for development.

```bash
cd backend
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env
```

Edit `backend/.env` to include the **runtime** DSN and a persistent generated Fernet key.
Set the distinct migration owner DSN temporarily in your shell, run the migration and
provisioning, then remove it before starting the API:

```bash
export CS_MIGRATION_DATABASE_URL='postgresql+psycopg://OWNER:OWNER_PASSWORD@127.0.0.1:5432/cybershield'
# Set your own real locally provisioned values; the runtime DSN belongs in backend/.env.
alembic upgrade head
python -m scripts.provision_runtime
unset CS_MIGRATION_DATABASE_URL
uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

In another terminal from the repository root:

```bash
cd frontend
npm ci
npm run dev
```

Open http://127.0.0.1:5173. Create an account with a password of at least 12 characters.
Create an organization during registration or later on Identity & access.
Invite another account via a private token; there is no email delivery. Configure MFA
from Account security, enter the current authenticator code, and save the eight recovery codes.
Open Overview, Audit activity or Platform settings. Default organization settings are UTC and
seven calendar days; choose Africa/Nairobi and 30 days if desired. Notification choices are
persisted but no delivery service is connected. Unconnected security telemetry is shown as
unknown, not zero. The registered asset count is now measured; viewers see restricted.

Open Assets & endpoints. Register a named device/service and a team reference; hostname
and IP are optional declared addresses. Select an asset to edit, archive or record a
specific authorization. An owner/admin must attest that documented permission exists,
enter an internal evidence reference and choose a scope and expiry. This is a record, not
independent verification. An asset edit invalidates existing approval records. Archive
is irreversible in this phase; authorization history is retained. Asset inventory does not
contact or scan any target.

### Enroll an authorized local lab endpoint

1. Register a local lab asset with a declared hostname or IP and create a current
   `endpoint_telemetry` approval for its current revision.
2. As owner/admin, open Endpoint agents, select the eligible approval, confirm consent
   and issue a one-time enrollment token. Copy it privately before closing the dialog.
3. With the API running on 127.0.0.1:8000, run from the root:

   ```bash
   python agent/agent.py --once
   ```

   Type YES and paste the token at the hidden prompt. Omit --once for foreground
   heartbeats every 30 seconds. Do not put tokens into command arguments or logs.
4. Refresh Endpoint agents. Online means an accepted heartbeat in the preceding
   120 seconds, not a healthy or secured endpoint. The dashboard reflects the same count.
5. Revoke the credential after use. The client keeps its credential only in memory;
   restarting requires revocation and fresh enrollment. An expired, revoked, archived
   or edited approval/asset disables further heartbeats and event ingestion.

The client accepts literal loopback HTTP addresses only. Enrollment issuance and machine
protocol are disabled in production configuration. See agent/README.md and
docs/architecture/endpoints.md.

### Test the security event pipeline

For a fresh authorized lab enrollment, run the agent with an explicit synthetic demonstration:

```bash
python agent/agent.py --once --synthetic-events
```

Confirm consent and enter the hidden enrollment token. The agent sends one heartbeat and
exactly two invented events (a passed authentication test and a failed integrity test).
Open Security events/Refresh; the measured total and severity counts should increase.
Filter by asset name, type, time and severity; expand Event provenance for IDs.
Revoke the lab credential when finished. These are demonstrations, not observations of
real activity or threats. Without the flag, the client does not submit events.

The event store has a 10,000-record cap per organization. An owner/admin can explicitly
purge only records received at least 30 days ago whose originating credential has expired.
Cleanup is manual, permanent, and audited. There is no automatic deletion, live detection,
production ingestion, or arbitrary log upload. See docs/architecture/events.md.

### Test synthetic threat detection

1. Run the Phase 6 synthetic demonstration with a fresh authorized enrollment; verify
   the event explorer has the integrity test failure.
2. Open **Threat detection → Rules → New rule**. Enter a name, choose
   Integrity test failed (or Warning events), minimum 1, a 15-minute window, and a
   lab alert priority. Enable and save.
3. Click **Run evaluation**. The engine processes retained synthetic events in the
   preceding 24 hours, grouped by individual asset and fixed UTC time window. A
   successful match creates one unique alert for the rule revision, asset and window.
   Run again: identical matches are reported as already recorded.
4. Open the alert and inspect threshold evidence. Acknowledge it, then resolve it.
   The state changes and rule revisions are audited. The Overview count reflects
   unresolved lab alerts, not actual security incidents.
5. Edit a rule to create an immutable new revision or disable it; inspect History.
   Current enabled revisions may re-evaluate already retained events. Existing
   alert histories and snapshots remain unchanged.

Evaluation is manual (no ingestion trigger, scheduler or automated response) and
restricted to the local lab. Limits: 25 rules/organization, 20 revisions/rule
(final revision reserved for disabling), 1,000 retained alerts/organization and
50 new alerts/run. At full capacity, new results are explicitly reported as pending;
no alert is silently deleted. Source-event retention may purge original rows; minimal
synthetic evidence snapshots intentionally survive, marked Source purged.
See docs/architecture/detections.md.

### Test authorized synthetic network telemetry

1. In **Assets & endpoints**, register a test/development asset with a declared
   single hostname or IP, then record documented **Passive network monitoring**
   permission on that exact revision. This is an authorization record, not verification
   of target ownership or permission to capture traffic.
2. Open **Network security → Register network source**, choose the approval, enter a
   source name and explicitly confirm consent for synthetic fixture ingestion.
3. Copy the source credential (shown once; valid at most seven days). Run the local
   client from the project root:
   ```bash
   python network_lab/fixture.py
   ```
   Type YES and paste the credential privately into the hidden prompt. The script
   sends three invented fixture records, then repeats the same IDs. No traffic
   capture, actual network measurement or remote actions.
4. Click Refresh. Expect one ready source, three retained fixture records, three
   in the last day and one synthetic policy-warning record; TCP, UDP and ICMP each
   have one record. Transport filtering and source provenance are available.
5. Revoke the source when done. Existing records remain visible. Owner/admin can
   purge only rows aged at least 30 days whose source credential expired.

Network records are separate from Phase 6 endpoint events and Phase 7 alert rules.
Production issuance/ingestion is disabled. See docs/architecture/network.md.

## Phase 9 demonstration (authorized synthetic lab only)

1. Register a test/development asset with a declared single hostname or IP in
   **Assets & endpoints**. Record a current `vulnerability_assessment`
   authorization for its exact revision, purpose and evidence reference.
2. Open **Vulnerabilities → Record lab assessment**. Choose the eligible asset,
   select one or more invented categories and confirm documented consent.
   The API creates one assessment per approval with fixed severity and target dates.
3. Review severity distribution, status counts, exact approval provenance and
   the finding explorer. Select a finding, then use **Start remediation → Record
   remediation → Close finding**, entering a short fictional workflow note each time.
   Analysts can start/record; only owner/admin can close.
4. Closed is terminal laboratory review, not proof that a real vulnerability was
   fixed. Existing records remain reviewable when consent expires or is withdrawn.
   Cleanup requires all findings closed for at least 90 elapsed days and expired
   approval; an owner/admin must explicitly confirm permanent assessment cleanup.

Only local test/development recording and transitions are enabled. No scanning,
actual vulnerability identification, exploit verification or remote modification
is implemented. See `docs/architecture/vulnerabilities.md`.

## Phase 10 demonstration (authorized synthetic intelligence only)

1. Register a test/development asset with a declared target. Record exact current
   endpoint telemetry and/or passive network monitoring authorization.
2. Use the documented local endpoint/network fixture workflow to submit invented
   records. Keep the exact source credentials and approvals current for matching.
3. Open **Threat intelligence → Indicator catalog**, configure an invented category,
   select lab catalog or manual lab review, enter a fictional reference such as
   LAB-REVIEW-01, choose 1, 7, 14 or 30 days, and explicitly confirm.
4. Confirm and run synthetic matching. Review result counts, then filter by
   indicator, source family, severity or reference, and inspect evidence.
   Rerunning unchanged inputs creates no duplicate matches.
5. Publish a new revision to renew or disable an indicator. Expired, disabled
   and superseded revisions do not create matches; existing evidence keeps the
   original provenance and marks when its source record is no longer retained.

The engine considers the preceding 24 hours of retained authenticated fixtures
only, with active source credentials and exact current scope. Six fixed catalog
kinds, ten revisions per kind (last reserved for disabling), 100 new matches
per run and 1000 retained matches per organization. No automatic evidence eviction.
See docs/architecture/intelligence.md. No real indicators or external feeds.

Do not lose or casually rotate the encryption key. The development build does not include
an automated MFA key-rotation or lost-key recovery workflow. Password reset, verified email,
and public customer registration safeguards are pending.

## Verification

Run `./scripts/verify.sh` after installing dependencies. Unit tests run without PostgreSQL;
integration tests require a migrated, **dedicated disposable** PostgreSQL test database with
the provisioned restricted role. Set `CS_TEST_DATABASE_URL` to the test owner DSN,
`CS_TEST_OWNER_DATABASE_URL` to the same test owner DSN and
`CS_TEST_RUNTIME_DATABASE_URL` to the test runtime DSN. They must never point to customer data.

Optional browser suite: with a disposable local DB and both native servers running,
install Playwright in a separate test environment, run `playwright install chromium`,
then `CS_BROWSER_TEST=1 python scripts/browser_smoke.py`.
An existing compatible browser executable may be specified with `CS_CHROMIUM_PATH`.

See `docs/development/validation-phase10.md` for exact execution results and limitations.

## Structure and next step
- `backend/`: settings, identity, Command Center, asset, endpoint, security event, detection, network, vulnerability and intelligence APIs, RBAC, RLS, models, migrations and tests.
- `frontend/`: authenticated dashboard, identity, audit, settings, asset, endpoint, event, detection, network, vulnerability and intelligence screens and typed APIs.
- `network_lab/`: interactive synthetic network fixture client.
- `agent/`: interactive local lab agent; `desktop/`: future desktop wrapper.
- `docs/`, `security/`: architecture, data model, endpoints, threat model and validation.
- `infrastructure/`, `.github/workflows/`: local containers, proxy and CI.

For Phases 11–20 see [the operations guide](docs/PHASE20.md). Earlier prompts and roadmaps are historical.
