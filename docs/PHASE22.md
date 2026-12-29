# Phase 22 · Release and payment controls

Use the [Phase 21 checklist](PHASE21.md) for the existing lab features and upgrade steps. Database head remains 0012_hardening. The desktop client remains compatible at 0.21.0. API and web are 0.22.0. No live payment, sensor, endpoint command or deployment path is enabled.

## Reconciliation

The owner sees outstanding checkout references, gateway, last update and status under SOC Command Center → Subscription. Select Show billing queue for the corresponding records. A pending Daraja sandbox push must be reconciled through Check payment. Cancelling a local row cannot stop a provider push. If the provider cannot confirm a result, keep the record unresolved and consult the sandbox operator. Never issue a duplicate push. The existing reference-confirmation procedure still applies to uncertain dispatches.

Moving between simulation and sandbox does not move entitlements. In the issuing mode, cancel an active test plan before switching. Only simulation can simulate a successful payment. Both the dashboard and timeline export require the current gateway, an active term and the matching plan price. Production never grants access from a test payment. Paid production access remains blocked pending a real settlement integration and independent validation.

## Independent release review

Use the backend Python environment, including cryptography. The previous two-argument readiness command still prints a diagnostic report. Unsigned evidence now returns hold even when all operational thresholds pass. See the Phase 21 guide for required attestations and thresholds.

1. Collect the request log and evidence file from trusted sources. Verify the full release commit independently. Keep both files unchanged through review.
2. Have security and operations independently check the evidence, generate the same manifest and sign it using distinct Ed25519 keys. Keep private keys outside this repository and the CI runner. For example, with OpenSSL 3, each reviewer runs the following using their own role and key.

       python scripts/readiness.py requests.jsonl evidence.json --commit "$COMMIT" --print-manifest > review.txt
       openssl pkeyutl -sign -rawin -inkey "$PRIVATE_KEY" -in review.txt -out "$ROLE.sig"

3. The verifier supplies an independently maintained, read-only trust directory containing security.pem and operations.pem in public-key PEM format. Do not use public keys supplied in the release package. Save detached binary signatures as security.sig and operations.sig in the signatures directory.

       python scripts/readiness.py requests.jsonl evidence.json --commit "$COMMIT" --trust-dir "$TRUST" --signatures "$SIGNATURES"

The manifest binds the lowercase 40-character Git commit and exact SHA-256 digests of both files. Reformatting either file requires fresh signatures. Exit 0 means manual sign-off is still required. Exit 1 means hold. Invalid files or arguments can exit 2. The checker verifies the two release reviewers against the supplied trust anchors. It cannot prove individual claims, key custody, customer consent or the origin of telemetry. No production approvals were created.

## Repeatable checks

Run pytest -q in backend with the dedicated PostgreSQL test variables described in PHASE20.md. Run pytest -q scripts/test_readiness.py and sh scripts/check-enterprise.sh from the root. Run npm ci, npm test, npm run build and npm audit in frontend. The Chromium walkthrough in scripts/browser_smoke.py also checks the owner queue. Run cargo test --locked and cargo build --locked in desktop.

The images job runs bash scripts/check-images.sh. It builds local images, checks the restricted Python runtime, imports the API, reads the migration head, verifies nginx can read static assets and tests TLS configuration using a disposable certificate. Runtime probes disable networking. No registry publication, service rollout or public port is involved.
