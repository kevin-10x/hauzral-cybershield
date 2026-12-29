# Phase 10 · Defensive synthetic intelligence

## Current scope
No live indicators of compromise, feed ingestion, DNS lookup, probing,
download, real threat lookup or response automation. Sources are fixed
synthetic records from Phase 6 and Phase 8. A match is an exact classification
fixture, not evidence of a real attack.

Human browser session → role and organization lock → current indicator
revision/expiry → exact retained event and current source approval query →
bounded immutable match insertion with composite FKs/forced RLS →
audit receipt → measured dashboard.

## Catalog
| Invented kind | Source family | Exact event type | Source severity |
|---|---|---|---|
| lab_auth_review | endpoint | authentication_test_failed | warning |
| lab_integrity_review | endpoint | integrity_test_failed | warning |
| lab_endpoint_policy_review | endpoint | policy_test_failed | warning |
| lab_network_policy_review | network | policy_test_failed | warning |
| lab_dns_review | network | dns_sample | info |
| lab_tls_review | network | tls_sample | info |

One current revision per kind/organization; historical revisions immutable.
Source is lab_catalog or lab_review; reference is a constrained invented LAB-
prefix token, not a URL or real IOC. Database records author/time, expiry is
derived from 1,7,14,30 elapsed days. Revision expected_version equivalent
is expected_revision (0 for first), strictly sequential; cap 10, last disabled.
Current statuses active, expired, disabled; older revisions superseded.

Matching is explicitly requested by a human (not scheduled). Includes exact
source family/type/severity and receipt timestamps inside the last 24 hours.
The original agent or network source must have a current credential and
live exact authorization bound to a registered test/development asset and
revision/target. Invalid, expired/revoked or superseded approval/credential
and production assets excluded. No external traffic. Indicator may match
previously retained authorized lab events received before publication within
this retrospective window. No asset discovery or active testing. Matches
deduplicated across revisions per kind/event; snapshot uses exact original
indicator revision and approval, and retained status is computed on read.
Historical matches preserved after source event deletion. No live alert
creation or mutation of the earlier pipeline.

## Access and limits
Owner/admin publish; analyst may evaluate; auditor read; viewer and machine
contexts denied. Publication/evaluation disabled in production. Strict
schemas, explicit human confirmation, existing browser Origin/CSRF/body
controls, throttles (12 publishing requests/min/org, 6 matching runs/min/org,
60/min/IP per operation), serialized organization lock. RLS checks new rows
against current revisions and exact source provenance. No runtime update or
delete of intelligence history. RLS is scoped-query defense in depth,
not arbitrary-SQL defense. At most 60 revisions (6*10), 1000 matches and
100 new matches per run. Counts are deterministic by catalog key then receipt
time/ID. Display eligible/existing/created/remaining counts and capacity
status on each run. No automatic eviction or purge endpoint in Phase 10;
operator must not process sensitive data. Production retention policy and
independent security review pending.

See data-model.md and ../api/endpoints.md.
