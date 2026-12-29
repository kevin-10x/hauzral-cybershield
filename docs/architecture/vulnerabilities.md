# Phase 9 · Authorized synthetic vulnerability management

## Boundary and workflow
The local Command Center records invented control-review findings only.
There are no scanners, exploit checks, remote commands, background jobs, CVE
feeds, live asset interrogation, or automatic remediation. Authorization must
be documented and attested by the operator; it is not independently verified.

Browser session → organization RBAC/CSRF checks → exact asset and current
approval validation → org transaction lock → scoped PostgreSQL RLS write →
audit event → dashboard aggregates. Only a registered test/development asset
with a single declared target, a non-revoked unexpired approval whose start
time has arrived, exact scope `vulnerability_assessment`, current revision
and target snapshot is eligible. An identical fixture set on the same valid
approval returns the existing assessment; a changed set conflicts. Previously
used approvals are excluded from the eligible selector.

### Severity and remediation targets
These categories are deliberately fictional planning examples (not CVSS or
discovery results):

| Fixture | Assigned severity | Target from server receipt |
|---|---|---:|
| Backup recovery validation | Critical | 7 days |
| Component update review | High | 14 days |
| Multifactor authentication review | High | 14 days |
| Audit logging review | Medium | 30 days |
| Configuration baseline review | Medium | 30 days |
| Asset documentation review | Low | 90 days |

Finding state is the current revision: 1 open → 2 in progress → 3 remediated
→ 4 closed. Every transition requires the expected version and a 3–250
character plain-text lab note. No skipping, editing history or reopening.
Past-target unclosed findings are overdue. Remediated remains unclosed until
review. Closure is an administrative fixture review, not actual verification.
Approval changes affect new assessment creation and show as inactive in
historical data; tracking existing findings does not authorize retesting.

### Permissions
| Operation | Owner/admin | Analyst | Auditor | Viewer/agent |
|---|---|---|---|---|
| Read, list, filter, review | Yes | Yes | Yes | No |
| Record assessment | Yes | No | No | No |
| Start/record remediation | Yes | Yes | No | No |
| Close | Yes | No | No | No |
| Confirm retention | Yes | No | No | No |

Recording and transitions disabled in production. Organization lock protects
concurrent approvals, quota decisions, creation and transitions. Forced human-
only RLS, composite tenant/approval links, strict validation, immutable history,
narrow runtime grants and revision FK give layered protection. Throttle recording
at 12/min/org and 60/min/IP; existing request size ceiling 64 KiB applies.
Bound retained rows: 250 assessments / 1000 findings per organization. No
silent eviction. Confirmed retention removes whole eligible assessments only
when every finding has been closed at least 90 elapsed days and the exact
authorization expired. Deletion counts are audited; historical findings and
notes are dropped with the assessment. No retention policy or compliance
guarantee for real customer data.

See data-model.md and ../api/endpoints.md. Independent security review,
load testing, production infrastructure and approved future integrations remain
necessary. No production/customer deployment.
