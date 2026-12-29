# Synthetic detection trust boundary — Phase 7

## Processing model
Authenticated, permitted human → explicitly run evaluation → acquire existing
organization row lock (also used by ingestion, retention, rule management) →
read enabled current rule revisions and retained synthetic records from preceding
24 hours → correlate per asset and aligned UTC half-open window → deterministic
deduplication and quota check → atomic alert and evidence commit → alert review.

Rules are bounded to an allowlisted synthetic event type and/or its compatible
severity, a 5/15/60 minute window, count 1–20, priority low/medium/high, enabled
state and a short name. No expression evaluator, script, regex expansion, arbitrary
action, external traffic or automatic response. The rule grammar is a simple conjunction.
Tenant owners/admins configure, analysts may evaluate and triage, auditors read,
viewers cannot access. Machine identities have no detector rights. No production
evaluation (503). All alert types are synthetic, not actual security findings.

## Versioning and correlation
Each rule has a root and immutable numbered revisions. Expected current_version
prevents lost edits; a no-op preserves version. Rules may be disabled with a new
revision; no historical overwrite. 25 rules per org and 20 versions/rule (the 20th
is reserved for disabling; a rule reaching the 20th cannot be re-enabled). Alert
FK binds exact historical revision independently of subsequent edits. The current
revision may evaluate retained events recorded before it was created. This can
intentionally generate a new alert for a prior window under a different rule revision.

Window boundaries are UTC aligned and fixed (not sliding): an event at 12:05:00
belongs to 12:05–12:10, not 12:00–12:05, for a five-minute rule. All retained events
from the preceding 24 hours are eligible, including partial boundary buckets.
Different assets never share counts. Source records are already deduplicated by
Phase 6 ingestion. First threshold matches in receipt-time/ID order become evidence.
Each (tenant, rule, revision, asset, bucket start) has one alert forever, including
when acknowledged/resolved. Late additional events do not alter its initial count
or evidence. Prior alerts do not automatically resolve when their window ages out.

## Storage and integrity
Evaluation bounds: 25 enabled rules, at most 10,000 events, 50 new alerts/run and
1,000 retained alerts/org. Processing iterates per rule, limits candidates selected
to bounded oldest-first results; remaining matches reported, no silent deletion.
Six runs/min per org and 60/min per IP via separate committed throttle. Repeated runs
can process remaining pending windows while still in the horizon; full quota remains
explicit and there is no production alert archive/retention policy yet.

Alerts retain the observed count and threshold evidence snapshots (max 20). RLS
ensures snapshot source event exists with exact tenant/asset, type/severity/agent/time
and is within the alert's UTC window at insert. Composite FKs tie source provenance
to tenant asset and exact rule version. No FK to the source event row intentionally:
Phase 6 owner/admin retention still deletes eligible event rows. Evidence snapshot
survives, marked source purged when its ID no longer exists. This is synthetic-only
history, not a promise of full evidence retention or legal erasure policy.

Rule history and evidence cannot be changed or deleted by the runtime. Alert
state follows open → acknowledged → resolved, with optimistic version, user/time
and audit. No reopen, delete or automated action. Forced RLS covers all four tables;
authorization remains app-level, not protection against arbitrary SQL.

## Non-goals
No automatic alert generation on ingestion or background worker; on-demand evaluation
only. No actual attack observations, scanning, production multiworker scaling,
host inspection, machine commands, notification delivery, independent penetration
test or incident investigation tools. High priority is a lab rule's declared
priority, not evidence of a compromise. Rules/alerts and current asset labels
are tenant scoped; asset label may change, asset ID remains fixed.
