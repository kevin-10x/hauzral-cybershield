# Phase 2 identity architecture

## Identity tables
- users: UUID, normalized unique email, full name, Argon2id hash, active flag,
  encrypted current/pending MFA secret, pending expiry, last accepted counter, created timestamp.
- organizations: UUID, name, unique slug, created timestamp.
- roles/permissions/role_permissions: migration-owned catalog, read-only to runtime.
- memberships: composite (organization_id, user_id) primary key, role_name FK, timestamp.
- auth_sessions: UUID, user_id, family_id, unique SHA-256 access/refresh hashes,
  access/refresh/absolute expiry, rotated/revoked timestamps.
- recovery_codes: UUID, user ID, unique per-user hash, consumed timestamp.
- invitations: UUID, organization, intended email, role, hashed random token, inviter,
  expiry, accepted/revoked timestamps.
- auth_throttles: keyed identity/IP hash, fixed window, atomic count, indexed window.
- identity_audit_events: UUID, actor, optional organization, action, optional subject,
  timestamp. Phase 2 runtime role could INSERT only. Phase 3 adds scoped SELECT and forced RLS;
  only tenant events can be read, with the audit:read application permission.

## Permission catalog
Owner/admin can read/update the organization, list/invite/manage members. Only owners
can assign or manage admins, and owner membership cannot be removed or reassigned.
Auditor can read organization and member directory; analyst/viewer can read organization
only in Phase 2. Phase 3 adds the role catalog below. A newly registered
user can create an independent organization as owner, or accept a token addressed to
their account. No default administrator or platform-wide superuser.

## Threat boundaries
- Restricted runtime role is separate from migration role. Forced RLS policies on
  organizations, memberships and invitations allow self-discovery when no tenant is
  selected; scoped queries see only the transaction's tenant. Context is set from the
  verified identity and membership or validated invitation. No tenant ID from a client
  is used without authorization. PostgreSQL documentation explains privileged bypass:
  https://www.postgresql.org/docs/16/ddl-rowsecurity.html
- RLS fences accidental unscoped queries; the application must still enforce membership,
  privileges and trusted context. It does not secure arbitrary SQL execution.
- 15-minute opaque access credentials held in memory, 7-day rolling refresh lifetime capped
  at 30 days per family. Rotated refresh credentials are retained to detect reuse;
  previous access credentials may remain valid until their short expiry unless revoked.
  Logout and replay revoke the family. Browser Web Locks serialize refresh in supported
  browsers; concurrent refreshes without Web Locks may force reauthentication.
- Passwords are hashed with Argon2id. Login attempt counters are committed independently
  in a dedicated database pool and use keyed hashes; IP and account fixed-window limits.
- TOTP secrets encrypted using configured Fernet key; replay checked while locking user.
  Eight one-time recovery codes are stored as hashes. Factor changes revoke other
  session families. No automated secret rotation/recovery procedure yet.
- SameSite=Strict HttpOnly cookie, Secure in production mode, custom mutation header and
  origin allowlist; API and frontend are designed for a single origin.
- Invitation tokens expire after 48h, are bound to the target account email and validated
  against the inviter's current role. They are displayed once; out-of-band sharing only.
- Email ownership is not verified in this development release. Before public signups,
  add email verification and recovery policies; choose MFA enforcement based on market.


## Phase 3 permission matrix

| Permission | Owner | Admin | Analyst | Auditor | Viewer |
|---|---|---|---|---|---|
| dashboard:read | Yes | Yes | Yes | Yes | Yes |
| posture:read | Yes | Yes | Yes | Yes | No |
| audit:read | Yes | Yes | No | Yes | No |
| settings:read | Yes | Yes | Yes | Yes | Yes |
| settings:manage | Yes | Yes | No | No | No |
| Own member preferences (read/write) | Yes | Yes | Yes | Yes | Yes |

Shared configuration writes record an organization audit action. Private preference
values are not copied into organization audit events. A former membership's preferences
are removed by the composite membership foreign key. The dashboard uses active accounts
for MFA percentages; this is an identity control measure, not a universal security score.

## Phase 4 inventory permission matrix

| Permission | Owner | Admin | Analyst | Auditor | Viewer |
|---|---|---|---|---|---|
| inventory:read | Yes | Yes | Yes | Yes | No |
| inventory:manage | Yes | Yes | No | No | No |
| authorizations:manage | Yes | Yes | No | No | No |

Inventory readers may see the declared asset metadata and approval reference/purpose.
Viewers see only a restricted asset metric. Mutation payloads cannot specify organization
or approver IDs; the API derives them from membership and session. No independent approval
or ownership verification is implemented: an owner/admin is attesting to existing
documentary permission. Do not enter sensitive evidence or personal contact information.

## Phase 5 endpoint permission matrix

| Permission | Owner | Admin | Analyst | Auditor | Viewer |
|---|---|---|---|---|---|
| endpoints:read | Yes | Yes | Yes | Yes | No |
| endpoints:manage | Yes | Yes | No | No | No |

Machine identities are distinct from user sessions. They can only enroll by a one-time
token or send a heartbeat under the corresponding revocable credential. Neither role
permissions nor user account privileges are inherited by agents.

## Phase 6 event permissions

| Permission | Owner | Admin | Analyst | Auditor | Viewer |
|---|---|---|---|---|---|
| events:read | Yes | Yes | Yes | Yes | No |
| events:retain | Yes | Yes | No | No | No |

An agent has no human roles. The machine endpoint validates the exact live
enrollment credential, tenant and authorization on each batch; it cannot call
the event explorer or purge.

## Phase 7 detection roles

| Permission | Owner | Admin | Analyst | Auditor | Viewer |
|---|---|---|---|---|---|
| detections:read | Yes | Yes | Yes | Yes | No |
| detections:manage | Yes | Yes | No | No | No |
| detections:evaluate | Yes | Yes | Yes | No | No |
| alerts:triage | Yes | Yes | Yes | No | No |

All evaluation and triage are human operations only, with role and organization
verified again after acquiring the organization lock. Agents have no access.

## Phase 8 network roles

- network:read: owner, admin, analyst, auditor (summary, sources and events).
- network:manage: owner/admin only (eligible scope, issue and revoke).
- network:retain: owner/admin only (explicit eligible retention cleanup).
- Viewer: denied; Overview displays restricted null network count.
- Machine: separate Network csn_ credential, no human session or endpoint agent
  rights. Tenant/asset derived from matching digest and exact approval; live
  validity rechecked under organization row lock. 19 forced-RLS tables total.

## Phase 9 vulnerability roles

- vulnerabilities:read: owner, admin, analyst, auditor.
- vulnerabilities:manage: owner/admin only; select eligible approval, record
  synthetic assessments and close remediated findings.
- vulnerabilities:remediate: owner, admin, analyst; start and record remediation.
- vulnerabilities:retain: owner/admin; explicit eligible whole-assessment purge.
- Viewer and all machine contexts: no access, restricted Overview count.
- 22 forced-RLS tables after migration; mutations recheck permission under org lock.

## Phase 10 intelligence roles

- intelligence:read: owner, admin, analyst, auditor (catalog, indicators,
  history, summary and match evidence).
- intelligence:manage: owner/admin (append a synthetic indicator revision).
- intelligence:evaluate: owner/admin/analyst (manual bounded matching).
- Viewer and machine credentials: no access, restricted overview count.
- 24 forced RLS tables total; new writes recheck role under organization lock.
