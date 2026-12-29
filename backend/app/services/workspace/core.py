from datetime import UTC, datetime, time, timedelta
from uuid import UUID
from zoneinfo import ZoneInfo

from sqlalchemy import Date, and_, cast, func, select, text
from sqlalchemy.orm import Session

from app.core.auth_errors import AuthError
from app.core.security import audit, now
from app.models import (
    IdentityAudit,
    Invitation,
    MemberPreferences,
    Membership,
    OrganizationSettings,
    User,
)
from app.schemas.workspace import (
    ActivityEvent,
    ActivityPoint,
    AuditPage,
    IdentityActivity,
    IdentityPosture,
    MemberPreferencesInput,
    MemberPreferencesOutput,
    OrganizationSettingsInput,
    OrganizationSettingsOutput,
)

PRIVILEGED = ("owner", "admin")


def organization_settings(db: Session, org_id: UUID) -> OrganizationSettingsOutput:
    row = db.get(OrganizationSettings, org_id)
    return OrganizationSettingsOutput(
        organization_id=org_id,
        timezone=row.timezone if row else "UTC",
        dashboard_window_days=row.dashboard_window_days if row else 7,
        version=row.version if row else 0,
        updated_at=row.updated_at if row else None,
    )


def member_preferences(db: Session, org_id: UUID, user_id: UUID) -> MemberPreferencesOutput:
    row = db.get(MemberPreferences, (org_id, user_id))
    return MemberPreferencesOutput(
        organization_id=org_id,
        user_id=user_id,
        theme=row.theme if row else "dark",
        in_app_notifications=row.in_app_notifications if row else True,
        email_digest=row.email_digest if row else False,
        version=row.version if row else 0,
        updated_at=row.updated_at if row else None,
    )


def verify_version(row, expected: int) -> None:
    # Version 0 denotes a read-only default before the first saved record.
    if (row.version if row else 0) != expected:
        raise AuthError(409, "settings_conflict", "Settings changed. Reload and try again.")


def update_settings(
    db: Session, org_id: UUID, user_id: UUID, payload: OrganizationSettingsInput
) -> OrganizationSettingsOutput:
    # Caller holds an organization row lock and has checked settings:manage.
    if not db.scalar(
        text("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name=:tz)"),
        {"tz": payload.timezone},
    ):
        raise AuthError(422, "invalid_timezone", "Time zone is not supported by this database.")
    row = db.get(OrganizationSettings, org_id)
    verify_version(row, payload.expected_version)
    if row is None:
        row = OrganizationSettings(organization_id=org_id, version=1)
        db.add(row)
    else:
        row.version += 1
    row.timezone = payload.timezone
    row.dashboard_window_days = payload.dashboard_window_days
    row.updated_at = now()
    db.flush()
    audit(db, "settings.organization_updated", user_id, org_id)
    return organization_settings(db, org_id)


def update_preferences(
    db: Session, org_id: UUID, user_id: UUID, payload: MemberPreferencesInput
) -> MemberPreferencesOutput:
    # RLS and the composite membership FK require the caller's own membership.
    row = db.get(MemberPreferences, (org_id, user_id))
    verify_version(row, payload.expected_version)
    if row is None:
        row = MemberPreferences(organization_id=org_id, user_id=user_id, version=1)
        db.add(row)
    else:
        row.version += 1
    row.theme = payload.theme
    row.in_app_notifications = payload.in_app_notifications
    row.email_digest = payload.email_digest
    row.updated_at = now()
    db.flush()
    # Preference values remain private; do not copy them to organization audit events.
    return member_preferences(db, org_id, user_id)


def identity_posture(db: Session, org_id: UUID, as_of: datetime) -> IdentityPosture:
    active = User.active.is_(True)
    has_mfa = User.mfa_secret.is_not(None)
    privileged = Membership.role_name.in_(PRIVILEGED)
    total, enabled, mfa, privileged_count, privileged_unprotected = db.execute(
        select(
            func.count(),
            func.count().filter(active),
            func.count().filter(and_(active, has_mfa)),
            func.count().filter(and_(active, privileged)),
            func.count().filter(and_(active, privileged, ~has_mfa)),
        )
        .select_from(Membership)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == org_id)
    ).one()
    pending = db.scalar(
        select(func.count())
        .select_from(Invitation)
        .where(
            Invitation.organization_id == org_id,
            Invitation.expires_at > as_of,
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
        )
    )
    return IdentityPosture(
        total_members=total,
        active_members=enabled,
        mfa_enabled_members=mfa,
        mfa_coverage_percent=round(100 * mfa / enabled, 1) if enabled else None,
        privileged_members=privileged_count,
        privileged_without_mfa=privileged_unprotected,
        pending_invitations=pending or 0,
    )


def window_start(as_of: datetime, timezone: str, days: int) -> datetime:
    zone = ZoneInfo(timezone)
    first_day = as_of.astimezone(zone).date() - timedelta(days=days - 1)
    return datetime.combine(first_day, time.min, tzinfo=zone).astimezone(UTC)


def event_query(org_id: UUID):
    return (
        select(IdentityAudit.id, IdentityAudit.action, User.full_name, IdentityAudit.occurred_at)
        .outerjoin(User, User.id == IdentityAudit.actor_id)
        .where(IdentityAudit.organization_id == org_id)
        .order_by(IdentityAudit.occurred_at.desc(), IdentityAudit.id.desc())
    )


def event_output(row) -> ActivityEvent:
    return ActivityEvent(
        id=row.id, action=row.action, actor_name=row.full_name, occurred_at=row.occurred_at
    )


def identity_activity(
    db: Session, org_id: UUID, as_of: datetime, timezone: str, days: int
) -> IdentityActivity:
    start = window_start(as_of, timezone, days)
    # Bucket by local calendar days, including today, rather than arbitrary 24-hour UTC slices.
    day = cast(func.timezone(timezone, IdentityAudit.occurred_at), Date)
    filters = (
        IdentityAudit.organization_id == org_id,
        IdentityAudit.occurred_at >= start,
        IdentityAudit.occurred_at <= as_of,
    )
    totals = dict(db.execute(select(day, func.count()).where(*filters).group_by(day)).all())
    first_day = start.astimezone(ZoneInfo(timezone)).date()
    series = [
        ActivityPoint(
            day=first_day + timedelta(days=i), count=totals.get(first_day + timedelta(days=i), 0)
        )
        for i in range(days)
    ]
    events = db.execute(
        event_query(org_id)
        .where(IdentityAudit.occurred_at >= start, IdentityAudit.occurred_at <= as_of)
        .limit(8)
    ).all()
    return IdentityActivity(
        event_count=sum(point.count for point in series),
        series=series,
        recent=[event_output(row) for row in events],
    )


def audit_page(
    db: Session, org_id: UUID, as_of: datetime, from_time: datetime, limit: int, offset: int
) -> AuditPage:
    rows = db.execute(
        event_query(org_id)
        .where(
            IdentityAudit.occurred_at >= from_time,
            IdentityAudit.occurred_at <= as_of,
        )
        .offset(offset)
        .limit(limit + 1)
    ).all()
    return AuditPage(
        items=[event_output(row) for row in rows[:limit]], offset=offset, has_more=len(rows) > limit
    )
