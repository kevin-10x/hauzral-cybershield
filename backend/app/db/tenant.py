from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session


def set_identity(session: Session, user_id: UUID, email: str) -> None:
    session.execute(
        text(
            "SELECT set_config('cs.user_id', :uid, true), "
            "set_config('cs.user_email', :email, true), "
            "set_config('cs.tenant_id', '', true), set_config('cs.enrollment_hash', '', true), "
            "set_config('cs.agent_hash', '', true), "
            "set_config('cs.agent_enrollment_id', '', true), "
            "set_config('cs.network_hash', '', true)"
        ),
        {"uid": str(user_id), "email": email},
    )


def set_tenant(session: Session, organization_id: UUID) -> None:
    session.execute(
        text("SELECT set_config('cs.tenant_id', :tenant, true)"), {"tenant": str(organization_id)}
    )


def runtime_role_is_safe(session: Session) -> bool:
    # Reject superusers, DB/tenant table owners, elevated and role-member logins.
    # RLS does not defend against an application capable of arbitrary SQL/GUC changes;
    # its purpose is to fence ordinary, accidentally unscoped repository queries.
    return bool(
        session.execute(
            text("""
        SELECT
          NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member = r.oid)
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_database
            WHERE datname = current_database() AND datdba = r.oid
          )
          AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
          AND NOT has_table_privilege(current_user,'public.operations_journal','DELETE,TRIGGER')
          AND NOT has_any_column_privilege(current_user,'public.operations_journal','UPDATE')
          AND has_table_privilege(current_user,'public.operations_journal','INSERT')
          AND has_table_privilege(current_user,'public.operations_journal','SELECT')
          AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
            WHERE tgrelid='public.operations_journal'::regclass
              AND tgname='cs_journal_guard' AND tgenabled IN ('O','A'))
          AND (SELECT count(*)=2 FROM pg_catalog.pg_policy
            WHERE polrelid='public.operations_journal'::regclass AND NOT polpermissive
              AND polname IN ('operations_sensitive','operations_private'))
          AND (
            SELECT count(*) = 25 FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
            AND c.relname IN ('organizations','memberships','invitations',
                'organization_settings','member_preferences','identity_audit_events','assets','asset_authorizations',
                'endpoint_agents','endpoint_enrollments','security_events','security_event_usage',
                'detection_rules','detection_rule_revisions','security_alerts','alert_evidence',
                'network_sources','network_events','network_event_usage',
                'vulnerability_assessments','vulnerability_findings','vulnerability_remediation_revisions',
                'intelligence_indicators','intelligence_matches','operations_journal')
            AND c.relrowsecurity AND c.relforcerowsecurity AND c.relowner <> r.oid
            AND NOT has_table_privilege(current_user, c.oid, 'TRUNCATE')
          )
        FROM pg_catalog.pg_roles r WHERE r.rolname = current_user
    """)
        ).scalar_one_or_none()
    )


def set_agent_lookup(
    session: Session,
    *,
    enrollment_hash: str = "",
    agent_hash: str = "",
    enrollment_id: UUID | None = None,
) -> None:
    session.execute(
        text(
            "SELECT set_config('cs.user_id', '', true), set_config('cs.user_email', '', true), "
            "set_config('cs.enrollment_hash', :eh, true), set_config('cs.agent_hash', :ah, true), "
            "set_config('cs.agent_enrollment_id', :eid, true), "
            "set_config('cs.network_hash', '', true)"
        ),
        {
            "eh": enrollment_hash,
            "ah": agent_hash,
            "eid": str(enrollment_id) if enrollment_id else "",
        },
    )


def set_network_lookup(session: Session, digest: str) -> None:
    # Separate machine principal. Never inherit agent or human identity.
    set_agent_lookup(session)
    session.execute(
        text(
            "SELECT set_config('cs.tenant_id', '', true), "
            "set_config('cs.network_hash', :digest, true)"
        ),
        {"digest": digest},
    )
