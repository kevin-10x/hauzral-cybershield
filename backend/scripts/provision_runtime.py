"""Provision only the dedicated CyberShield runtime login on an authorized local DB.

Run after Alembic, with CS_MIGRATION_DATABASE_URL and CS_DATABASE_URL set.
Existing logins are not given a new password; rotate separately with a DBA.
"""

import sys

from psycopg import sql
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.tenant import runtime_role_is_safe

GRANTS = {
    "operations_journal": "SELECT, INSERT",
    "intelligence_indicators": "SELECT, INSERT",
    "intelligence_matches": "SELECT, INSERT",
    "vulnerability_assessments": "SELECT, INSERT, DELETE",
    "vulnerability_findings": "SELECT, INSERT, UPDATE (version)",
    "vulnerability_remediation_revisions": "SELECT, INSERT",
    "network_sources": (
        "SELECT, INSERT, UPDATE (revoked_at, revoked_by, revocation_reason, version)"
    ),
    "network_events": "SELECT, INSERT, DELETE",
    "network_event_usage": "SELECT, INSERT, UPDATE (stored_count)",
    "detection_rules": "SELECT, INSERT, UPDATE (current_version)",
    "detection_rule_revisions": "SELECT, INSERT",
    "security_alerts": (
        "SELECT, INSERT, UPDATE (state, version, acknowledged_at, acknowledged_by, "
        "resolved_at, resolved_by)"
    ),
    "alert_evidence": "SELECT, INSERT",
    "security_events": "SELECT, INSERT, DELETE",
    "security_event_usage": "SELECT, INSERT, UPDATE (stored_count)",
    "users": "SELECT, INSERT, UPDATE",
    "organizations": "SELECT, INSERT, UPDATE",
    "memberships": "SELECT, INSERT, UPDATE, DELETE",
    "roles": "SELECT",
    "permissions": "SELECT",
    "role_permissions": "SELECT",
    "auth_sessions": "SELECT, INSERT, UPDATE",
    "recovery_codes": "SELECT, INSERT, UPDATE, DELETE",
    "invitations": "SELECT, INSERT, UPDATE",
    "auth_throttles": "SELECT, INSERT, UPDATE, DELETE",
    "identity_audit_events": "SELECT, INSERT",
    "organization_settings": "SELECT, INSERT, UPDATE",
    "member_preferences": "SELECT, INSERT, UPDATE",
    "assets": (
        "SELECT, INSERT, UPDATE (name, category, environment, owner_reference, "
        "hostname, ip_address, state, version, updated_at, archived_at)"
    ),
    "endpoint_enrollments": (
        "SELECT, INSERT, UPDATE (consumed_at, revoked_at, revoked_by, revocation_reason, version)"
    ),
    "endpoint_agents": (
        "SELECT, INSERT, UPDATE (last_seen, last_sequence, revoked_at, "
        "revoked_by, revocation_reason, version)"
    ),
    "asset_authorizations": (
        "SELECT, INSERT, UPDATE (revoked_at, revoked_by, revocation_reason, version)"
    ),
}


def provision(settings: Settings):
    if not settings.migration_database_url or not settings.database_url:
        raise ValueError("Set migration and runtime database URLs explicitly")
    owner_url = make_url(settings.migration_database_url.get_secret_value())
    runtime_url = make_url(settings.database_url.get_secret_value())
    role = runtime_url.username
    if (
        not role
        or not runtime_url.password
        or role == owner_url.username
        or (runtime_url.host, runtime_url.port, runtime_url.database)
        != (owner_url.host, owner_url.port, owner_url.database)
    ):
        raise ValueError("Use distinct logins with a password for the same dedicated database")
    owner = create_engine(owner_url, hide_parameters=True)
    role_ident = sql.Identifier(role)
    try:
        with owner.begin() as connection:
            current_role = connection.execute(
                text("""
                SELECT r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb,
                       r.rolreplication, NOT r.rolcanlogin,
                       EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid),
                       EXISTS(SELECT 1 FROM pg_database WHERE datdba=r.oid
                              AND datname=current_database()),
                       EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n
                              ON n.oid=c.relnamespace WHERE n.nspname='public'
                              AND c.relowner=r.oid)
                FROM pg_roles r WHERE r.rolname=:role
            """),
                {"role": role},
            ).one_or_none()
            if current_role and any(current_role):
                raise ValueError(
                    "Existing runtime login is elevated, owns objects or is not a login"
                )
            # psycopg's composable SQL safely quotes both identifiers and password.
            with connection.connection.driver_connection.cursor() as cursor:
                if current_role is None:
                    cursor.execute(
                        sql.SQL(
                            "CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE "
                            "NOCREATEDB NOREPLICATION NOINHERIT PASSWORD {}"
                        ).format(role_ident, sql.Literal(runtime_url.password))
                    )
                cursor.execute(
                    sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                        sql.Identifier(owner_url.database), role_ident
                    )
                )
                cursor.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role_ident))
                # Do not alter privileges of unrelated roles or databases.
                for table, privileges in GRANTS.items():
                    cursor.execute(
                        sql.SQL("REVOKE ALL PRIVILEGES ON TABLE public.{} FROM {}").format(
                            sql.Identifier(table), role_ident
                        )
                    )
                    cursor.execute(
                        sql.SQL("GRANT " + privileges + " ON TABLE public.{} TO {}").format(
                            sql.Identifier(table), role_ident
                        )
                    )
        runtime = create_engine(runtime_url, hide_parameters=True)
        try:
            with Session(runtime) as db:
                if not runtime_role_is_safe(db):
                    raise ValueError("Runtime login failed restricted role/RLS verification")
        finally:
            runtime.dispose()
    finally:
        owner.dispose()


if __name__ == "__main__":
    try:
        provision(Settings())
    except Exception:
        # DDL errors may include sensitive connection/password data: never echo them.
        print(
            "Runtime provisioning failed. Check dedicated DB URLs, passwords, "
            "migration and role privileges.",
            file=sys.stderr,
        )
        sys.exit(1)
    print("Restricted CyberShield runtime login verified.")
