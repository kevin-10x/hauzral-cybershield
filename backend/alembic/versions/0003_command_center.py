"""Organization settings, per-member preferences and scoped audit read access."""

import sqlalchemy as sa

from alembic import op

revision = "0003_command_center"
down_revision = "0002_identity"
branch_labels = None
depends_on = None

PERMISSIONS = {
    "dashboard:read": ["owner", "admin", "analyst", "auditor", "viewer"],
    "settings:read": ["owner", "admin", "analyst", "auditor", "viewer"],
    "settings:manage": ["owner", "admin"],
    "posture:read": ["owner", "admin", "analyst", "auditor"],
    "audit:read": ["owner", "admin", "auditor"],
}


def upgrade():
    op.create_table(
        "organization_settings",
        sa.Column(
            "organization_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("timezone", sa.String(100), nullable=False, server_default="UTC"),
        sa.Column("dashboard_window_days", sa.Integer(), nullable=False, server_default="7"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "dashboard_window_days IN (7, 30, 90)", name=op.f("ck_organization_settings_window")
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_organization_settings_version")),
    )
    op.create_table(
        "member_preferences",
        sa.Column("organization_id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), primary_key=True),
        sa.Column("theme", sa.String(10), nullable=False, server_default="dark"),
        sa.Column("in_app_notifications", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("email_digest", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["memberships.organization_id", "memberships.user_id"],
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "theme IN ('dark', 'light', 'system')", name=op.f("ck_member_preferences_theme")
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_member_preferences_version")),
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    for table, condition in (
        ("organization_settings", f"organization_id = {tenant}"),
        ("member_preferences", f"organization_id = {tenant} AND user_id = {user}"),
    ):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({condition})")
        op.execute(f"CREATE POLICY {table}_insert ON {table} FOR INSERT WITH CHECK ({condition})")
        op.execute(
            f"CREATE POLICY {table}_update ON {table} FOR UPDATE "
            f"USING ({condition}) WITH CHECK ({condition})"
        )

    # Global identity events stay non-readable to the runtime; tenant events only.
    op.create_index(
        "ix_identity_audit_org_time", "identity_audit_events", ["organization_id", "occurred_at"]
    )
    op.execute("ALTER TABLE identity_audit_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE identity_audit_events FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY org_audit_read ON identity_audit_events FOR SELECT "
        f"USING (organization_id = {tenant})"
    )
    op.execute(
        f"CREATE POLICY org_audit_append ON identity_audit_events FOR INSERT "
        f"WITH CHECK (organization_id IS NULL OR organization_id = {tenant})"
    )

    permission_table = sa.table("permissions", sa.column("code", sa.String()))
    role_permission_table = sa.table(
        "role_permissions",
        sa.column("role_name", sa.String()),
        sa.column("permission_code", sa.String()),
    )
    op.bulk_insert(permission_table, [{"code": code} for code in PERMISSIONS])
    op.bulk_insert(
        role_permission_table,
        [
            {"role_name": role, "permission_code": code}
            for code, roles in PERMISSIONS.items()
            for role in roles
        ],
    )


def downgrade():
    code_list = ", ".join(f"'{code}'" for code in PERMISSIONS)
    op.execute(f"DELETE FROM role_permissions WHERE permission_code IN ({code_list})")
    op.execute(f"DELETE FROM permissions WHERE code IN ({code_list})")
    # Revoke grants before removing RLS; previously provisioned runtime logins
    # must not inherit unscoped read access on Phase 2.
    op.execute("""
        DO $$
        DECLARE item record;
        BEGIN
          FOR item IN SELECT acl.grantee, r.rolname
            FROM pg_class c
            JOIN pg_namespace n ON n.oid=c.relnamespace
            CROSS JOIN LATERAL aclexplode(c.relacl) acl
            LEFT JOIN pg_roles r ON r.oid=acl.grantee
            WHERE n.nspname='public' AND c.relname='identity_audit_events'
              AND acl.privilege_type='SELECT' AND acl.grantee<>c.relowner
          LOOP
            IF item.grantee=0 THEN
              EXECUTE 'REVOKE SELECT ON TABLE public.identity_audit_events FROM PUBLIC CASCADE';
            ELSE
              EXECUTE format('REVOKE SELECT ON TABLE public.identity_audit_events FROM %I CASCADE',
                             item.rolname);
            END IF;
          END LOOP;
        END $$;
    """)
    op.execute("DROP POLICY org_audit_append ON identity_audit_events")
    op.execute("DROP POLICY org_audit_read ON identity_audit_events")
    op.execute("ALTER TABLE identity_audit_events NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE identity_audit_events DISABLE ROW LEVEL SECURITY")
    op.drop_index("ix_identity_audit_org_time", table_name="identity_audit_events")
    op.drop_table("member_preferences")
    op.drop_table("organization_settings")
