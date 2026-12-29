"""Identity, organizations, reusable role catalog, sessions and tenant RLS."""

import sqlalchemy as sa

from alembic import op

revision = "0002_identity"
down_revision = "0001_platform_metadata"
branch_labels = None
depends_on = None

# This catalog is migration-owned and intentionally immutable by the application role.
CATALOG = {
    "owner": (
        "Organization owner",
        ["org:read", "org:update", "members:read", "members:invite", "members:manage"],
    ),
    "admin": (
        "Organization administrator",
        ["org:read", "org:update", "members:read", "members:invite", "members:manage"],
    ),
    "analyst": ("Security analyst", ["org:read"]),
    "auditor": ("Security auditor", ["org:read", "members:read"]),
    "viewer": ("Read-only viewer", ["org:read"]),
}


def uuid_col(name, *args, **kwargs):
    return sa.Column(name, sa.Uuid(), *args, **kwargs)


def timestamp(name, **kwargs):
    return sa.Column(name, sa.DateTime(timezone=True), **kwargs)


def fk(table, cascade=False):
    return sa.ForeignKey(table, ondelete="CASCADE" if cascade else None)


def upgrade():
    op.create_table(
        "users",
        uuid_col("id", primary_key=True),
        sa.Column("email", sa.String(320), nullable=False, unique=True),
        sa.Column("full_name", sa.String(120), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("mfa_secret", sa.Text()),
        sa.Column("mfa_pending_secret", sa.Text()),
        timestamp("mfa_pending_expires_at"),
        sa.Column("mfa_last_counter", sa.BigInteger()),
        timestamp("created_at", nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "organizations",
        uuid_col("id", primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("slug", sa.String(140), nullable=False, unique=True),
        timestamp("created_at", nullable=False, server_default=sa.func.now()),
    )
    roles = op.create_table(
        "roles",
        sa.Column("name", sa.String(30), primary_key=True),
        sa.Column("description", sa.String(200), nullable=False),
    )
    perms = op.create_table("permissions", sa.Column("code", sa.String(50), primary_key=True))
    rp = op.create_table(
        "role_permissions",
        sa.Column("role_name", sa.String(30), fk("roles.name"), primary_key=True),
        sa.Column("permission_code", sa.String(50), fk("permissions.code"), primary_key=True),
    )
    op.bulk_insert(roles, [{"name": n, "description": d} for n, (d, _) in CATALOG.items()])
    codes = sorted({c for _, cs in CATALOG.values() for c in cs})
    op.bulk_insert(perms, [{"code": c} for c in codes])
    op.bulk_insert(
        rp, [{"role_name": n, "permission_code": c} for n, (_, cs) in CATALOG.items() for c in cs]
    )
    op.create_table(
        "memberships",
        uuid_col("organization_id", fk("organizations.id", True), primary_key=True),
        uuid_col("user_id", fk("users.id"), primary_key=True),
        sa.Column("role_name", sa.String(30), fk("roles.name"), nullable=False),
        timestamp("created_at", nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_memberships_user_id", "memberships", ["user_id"])
    op.create_table(
        "auth_sessions",
        uuid_col("id", primary_key=True),
        uuid_col("user_id", fk("users.id", True), nullable=False),
        uuid_col("family_id", nullable=False),
        sa.Column("access_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("refresh_hash", sa.String(64), nullable=False, unique=True),
        timestamp("access_expires_at", nullable=False),
        timestamp("refresh_expires_at", nullable=False),
        timestamp("family_expires_at", nullable=False),
        timestamp("revoked_at"),
        timestamp("rotated_at"),
        timestamp("created_at", nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_auth_sessions_user_id", "auth_sessions", ["user_id"])
    op.create_index("ix_auth_sessions_family_id", "auth_sessions", ["family_id"])
    op.create_table(
        "recovery_codes",
        uuid_col("id", primary_key=True),
        uuid_col("user_id", fk("users.id", True), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False),
        timestamp("used_at"),
        sa.UniqueConstraint("user_id", "code_hash"),
    )
    op.create_table(
        "invitations",
        uuid_col("id", primary_key=True),
        uuid_col("organization_id", fk("organizations.id", True), nullable=False),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("role_name", sa.String(30), fk("roles.name"), nullable=False),
        sa.Column("token_hash", sa.String(64), unique=True, nullable=False),
        uuid_col("invited_by", fk("users.id"), nullable=False),
        timestamp("expires_at", nullable=False),
        timestamp("accepted_at"),
        timestamp("revoked_at"),
        timestamp("created_at", nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_invitations_organization_id", "invitations", ["organization_id"])
    op.create_table(
        "auth_throttles",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("window", sa.BigInteger(), primary_key=True),
        sa.Column("count", sa.Integer(), nullable=False),
    )
    op.create_index("ix_auth_throttles_window", "auth_throttles", ["window"])
    op.create_table(
        "identity_audit_events",
        uuid_col("id", primary_key=True),
        uuid_col("actor_id", fk("users.id")),
        uuid_col("organization_id", fk("organizations.id")),
        sa.Column("action", sa.String(80), nullable=False),
        uuid_col("subject_id"),
        timestamp("occurred_at", nullable=False, server_default=sa.func.now()),
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    email = "NULLIF(current_setting('cs.user_email', true), '')"
    # RLS is a defense against accidental unscoped SQL, in addition to app authorization.
    # The runtime login must not be an owner/superuser/BYPASSRLS role.
    for table in ("organizations", "memberships", "invitations"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"""CREATE POLICY org_read ON organizations FOR SELECT USING (
        id = {tenant} OR ({tenant} IS NULL AND EXISTS (
            SELECT 1 FROM memberships m WHERE m.organization_id = organizations.id
            AND m.user_id = {user}
        )))""")
    op.execute(f"CREATE POLICY org_insert ON organizations FOR INSERT WITH CHECK (id = {tenant})")
    op.execute(
        f"CREATE POLICY org_update ON organizations FOR UPDATE USING (id = {tenant}) "
        f"WITH CHECK (id = {tenant})"
    )
    for table, extra in (("memberships", f"user_id = {user}"), ("invitations", f"email = {email}")):
        op.execute(
            f"CREATE POLICY {table}_read ON {table} FOR SELECT "
            f"USING (organization_id = {tenant} OR ({tenant} IS NULL AND {extra}))"
        )
        op.execute(
            f"CREATE POLICY {table}_insert ON {table} FOR INSERT "
            f"WITH CHECK (organization_id = {tenant})"
        )
        op.execute(
            f"CREATE POLICY {table}_update ON {table} FOR UPDATE "
            f"USING (organization_id = {tenant}) WITH CHECK (organization_id = {tenant})"
        )
        op.execute(
            f"CREATE POLICY {table}_delete ON {table} FOR DELETE USING (organization_id = {tenant})"
        )


def downgrade():
    op.execute("DROP POLICY org_read ON organizations")
    for table in (
        "identity_audit_events",
        "auth_throttles",
        "invitations",
        "recovery_codes",
        "auth_sessions",
        "memberships",
        "role_permissions",
        "permissions",
        "roles",
        "organizations",
        "users",
    ):
        op.drop_table(table)
