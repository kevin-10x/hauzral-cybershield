"""Revision-bound enrollment tokens and authenticated endpoint heartbeats."""

import sqlalchemy as sa

from alembic import op

revision = "0005_endpoint_agents"
down_revision = "0004_asset_inventory"
branch_labels = None
depends_on = None
PERMISSIONS = {
    "endpoints:read": ["owner", "admin", "analyst", "auditor"],
    "endpoints:manage": ["owner", "admin"],
}


def revocation_columns():
    return [
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_by", sa.Uuid(), sa.ForeignKey("users.id")),
        sa.Column("revocation_reason", sa.String(250)),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
    ]


def revocation_check(table):
    return sa.CheckConstraint(
        "(revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR "
        "(revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)",
        name=op.f(f"ck_{table}_revocation"),
    )


def upgrade():
    op.create_unique_constraint(
        "uq_asset_authorizations_organization_id",
        "asset_authorizations",
        ["organization_id", "asset_id", "id"],
    )
    op.create_table(
        "endpoint_enrollments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("authorization_id", sa.Uuid(), nullable=False),
        sa.Column("asset_version", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("issued_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True)),
        *revocation_columns(),
        sa.UniqueConstraint("organization_id", "asset_id", "id"),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id", "authorization_id"],
            [
                "asset_authorizations.organization_id",
                "asset_authorizations.asset_id",
                "asset_authorizations.id",
            ],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "expires_at > issued_at AND asset_version >= 1 AND version >= 1",
            name=op.f("ck_endpoint_enrollments_validity"),
        ),
        revocation_check("endpoint_enrollments"),
        sa.CheckConstraint(
            "consumed_at IS NULL OR revoked_at IS NULL",
            name=op.f("ck_endpoint_enrollments_terminal_state"),
        ),
    )
    op.create_index(
        "ix_endpoint_enrollments_org_asset_issued",
        "endpoint_enrollments",
        ["organization_id", "asset_id", "issued_at"],
    )
    op.create_table(
        "endpoint_agents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("enrollment_id", sa.Uuid(), nullable=False, unique=True),
        sa.Column("credential_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("enrolled_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("credential_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("agent_version", sa.String(32), nullable=False),
        sa.Column("platform", sa.String(10), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True)),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False, server_default="0"),
        *revocation_columns(),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id", "enrollment_id"],
            [
                "endpoint_enrollments.organization_id",
                "endpoint_enrollments.asset_id",
                "endpoint_enrollments.id",
            ],
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "platform IN ('linux','windows','macos','other')",
            name=op.f("ck_endpoint_agents_platform"),
        ),
        sa.CheckConstraint(
            "credential_expires_at > enrolled_at AND version >= 1 AND last_sequence >= 0",
            name=op.f("ck_endpoint_agents_validity"),
        ),
        sa.CheckConstraint(
            "(last_seen IS NULL AND last_sequence = 0) OR "
            "(last_seen IS NOT NULL AND last_sequence > 0)",
            name=op.f("ck_endpoint_agents_heartbeat"),
        ),
        revocation_check("endpoint_agents"),
    )
    op.create_index(
        "ix_endpoint_agents_org_asset_enrolled",
        "endpoint_agents",
        ["organization_id", "asset_id", "enrolled_at"],
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    enrollment_hash = "NULLIF(current_setting('cs.enrollment_hash', true), '')"
    agent_hash = "NULLIF(current_setting('cs.agent_hash', true), '')"
    enrollment_id = "NULLIF(current_setting('cs.agent_enrollment_id', true), '')::uuid"
    human = f"organization_id = {tenant} AND {user} IS NOT NULL"
    scoped_enrollment = (
        f"organization_id = {tenant} AND token_hash = {enrollment_hash} AND {user} IS NULL"
    )
    scoped_agent = (
        f"organization_id = {tenant} AND credential_hash = {agent_hash} AND {user} IS NULL"
    )
    for table in ("endpoint_enrollments", "endpoint_agents"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"""CREATE POLICY enrollments_read ON endpoint_enrollments FOR SELECT USING (
        ({human}) OR ({user} IS NULL AND token_hash = {enrollment_hash})
        OR (organization_id = {tenant} AND {user} IS NULL AND id = {enrollment_id})
    )""")
    op.execute(f"""CREATE POLICY enrollments_insert ON endpoint_enrollments FOR INSERT WITH CHECK (
        ({human}) AND issued_by = {user} AND consumed_at IS NULL AND revoked_at IS NULL
        AND version = 1
    )""")
    op.execute(f"""CREATE POLICY enrollments_update ON endpoint_enrollments FOR UPDATE USING (
        (({human}) OR ({scoped_enrollment})) AND consumed_at IS NULL AND revoked_at IS NULL
    ) WITH CHECK (
        (({human}) AND revoked_by = {user} AND consumed_at IS NULL AND revoked_at IS NOT NULL)
        OR (({scoped_enrollment}) AND consumed_at IS NOT NULL AND revoked_at IS NULL)
    )""")
    op.execute(f"""CREATE POLICY endpoint_agents_read ON endpoint_agents FOR SELECT USING (
        ({human}) OR ({user} IS NULL AND credential_hash = {agent_hash})
    )""")
    op.execute(f"""CREATE POLICY endpoint_agents_insert ON endpoint_agents FOR INSERT WITH CHECK (
        ({scoped_agent}) AND revoked_at IS NULL AND last_sequence = 0 AND last_seen IS NULL
        AND version = 1 AND EXISTS (
            SELECT 1 FROM endpoint_enrollments e
            WHERE e.organization_id = endpoint_agents.organization_id
              AND e.asset_id = endpoint_agents.asset_id AND e.id = endpoint_agents.enrollment_id
              AND e.token_hash = {enrollment_hash} AND e.consumed_at IS NOT NULL
        )
    )""")
    op.execute(f"""CREATE POLICY endpoint_agents_update ON endpoint_agents FOR UPDATE USING (
        (({human}) OR ({scoped_agent})) AND revoked_at IS NULL
    ) WITH CHECK (
        (({human}) AND revoked_by = {user} AND revoked_at IS NOT NULL)
        OR (({scoped_agent}) AND revoked_at IS NULL AND last_seen IS NOT NULL AND last_sequence > 0)
    )""")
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
    codes = ", ".join(f"'{code}'" for code in PERMISSIONS)
    op.execute(f"DELETE FROM role_permissions WHERE permission_code IN ({codes})")
    op.execute(f"DELETE FROM permissions WHERE code IN ({codes})")
    op.drop_table("endpoint_agents")
    op.drop_table("endpoint_enrollments")
    op.drop_constraint(
        "uq_asset_authorizations_organization_id", "asset_authorizations", type_="unique"
    )
