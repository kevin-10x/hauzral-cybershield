"""Tenant-scoped declared assets and documented, revision-bound authorizations."""

import sqlalchemy as sa

from alembic import op

revision = "0004_asset_inventory"
down_revision = "0003_command_center"
branch_labels = None
depends_on = None

PERMISSIONS = {
    "inventory:read": ["owner", "admin", "analyst", "auditor"],
    "inventory:manage": ["owner", "admin"],
    "authorizations:manage": ["owner", "admin"],
}


def upgrade():
    op.create_table(
        "assets",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "organization_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("category", sa.String(30), nullable=False),
        sa.Column("environment", sa.String(20), nullable=False),
        sa.Column("owner_reference", sa.String(120), nullable=False),
        sa.Column("hostname", sa.String(253)),
        sa.Column("ip_address", sa.String(45)),
        sa.Column("state", sa.String(12), nullable=False, server_default="registered"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("archived_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("organization_id", "id"),
        sa.CheckConstraint(
            "category IN ('workstation','server','mobile','network_device',"
            "'cloud_service','application','other')",
            name=op.f("ck_assets_category"),
        ),
        sa.CheckConstraint(
            "environment IN ('production','staging','development','test','other')",
            name=op.f("ck_assets_environment"),
        ),
        sa.CheckConstraint("state IN ('registered','archived')", name=op.f("ck_assets_state")),
        sa.CheckConstraint(
            "(state = 'archived') = (archived_at IS NOT NULL)",
            name=op.f("ck_assets_archive_consistency"),
        ),
        sa.CheckConstraint("version >= 1", name=op.f("ck_assets_version")),
    )
    op.create_index(
        "ix_assets_org_state_created", "assets", ["organization_id", "state", "created_at", "id"]
    )
    op.create_table(
        "asset_authorizations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("asset_version", sa.Integer(), nullable=False),
        sa.Column("asset_name", sa.String(120), nullable=False),
        sa.Column("target_hostname", sa.String(253)),
        sa.Column("target_ip_address", sa.String(45)),
        sa.Column("scope", sa.String(32), nullable=False),
        sa.Column("purpose", sa.String(250), nullable=False),
        sa.Column("evidence_reference", sa.String(100), nullable=False),
        sa.Column("approved_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_by", sa.Uuid(), sa.ForeignKey("users.id")),
        sa.Column("revocation_reason", sa.String(250)),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id"],
            ["assets.organization_id", "assets.id"],
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "scope IN ('inventory_review','endpoint_telemetry',"
            "'passive_network_monitoring','vulnerability_assessment')",
            name=op.f("ck_asset_authorizations_scope"),
        ),
        sa.CheckConstraint(
            "expires_at > valid_from", name=op.f("ck_asset_authorizations_interval")
        ),
        sa.CheckConstraint(
            "asset_version >= 1 AND version >= 1", name=op.f("ck_asset_authorizations_versions")
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT NULL)",
            name=op.f("ck_asset_authorizations_revocation_consistency"),
        ),
    )
    op.create_index(
        "ix_asset_authorizations_org_asset_created",
        "asset_authorizations",
        ["organization_id", "asset_id", "created_at", "id"],
    )
    op.create_index(
        "ix_asset_authorizations_validity",
        "asset_authorizations",
        ["organization_id", "asset_id", "asset_version", "expires_at"],
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    for table in ("assets", "asset_authorizations"):
        condition = f"organization_id = {tenant}"
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({condition})")
        actor_column = "created_by" if table == "assets" else "approved_by"
        initial = (
            "state = 'registered' AND version = 1"
            if table == "assets"
            else "revoked_at IS NULL AND version = 1"
        )
        op.execute(
            f"CREATE POLICY {table}_insert ON {table} FOR INSERT "
            f"WITH CHECK ({condition} AND {actor_column} = {user} AND {initial})"
        )
        update_condition = (
            condition if table == "assets" else f"{condition} AND revoked_by = {user}"
        )
        using = (
            f"{condition} AND state = 'registered'"
            if table == "assets"
            else f"{condition} AND revoked_at IS NULL"
        )
        op.execute(
            f"CREATE POLICY {table}_update ON {table} FOR UPDATE "
            f"USING ({using}) WITH CHECK ({update_condition})"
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
    codes = ", ".join(f"'{code}'" for code in PERMISSIONS)
    op.execute(f"DELETE FROM role_permissions WHERE permission_code IN ({codes})")
    op.execute(f"DELETE FROM permissions WHERE code IN ({codes})")
    op.drop_table("asset_authorizations")
    op.drop_table("assets")
