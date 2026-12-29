"""Bounded synthetic event ingestion and auditable retention."""

import sqlalchemy as sa

from alembic import op

revision = "0006_security_events"
down_revision = "0005_endpoint_agents"
branch_labels = None
depends_on = None

# Historical migration values are intentionally frozen.
TYPES = (
    "authentication_test_passed",
    "authentication_test_failed",
    "integrity_test_passed",
    "integrity_test_failed",
    "policy_test_passed",
    "policy_test_failed",
)
PERMISSIONS = {
    "events:read": ["owner", "admin", "analyst", "auditor"],
    "events:retain": ["owner", "admin"],
}


def upgrade():
    op.create_unique_constraint(
        "uq_endpoint_agents_organization_id",
        "endpoint_agents",
        ["organization_id", "asset_id", "id"],
    )
    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.Uuid(), nullable=False),
        sa.Column("client_event_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(40), nullable=False),
        sa.Column("severity", sa.String(10), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("agent_id", "client_event_id"),
        sa.ForeignKeyConstraint(
            ["organization_id", "asset_id", "agent_id"],
            ["endpoint_agents.organization_id", "endpoint_agents.asset_id", "endpoint_agents.id"],
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "event_type IN (" + ", ".join(f"'{kind}'" for kind in TYPES) + ")",
            name=op.f("ck_security_events_event_type"),
        ),
        sa.CheckConstraint(
            "(RIGHT(event_type, 7) = '_passed' AND severity = 'info') OR "
            "(RIGHT(event_type, 7) = '_failed' AND severity = 'warning')",
            name=op.f("ck_security_events_severity"),
        ),
    )
    op.create_index(
        "ix_security_events_org_received",
        "security_events",
        ["organization_id", "received_at", "id"],
    )
    op.create_index(
        "ix_security_events_org_type_received",
        "security_events",
        ["organization_id", "event_type", "received_at"],
    )
    op.create_table(
        "security_event_usage",
        sa.Column(
            "organization_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("stored_count", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "stored_count >= 0 AND stored_count <= 10000",
            name=op.f("ck_security_event_usage_quota"),
        ),
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    agent_hash = "NULLIF(current_setting('cs.agent_hash', true), '')"
    for table in ("security_events", "security_event_usage"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    human = f"organization_id = {tenant} AND {user} IS NOT NULL"
    machine = (
        f"organization_id = {tenant} AND {user} IS NULL AND EXISTS ("
        "SELECT 1 FROM endpoint_agents a WHERE a.organization_id = security_events.organization_id "
        "AND a.asset_id = security_events.asset_id AND a.id = security_events.agent_id "
        f"AND a.credential_hash = {agent_hash})"
    )
    # Machine reads are fenced to the exact credential's agent, for deduplication only.
    op.execute(
        f"CREATE POLICY events_read ON security_events FOR SELECT USING (({human}) OR ({machine}))"
    )
    op.execute(f"CREATE POLICY events_insert ON security_events FOR INSERT WITH CHECK ({machine})")
    # Never purge a record while the source credential can still replay its ID.
    purge = (
        f"({human}) AND received_at <= statement_timestamp() - interval '720 hours' "
        "AND EXISTS (SELECT 1 FROM endpoint_agents a WHERE "
        "a.organization_id = security_events.organization_id "
        "AND a.asset_id = security_events.asset_id "
        "AND a.id = security_events.agent_id AND a.credential_expires_at <= statement_timestamp())"
    )
    op.execute(f"CREATE POLICY events_purge ON security_events FOR DELETE USING ({purge})")
    usage_machine = (
        f"organization_id = {tenant} AND {user} IS NULL AND EXISTS ("
        "SELECT 1 FROM endpoint_agents a WHERE "
        "a.organization_id = security_event_usage.organization_id "
        f"AND a.credential_hash = {agent_hash})"
    )
    op.execute(
        "CREATE POLICY event_usage_read ON security_event_usage FOR SELECT "
        f"USING (({human}) OR ({usage_machine}))"
    )
    op.execute(
        "CREATE POLICY event_usage_insert ON security_event_usage FOR INSERT "
        f"WITH CHECK ({usage_machine})"
    )
    op.execute(
        f"CREATE POLICY event_usage_update ON security_event_usage FOR UPDATE "
        f"USING (({human}) OR ({usage_machine})) WITH CHECK (({human}) OR ({usage_machine}))"
    )
    permissions = sa.table("permissions", sa.column("code", sa.String()))
    grants = sa.table(
        "role_permissions",
        sa.column("role_name", sa.String()),
        sa.column("permission_code", sa.String()),
    )
    op.bulk_insert(permissions, [{"code": code} for code in PERMISSIONS])
    op.bulk_insert(
        grants,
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
    op.drop_table("security_events")
    op.drop_table("security_event_usage")
    op.drop_constraint("uq_endpoint_agents_organization_id", "endpoint_agents", type_="unique")
