"""Authorized synthetic network fixtures and separate source credentials."""

import sqlalchemy as sa

from alembic import op

revision = "0008_network_telemetry"
down_revision = "0007_detection_alerts"
branch_labels = None
depends_on = None

PERMISSIONS = {
    "network:read": ["owner", "admin", "analyst", "auditor"],
    "network:manage": ["owner", "admin"],
    "network:retain": ["owner", "admin"],
}


def upgrade():
    op.execute(
        "CREATE TABLE network_sources ( id UUID NOT NULL, organization_id UUID NOT "
        "NULL, asset_id UUID NOT NULL, authorization_id UUID NOT NULL, asset_version "
        "INTEGER NOT NULL, name VARCHAR(100) NOT NULL, credential_hash VARCHAR(64) NOT "
        "NULL, issued_by UUID NOT NULL, issued_at TIMESTAMP WITH TIME ZONE NOT NULL, "
        "credential_expires_at TIMESTAMP WITH TIME ZONE NOT NULL, revoked_at TIMESTAMP "
        "WITH TIME ZONE, revoked_by UUID, revocation_reason VARCHAR(250), version "
        "INTEGER NOT NULL, CONSTRAINT pk_network_sources PRIMARY KEY (id), CONSTRAINT "
        "uq_network_sources_organization_id UNIQUE (organization_id, asset_id, id), "
        "CONSTRAINT fk_network_sources_organization_id_asset_authorizations FOREIGN "
        "KEY(organization_id, asset_id, authorization_id) REFERENCES "
        "asset_authorizations (organization_id, asset_id, id) ON DELETE CASCADE, "
        "CONSTRAINT ck_network_sources_versions CHECK (asset_version >= 1 AND version "
        "IN (1,2)), CONSTRAINT ck_network_sources_expiry CHECK (credential_expires_at > "
        "issued_at AND credential_expires_at <= issued_at + interval '168 hours'), "
        "CONSTRAINT ck_network_sources_revocation CHECK ((version = 1 AND revoked_at IS "
        "NULL AND revoked_by IS NULL AND revocation_reason IS NULL) OR (version = 2 AND "
        "revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revocation_reason IS NOT "
        "NULL)), CONSTRAINT uq_network_sources_credential_hash UNIQUE "
        "(credential_hash), CONSTRAINT fk_network_sources_issued_by_users FOREIGN "
        "KEY(issued_by) REFERENCES users (id), CONSTRAINT "
        "fk_network_sources_revoked_by_users FOREIGN KEY(revoked_by) REFERENCES users "
        "(id) )"
    )
    op.execute(
        "CREATE INDEX ix_network_sources_org_issued ON network_sources "
        "(organization_id, issued_at, id)"
    )
    op.execute(
        "CREATE TABLE network_events ( id UUID NOT NULL, organization_id UUID NOT NULL, "
        "asset_id UUID NOT NULL, source_id UUID NOT NULL, client_event_id UUID NOT "
        "NULL, event_type VARCHAR(24) NOT NULL, transport VARCHAR(4) NOT NULL, "
        "direction VARCHAR(8) NOT NULL, severity VARCHAR(10) NOT NULL, sample_count "
        "INTEGER NOT NULL, received_at TIMESTAMP WITH TIME ZONE NOT NULL, CONSTRAINT "
        "pk_network_events PRIMARY KEY (id), CONSTRAINT uq_network_events_source_id "
        "UNIQUE (source_id, client_event_id), CONSTRAINT "
        "fk_network_events_organization_id_network_sources FOREIGN KEY(organization_id, "
        "asset_id, source_id) REFERENCES network_sources (organization_id, asset_id, "
        "id) ON DELETE CASCADE, CONSTRAINT ck_network_events_type CHECK (event_type IN "
        "('flow_sample','dns_sample','tls_sample','policy_test_failed')), CONSTRAINT "
        "ck_network_events_transport CHECK (transport IN ('tcp','udp','icmp')), "
        "CONSTRAINT ck_network_events_direction CHECK (direction IN "
        "('ingress','egress','internal')), CONSTRAINT ck_network_events_compatible "
        "CHECK (event_type NOT IN ('dns_sample','tls_sample') OR (event_type = "
        "'dns_sample' AND transport IN ('tcp','udp')) OR (event_type = 'tls_sample' AND "
        "transport = 'tcp')), CONSTRAINT ck_network_events_severity CHECK ((event_type "
        "= 'policy_test_failed' AND severity = 'warning') OR (event_type <> "
        "'policy_test_failed' AND severity = 'info')), CONSTRAINT "
        "ck_network_events_sample_count CHECK (sample_count BETWEEN 1 AND 1000) )"
    )
    op.execute(
        "CREATE INDEX ix_network_events_org_received ON network_events "
        "(organization_id, received_at, id)"
    )
    op.execute(
        "CREATE INDEX ix_network_events_org_source_received ON network_events "
        "(organization_id, source_id, received_at)"
    )
    op.execute(
        "CREATE TABLE network_event_usage ( organization_id UUID NOT NULL, stored_count "
        "INTEGER NOT NULL, CONSTRAINT pk_network_event_usage PRIMARY KEY "
        "(organization_id), CONSTRAINT ck_network_event_usage_quota CHECK (stored_count "
        "BETWEEN 0 AND 10000), CONSTRAINT "
        "fk_network_event_usage_organization_id_organizations FOREIGN "
        "KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE )"
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    digest = "NULLIF(current_setting('cs.network_hash', true), '')"
    human = f"organization_id = {tenant} AND {user} IS NOT NULL AND {digest} IS NULL"
    lookup = f"{user} IS NULL AND credential_hash = {digest}"
    source_join = (
        "JOIN assets a ON a.organization_id = s.organization_id AND a.id = s.asset_id "
        "JOIN asset_authorizations p ON p.organization_id = s.organization_id "
        "AND p.asset_id = s.asset_id AND p.id = s.authorization_id "
    )
    valid = (
        "s.revoked_at IS NULL AND s.credential_expires_at > statement_timestamp() "
        "AND a.state = 'registered' AND a.version = s.asset_version "
        "AND a.version = p.asset_version AND a.environment IN ('test','development') "
        "AND p.scope = 'passive_network_monitoring' AND p.revoked_at IS NULL "
        "AND p.valid_from <= statement_timestamp() AND p.expires_at > statement_timestamp() "
        "AND p.target_hostname IS NOT DISTINCT FROM a.hostname "
        "AND p.target_ip_address IS NOT DISTINCT FROM a.ip_address "
        "AND (a.hostname IS NOT NULL OR a.ip_address IS NOT NULL)"
    )
    for t in ("network_sources", "network_events", "network_event_usage"):
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY network_source_read ON network_sources FOR SELECT "
        f"USING (({human}) OR ({lookup}))"
    )
    op.execute(f"""CREATE POLICY network_source_insert ON network_sources FOR INSERT WITH CHECK (
        ({human}) AND issued_by = {user} AND version = 1 AND revoked_at IS NULL
        AND EXISTS (SELECT 1 FROM assets a JOIN asset_authorizations p
            ON a.organization_id = p.organization_id AND a.id = p.asset_id
            WHERE a.organization_id = network_sources.organization_id
            AND a.id = network_sources.asset_id AND p.id = network_sources.authorization_id
            AND a.state = 'registered' AND a.environment IN ('test','development')
            AND a.version = network_sources.asset_version AND a.version = p.asset_version
            AND p.scope = 'passive_network_monitoring' AND p.revoked_at IS NULL
            AND p.valid_from <= statement_timestamp() AND p.expires_at > statement_timestamp()
            AND p.target_hostname IS NOT DISTINCT FROM a.hostname
            AND p.target_ip_address IS NOT DISTINCT FROM a.ip_address
            AND (a.hostname IS NOT NULL OR a.ip_address IS NOT NULL)
            AND network_sources.credential_expires_at <= p.expires_at))""")
    op.execute(f"""CREATE POLICY network_source_revoke ON network_sources FOR UPDATE
        USING (({human}) AND version = 1)
        WITH CHECK (({human}) AND revoked_by = {user}
        AND revoked_at IS NOT NULL AND version = 2)""")
    # Legacy asset read RLS scopes by tenant; add a narrower network-specific fence.
    # Source lookup does not depend on asset rows, so these policies are non-recursive.
    for table, match in (
        ("assets", "s.asset_id = assets.id"),
        (
            "asset_authorizations",
            "s.asset_id = asset_authorizations.asset_id "
            "AND s.authorization_id = asset_authorizations.id",
        ),
    ):
        op.execute(f"""CREATE POLICY network_exact_read ON {table} AS RESTRICTIVE FOR SELECT USING (
            {digest} IS NULL OR EXISTS (SELECT 1 FROM network_sources s
            WHERE s.organization_id = {table}.organization_id AND {match}
            AND s.credential_hash = {digest}))""")
        op.execute(
            f"CREATE POLICY network_no_update ON {table} AS RESTRICTIVE FOR UPDATE "
            f"USING ({digest} IS NULL) WITH CHECK ({digest} IS NULL)"
        )
    # Disallow network machine access to unrelated org-scoped metadata under legacy RLS.
    for table in ("memberships", "invitations", "organization_settings", "member_preferences"):
        op.execute(
            f"CREATE POLICY network_no_access ON {table} AS RESTRICTIVE FOR ALL "
            f"USING ({digest} IS NULL) WITH CHECK ({digest} IS NULL)"
        )
    op.execute(
        "CREATE POLICY network_no_audit_read ON identity_audit_events "
        f"AS RESTRICTIVE FOR SELECT USING ({digest} IS NULL)"
    )

    def machine(table, exact):
        row = f" AND s.asset_id = {table}.asset_id AND s.id = {table}.source_id" if exact else ""
        return (
            f"organization_id = {tenant} AND {user} IS NULL AND EXISTS ("
            f"SELECT 1 FROM network_sources s {source_join} "
            f"WHERE s.organization_id = {table}.organization_id "
            f"AND s.credential_hash = {digest}{row} AND {valid})"
        )

    scoped = machine("network_events", True)
    op.execute(
        "CREATE POLICY network_events_read ON network_events FOR SELECT "
        f"USING (({human}) OR ({scoped}))"
    )
    op.execute(
        f"CREATE POLICY network_events_insert ON network_events FOR INSERT WITH CHECK ({scoped})"
    )
    op.execute(f"""CREATE POLICY network_events_purge ON network_events FOR DELETE USING (
        ({human}) AND received_at <= statement_timestamp() - interval '720 hours'
        AND EXISTS (SELECT 1 FROM network_sources s
        WHERE s.organization_id = network_events.organization_id
        AND s.asset_id = network_events.asset_id AND s.id = network_events.source_id
        AND s.credential_expires_at <= statement_timestamp()))""")
    usage = machine("network_event_usage", False)
    op.execute(
        "CREATE POLICY network_usage_read ON network_event_usage FOR SELECT "
        f"USING (({human}) OR ({usage}))"
    )
    op.execute(
        f"CREATE POLICY network_usage_insert ON network_event_usage FOR INSERT WITH CHECK ({usage})"
    )
    op.execute(
        "CREATE POLICY network_usage_update ON network_event_usage FOR UPDATE "
        f"USING (({human}) OR ({usage})) WITH CHECK (({human}) OR ({usage}))"
    )
    permissions = sa.table("permissions", sa.column("code", sa.String()))
    role_permissions = sa.table(
        "role_permissions",
        sa.column("role_name", sa.String()),
        sa.column("permission_code", sa.String()),
    )
    op.bulk_insert(permissions, [{"code": code} for code in PERMISSIONS])
    op.bulk_insert(
        role_permissions,
        [
            {"role_name": role, "permission_code": code}
            for code, roles in PERMISSIONS.items()
            for role in roles
        ],
    )


def downgrade():
    for table in ("assets", "asset_authorizations"):
        op.execute(f"DROP POLICY network_exact_read ON {table}")
        op.execute(f"DROP POLICY network_no_update ON {table}")
    for table in ("memberships", "invitations", "organization_settings", "member_preferences"):
        op.execute(f"DROP POLICY network_no_access ON {table}")
    op.execute("DROP POLICY network_no_audit_read ON identity_audit_events")
    codes = ", ".join(f"'{code}'" for code in PERMISSIONS)
    op.execute(f"DELETE FROM role_permissions WHERE permission_code IN ({codes})")
    op.execute(f"DELETE FROM permissions WHERE code IN ({codes})")
    op.drop_table("network_events")
    op.drop_table("network_event_usage")
    op.drop_table("network_sources")
