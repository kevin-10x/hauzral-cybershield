"""Immutable fictional intelligence catalog revisions and evidence matches."""

import sqlalchemy as sa

from alembic import op

revision = "0010_threat_intelligence"
down_revision = "0009_vulnerability_management"
branch_labels = None
depends_on = None

PERMISSIONS = {
    "intelligence:read": ["owner", "admin", "analyst", "auditor"],
    "intelligence:manage": ["owner", "admin"],
    "intelligence:evaluate": ["owner", "admin", "analyst"],
}


def upgrade():
    op.execute("""CREATE TABLE intelligence_indicators (
	id UUID NOT NULL,
	organization_id UUID NOT NULL,
	fixture_type VARCHAR(40) NOT NULL,
	revision INTEGER NOT NULL,
	source_kind VARCHAR(16) NOT NULL,
	source_reference VARCHAR(60) NOT NULL,
	enabled BOOLEAN NOT NULL,
	valid_days INTEGER NOT NULL,
	created_by UUID NOT NULL,
	created_at TIMESTAMP WITH TIME ZONE NOT NULL,
	expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
	CONSTRAINT pk_intelligence_indicators PRIMARY KEY (id),
	CONSTRAINT uq_intelligence_kind_revision UNIQUE (organization_id, fixture_type, revision),
	CONSTRAINT uq_intelligence_kind_id UNIQUE (organization_id, fixture_type, id),
    CONSTRAINT ck_intelligence_indicators_fixture_type CHECK (fixture_type IN
        ('lab_auth_review', 'lab_integrity_review', 'lab_endpoint_policy_review',
        'lab_network_policy_review', 'lab_dns_review', 'lab_tls_review')),
    CONSTRAINT ck_intelligence_indicators_revision CHECK (revision BETWEEN 1 AND 10 AND
        (revision < 10 OR NOT enabled)),
	CONSTRAINT ck_intelligence_indicators_valid_days CHECK (valid_days IN (1,7,14,30)),
    CONSTRAINT ck_intelligence_indicators_expiry CHECK (expires_at = created_at + valid_days
        * interval '24 hours'),
    CONSTRAINT ck_intelligence_indicators_source_kind CHECK (source_kind IN
        ('lab_catalog','lab_review')),
    CONSTRAINT ck_intelligence_indicators_source_reference CHECK (source_reference ~
        '^LAB-[A-Z0-9][A-Z0-9-]{0,55}$'),
    CONSTRAINT fk_intelligence_indicators_organization_id_organizations FOREIGN
        KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE,
    CONSTRAINT fk_intelligence_indicators_created_by_users FOREIGN KEY(created_by)
        REFERENCES users (id)
)""")
    op.execute("""CREATE TABLE intelligence_matches (
	id UUID NOT NULL,
	organization_id UUID NOT NULL,
	fixture_type VARCHAR(40) NOT NULL,
	indicator_id UUID NOT NULL,
	asset_id UUID NOT NULL,
	asset_version INTEGER NOT NULL,
	authorization_id UUID NOT NULL,
	source_id UUID NOT NULL,
	event_id UUID NOT NULL,
	received_at TIMESTAMP WITH TIME ZONE NOT NULL,
	matched_at TIMESTAMP WITH TIME ZONE NOT NULL,
	matched_by UUID NOT NULL,
	CONSTRAINT pk_intelligence_matches PRIMARY KEY (id),
	CONSTRAINT uq_intelligence_event_match UNIQUE (organization_id, fixture_type, event_id),
    CONSTRAINT fk_intelligence_matches_organization_id_intelligence_indicators FOREIGN
        KEY(organization_id, fixture_type, indicator_id) REFERENCES intelligence_indicators
        (organization_id, fixture_type, id),
    CONSTRAINT fk_intelligence_matches_organization_id_asset_authorizations FOREIGN
        KEY(organization_id, asset_id, authorization_id) REFERENCES asset_authorizations
        (organization_id, asset_id, id),
	CONSTRAINT ck_intelligence_matches_asset_version CHECK (asset_version >= 1),
    CONSTRAINT ck_intelligence_matches_window CHECK (received_at <= matched_at AND
        received_at >= matched_at - interval '24 hours'),
	CONSTRAINT fk_intelligence_matches_matched_by_users FOREIGN KEY(matched_by)
        REFERENCES users (id)
)""")
    op.execute(
        """CREATE INDEX ix_intelligence_matches_org_matched
        ON intelligence_matches (organization_id, matched_at, id)"""
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    human = f"organization_id = {tenant} AND {user} IS NOT NULL"
    for table in ("intelligence_indicators", "intelligence_matches"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY intelligence_read ON {table} FOR SELECT USING ({human})")
    op.execute(f"""CREATE POLICY intelligence_revision_insert ON intelligence_indicators
        FOR INSERT WITH CHECK (({human}) AND created_by = {user}
        AND created_at BETWEEN transaction_timestamp() AND statement_timestamp()
        AND revision = 1 + COALESCE((
            SELECT max(i.revision) FROM intelligence_indicators i
            WHERE i.organization_id = intelligence_indicators.organization_id
            AND i.fixture_type = intelligence_indicators.fixture_type), 0))""")
    # Source-specific immutable evidence fences. No event FK: evidence persists
    # after authorized event retention. Match inserts must reference a retained
    # exact source/approval revision and active indicator at the recorded instant.
    m = "intelligence_matches"
    shared_scope = f"""a.organization_id = {m}.organization_id
        AND a.id = {m}.asset_id AND a.version = {m}.asset_version
        AND a.state = 'registered' AND a.environment IN ('test','development')
        AND p.organization_id = a.organization_id AND p.asset_id = a.id
        AND p.id = {m}.authorization_id AND p.asset_version = a.version
        AND p.revoked_at IS NULL AND p.valid_from <= {m}.matched_at
        AND p.expires_at > {m}.matched_at
        AND p.target_hostname IS NOT DISTINCT FROM a.hostname
        AND p.target_ip_address IS NOT DISTINCT FROM a.ip_address
        AND (a.hostname IS NOT NULL OR a.ip_address IS NOT NULL)"""
    endpoint = f"""EXISTS (SELECT 1 FROM security_events e
        JOIN endpoint_agents s ON s.organization_id = e.organization_id
            AND s.asset_id = e.asset_id AND s.id = e.agent_id
        JOIN endpoint_enrollments n ON n.organization_id = s.organization_id
            AND n.asset_id = s.asset_id AND n.id = s.enrollment_id
        JOIN assets a ON a.organization_id = e.organization_id AND a.id = e.asset_id
        JOIN asset_authorizations p ON p.organization_id = n.organization_id
            AND p.asset_id = n.asset_id AND p.id = n.authorization_id
        WHERE {shared_scope} AND p.scope = 'endpoint_telemetry'
        AND n.asset_version = a.version AND n.revoked_at IS NULL
        AND n.consumed_at IS NOT NULL AND s.revoked_at IS NULL
        AND s.credential_expires_at > {m}.matched_at
        AND s.id = {m}.source_id AND e.id = {m}.event_id
        AND e.received_at = {m}.received_at AND e.severity = 'warning'
        AND (({m}.fixture_type = 'lab_auth_review' AND e.event_type = 'authentication_test_failed')
        OR ({m}.fixture_type = 'lab_integrity_review' AND e.event_type = 'integrity_test_failed')
        OR ({m}.fixture_type = 'lab_endpoint_policy_review'
            AND e.event_type = 'policy_test_failed')))"""
    network = f"""EXISTS (SELECT 1 FROM network_events e
        JOIN network_sources s ON s.organization_id = e.organization_id
            AND s.asset_id = e.asset_id AND s.id = e.source_id
        JOIN assets a ON a.organization_id = e.organization_id AND a.id = e.asset_id
        JOIN asset_authorizations p ON p.organization_id = s.organization_id
            AND p.asset_id = s.asset_id AND p.id = s.authorization_id
        WHERE {shared_scope} AND p.scope = 'passive_network_monitoring'
        AND s.asset_version = a.version AND s.revoked_at IS NULL
        AND s.credential_expires_at > {m}.matched_at
        AND s.id = {m}.source_id AND e.id = {m}.event_id
        AND e.received_at = {m}.received_at
        AND (({m}.fixture_type = 'lab_network_policy_review'
            AND e.event_type = 'policy_test_failed' AND e.severity = 'warning')
        OR ({m}.fixture_type = 'lab_dns_review'
            AND e.event_type = 'dns_sample' AND e.severity = 'info')
        OR ({m}.fixture_type = 'lab_tls_review'
            AND e.event_type = 'tls_sample' AND e.severity = 'info')))"""
    op.execute(f"""CREATE POLICY intelligence_match_insert ON {m}
        FOR INSERT WITH CHECK (({human}) AND matched_by = {user}
        AND matched_at BETWEEN transaction_timestamp() AND statement_timestamp()
        AND EXISTS (SELECT 1 FROM intelligence_indicators i
            WHERE i.organization_id = {m}.organization_id
            AND i.fixture_type = {m}.fixture_type AND i.id = {m}.indicator_id
            AND i.enabled AND i.created_at <= {m}.matched_at AND i.expires_at > {m}.matched_at
            AND NOT EXISTS (SELECT 1 FROM intelligence_indicators newer
                WHERE newer.organization_id = i.organization_id
                AND newer.fixture_type = i.fixture_type AND newer.revision > i.revision))
        AND ({endpoint} OR {network}))""")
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
    codes = ", ".join(f"'{code}'" for code in PERMISSIONS)
    op.execute(f"DELETE FROM role_permissions WHERE permission_code IN ({codes})")
    op.execute(f"DELETE FROM permissions WHERE code IN ({codes})")
    op.drop_table("intelligence_matches")
    op.drop_table("intelligence_indicators")
