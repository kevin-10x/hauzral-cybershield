"""Versioned synthetic detection rules and evidence-linked alerts."""

import sqlalchemy as sa

from alembic import op

revision = "0007_detection_alerts"
down_revision = "0006_security_events"
branch_labels = None
depends_on = None

PERMISSIONS = {
    "detections:read": ["owner", "admin", "analyst", "auditor"],
    "detections:manage": ["owner", "admin"],
    "detections:evaluate": ["owner", "admin", "analyst"],
    "alerts:triage": ["owner", "admin", "analyst"],
}

TABLES = ("detection_rules", "detection_rule_revisions", "security_alerts", "alert_evidence")


def upgrade():
    op.execute(
        "CREATE TABLE detection_rules ( "
        "id UUID NOT NULL, "
        "organization_id UUID NOT NULL, "
        "created_by UUID NOT NULL, "
        "created_at TIMESTAMP WITH TIME ZONE NOT NULL, "
        "current_version INTEGER NOT NULL, "
        "CONSTRAINT pk_detection_rules PRIMARY KEY (id), "
        "CONSTRAINT uq_detection_rules_organization_id UNIQUE (organization_id, id), "
        "CONSTRAINT ck_detection_rules_version CHECK (current_version BETWEEN 1 AND "
        "20), "
        "CONSTRAINT fk_detection_rules_organization_id_organizations FOREIGN "
        "KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE, "
        "CONSTRAINT fk_detection_rules_created_by_users FOREIGN KEY(created_by) "
        "REFERENCES users (id) "
        ") "
    )
    op.execute(
        "CREATE TABLE detection_rule_revisions ( "
        "organization_id UUID NOT NULL, "
        "rule_id UUID NOT NULL, "
        "revision INTEGER NOT NULL, "
        "name VARCHAR(100) NOT NULL, "
        "event_type VARCHAR(40), "
        "event_severity VARCHAR(10), "
        "window_minutes INTEGER NOT NULL, "
        "threshold INTEGER NOT NULL, "
        "alert_severity VARCHAR(10) NOT NULL, "
        "enabled BOOLEAN NOT NULL, "
        "created_by UUID NOT NULL, "
        "created_at TIMESTAMP WITH TIME ZONE NOT NULL, "
        "CONSTRAINT pk_detection_rule_revisions PRIMARY KEY (organization_id, "
        "rule_id, revision), "
        "CONSTRAINT fk_detection_rule_revisions_organization_id_detection_rules "
        "FOREIGN KEY(organization_id, rule_id) REFERENCES detection_rules "
        "(organization_id, id) ON DELETE CASCADE, "
        "CONSTRAINT ck_detection_rule_revisions_revision CHECK (revision BETWEEN 1 "
        "AND 20), "
        "CONSTRAINT ck_detection_rule_revisions_window CHECK (window_minutes IN "
        "(5,15,60)), "
        "CONSTRAINT ck_detection_rule_revisions_threshold CHECK (threshold BETWEEN 1 "
        "AND 20), "
        "CONSTRAINT ck_detection_rule_revisions_event_type CHECK (event_type IS NULL "
        "OR event_type IN ('authentication_test_passed', "
        "'authentication_test_failed', 'integrity_test_passed', "
        "'integrity_test_failed', 'policy_test_passed', 'policy_test_failed')), "
        "CONSTRAINT ck_detection_rule_revisions_event_severity CHECK (event_severity "
        "IS NULL OR event_severity IN ('info','warning')), "
        "CONSTRAINT ck_detection_rule_revisions_predicate CHECK (event_type IS NOT "
        "NULL OR event_severity IS NOT NULL), "
        "CONSTRAINT ck_detection_rule_revisions_compatible CHECK (event_type IS NULL "
        "OR event_severity IS NULL OR (RIGHT(event_type, 7) = '_passed' AND "
        "event_severity = 'info') OR (RIGHT(event_type, 7) = '_failed' AND "
        "event_severity = 'warning')), "
        "CONSTRAINT ck_detection_rule_revisions_alert_severity CHECK (alert_severity "
        "IN ('low','medium','high')), "
        "CONSTRAINT fk_detection_rule_revisions_created_by_users FOREIGN "
        "KEY(created_by) REFERENCES users (id) "
        ") "
    )
    op.execute(
        "CREATE TABLE security_alerts ( "
        "id UUID NOT NULL, "
        "organization_id UUID NOT NULL, "
        "asset_id UUID NOT NULL, "
        "rule_id UUID NOT NULL, "
        "rule_version INTEGER NOT NULL, "
        "bucket_start TIMESTAMP WITH TIME ZONE NOT NULL, "
        "bucket_end TIMESTAMP WITH TIME ZONE NOT NULL, "
        "matched_count INTEGER NOT NULL, "
        "created_at TIMESTAMP WITH TIME ZONE NOT NULL, "
        "evaluated_by UUID NOT NULL, "
        "state VARCHAR(16) NOT NULL, "
        "version INTEGER NOT NULL, "
        "acknowledged_at TIMESTAMP WITH TIME ZONE, "
        "acknowledged_by UUID, "
        "resolved_at TIMESTAMP WITH TIME ZONE, "
        "resolved_by UUID, "
        "CONSTRAINT pk_security_alerts PRIMARY KEY (id), "
        "CONSTRAINT fk_security_alerts_organization_id_detection_rule_revisions "
        "FOREIGN KEY(organization_id, rule_id, rule_version) REFERENCES "
        "detection_rule_revisions (organization_id, rule_id, revision), "
        "CONSTRAINT fk_security_alerts_organization_id_assets FOREIGN "
        "KEY(organization_id, asset_id) REFERENCES assets (organization_id, id), "
        "CONSTRAINT uq_security_alerts_organization_id UNIQUE (organization_id, "
        "asset_id, id), "
        "CONSTRAINT uq_security_alerts_window UNIQUE (organization_id, "
        "rule_id, rule_version, asset_id, bucket_start), "
        "CONSTRAINT ck_security_alerts_window CHECK (bucket_end > bucket_start), "
        "CONSTRAINT ck_security_alerts_count CHECK (matched_count BETWEEN 1 AND "
        "10000), "
        "CONSTRAINT ck_security_alerts_version CHECK (version BETWEEN 1 AND 3), "
        "CONSTRAINT ck_security_alerts_state CHECK ((state = 'open' AND version = 1 "
        "AND acknowledged_at IS NULL AND acknowledged_by IS NULL AND resolved_at IS "
        "NULL AND resolved_by IS NULL) OR (state = 'acknowledged' AND version = 2 AND "
        "acknowledged_at IS NOT NULL AND acknowledged_by IS NOT NULL AND resolved_at "
        "IS NULL AND resolved_by IS NULL) OR (state = 'resolved' AND version = 3 AND "
        "acknowledged_at IS NOT NULL AND acknowledged_by IS NOT NULL AND resolved_at "
        "IS NOT NULL AND resolved_by IS NOT NULL)), "
        "CONSTRAINT ck_security_alerts_chronology CHECK ((acknowledged_at IS NULL OR "
        "acknowledged_at >= created_at) AND (resolved_at IS NULL OR resolved_at >= "
        "acknowledged_at)), "
        "CONSTRAINT fk_security_alerts_evaluated_by_users FOREIGN KEY(evaluated_by) "
        "REFERENCES users (id), "
        "CONSTRAINT fk_security_alerts_acknowledged_by_users FOREIGN "
        "KEY(acknowledged_by) REFERENCES users (id), "
        "CONSTRAINT fk_security_alerts_resolved_by_users FOREIGN KEY(resolved_by) "
        "REFERENCES users (id) "
        ") "
    )
    op.execute(
        "CREATE INDEX ix_security_alerts_org_created ON security_alerts "
        "(organization_id, created_at, id) "
    )
    op.execute(
        "CREATE INDEX ix_security_alerts_org_state ON security_alerts (organization_id, state) "
    )
    op.execute(
        "CREATE TABLE alert_evidence ( "
        "alert_id UUID NOT NULL, "
        "event_id UUID NOT NULL, "
        "organization_id UUID NOT NULL, "
        "asset_id UUID NOT NULL, "
        "agent_id UUID NOT NULL, "
        "event_type VARCHAR(40) NOT NULL, "
        "severity VARCHAR(10) NOT NULL, "
        "received_at TIMESTAMP WITH TIME ZONE NOT NULL, "
        "CONSTRAINT pk_alert_evidence PRIMARY KEY (alert_id, event_id), "
        "CONSTRAINT fk_alert_evidence_organization_id_security_alerts FOREIGN "
        "KEY(organization_id, asset_id, alert_id) REFERENCES security_alerts "
        "(organization_id, asset_id, id) ON DELETE CASCADE, "
        "CONSTRAINT ck_alert_evidence_event_type CHECK (event_type IN "
        "('authentication_test_passed', 'authentication_test_failed', "
        "'integrity_test_passed', 'integrity_test_failed', 'policy_test_passed', "
        "'policy_test_failed')), "
        "CONSTRAINT ck_alert_evidence_severity CHECK ((RIGHT(event_type, 7) = "
        "'_passed' AND severity = 'info') OR (RIGHT(event_type, 7) = '_failed' AND "
        "severity = 'warning')) "
        ") "
    )
    tenant = "NULLIF(current_setting('cs.tenant_id', true), '')::uuid"
    user = "NULLIF(current_setting('cs.user_id', true), '')::uuid"
    human = f"organization_id = {tenant} AND {user} IS NOT NULL"
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY {table}_read ON {table} FOR SELECT USING ({human})")
    op.execute(
        "CREATE POLICY rules_insert ON detection_rules FOR INSERT "
        f"WITH CHECK ({human} AND created_by = {user} AND current_version = 1)"
    )
    op.execute(
        f"CREATE POLICY rules_update ON detection_rules FOR UPDATE USING ({human}) "
        f"WITH CHECK ({human})"
    )
    op.execute(
        "CREATE POLICY revisions_insert ON detection_rule_revisions FOR INSERT "
        f"WITH CHECK ({human} AND created_by = {user} AND EXISTS ("
        "SELECT 1 FROM detection_rules r WHERE "
        "r.organization_id = detection_rule_revisions.organization_id "
        "AND r.id = detection_rule_revisions.rule_id "
        "AND r.current_version = detection_rule_revisions.revision))"
    )
    op.execute(
        "CREATE POLICY alerts_insert ON security_alerts FOR INSERT "
        f"WITH CHECK ({human} AND evaluated_by = {user} AND state = 'open')"
    )
    op.execute(
        f"CREATE POLICY alerts_update ON security_alerts FOR UPDATE USING ({human} "
        "AND state IN ('open','acknowledged')) "
        f"WITH CHECK ({human} AND ((state = 'acknowledged' AND acknowledged_by = {user}) "
        f"OR (state = 'resolved' AND resolved_by = {user})))"
    )
    # Snapshot provenance is verified against the exact retained event at write time.
    # No FK to security_events, so Phase 6 retention can still delete its eligible row.
    op.execute(
        "CREATE POLICY evidence_insert ON alert_evidence FOR INSERT "
        f"WITH CHECK ({human} AND EXISTS (SELECT 1 FROM security_events e WHERE "
        "e.organization_id = alert_evidence.organization_id "
        "AND e.asset_id = alert_evidence.asset_id AND e.id = alert_evidence.event_id "
        "AND e.agent_id = alert_evidence.agent_id AND e.event_type = alert_evidence.event_type "
        "AND e.severity = alert_evidence.severity AND e.received_at = alert_evidence.received_at) "
        "AND EXISTS (SELECT 1 FROM security_alerts a WHERE "
        "a.organization_id = alert_evidence.organization_id "
        "AND a.asset_id = alert_evidence.asset_id "
        "AND a.id = alert_evidence.alert_id AND a.state = 'open' "
        "AND alert_evidence.received_at >= a.bucket_start "
        "AND alert_evidence.received_at < a.bucket_end))"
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
    for table in reversed(TABLES):
        op.drop_table(table)
