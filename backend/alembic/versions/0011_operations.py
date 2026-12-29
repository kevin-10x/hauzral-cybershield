from alembic import op

revision = "0011_operations"
down_revision = "0010_threat_intelligence"


def upgrade():
    op.execute("""CREATE TABLE operations_journal (
    organization_id uuid REFERENCES organizations(id), record_id uuid, version integer,
    actor_id uuid NOT NULL REFERENCES users(id), action varchar(40) NOT NULL,
    data jsonb NOT NULL, at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(organization_id,record_id,version),
    CONSTRAINT ck_operations_journal_version CHECK (version between 1 and 200))""")
    op.execute("ALTER TABLE operations_journal ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE operations_journal FORCE ROW LEVEL SECURITY")
    scope = """organization_id = nullif(current_setting('cs.tenant_id',true),'')::uuid
    AND EXISTS (SELECT 1 FROM memberships m WHERE
    m.organization_id=operations_journal.organization_id
    AND m.user_id=nullif(current_setting('cs.user_id',true),'')::uuid
    AND m.role_name IN ('owner','admin','analyst','auditor'))"""
    op.execute(f"CREATE POLICY journal_read ON operations_journal FOR SELECT USING ({scope})")
    op.execute(f"""CREATE POLICY journal_write ON operations_journal FOR INSERT
    WITH CHECK ({scope} AND actor_id=nullif(current_setting('cs.user_id',true),'')::uuid
    AND EXISTS (SELECT 1 FROM memberships m WHERE
    m.organization_id=operations_journal.organization_id
    AND m.user_id=operations_journal.actor_id AND m.role_name IN ('owner','admin','analyst')))""")


def downgrade():
    op.drop_table("operations_journal")
