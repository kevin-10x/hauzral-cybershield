"""Protect journal lineage and sensitive actions independently of route handlers."""

from alembic import op

revision = "0012_hardening"
down_revision = "0011_operations"


def upgrade():
    op.execute("""CREATE POLICY operations_sensitive ON public.operations_journal
    AS RESTRICTIVE FOR INSERT WITH CHECK (
      EXISTS (SELECT 1 FROM public.memberships m JOIN public.users u ON u.id=m.user_id
        WHERE m.organization_id=operations_journal.organization_id AND u.active
        AND m.user_id=operations_journal.actor_id
        AND CASE
          WHEN data->>'kind' IN ('billing','policy') THEN m.role_name='owner'
          WHEN action IN ('approve','deny','rollback','record_gap','attest_review')
            THEN m.role_name IN ('owner','admin')
          ELSE m.role_name IN ('owner','admin','analyst') END))""")
    op.execute("""CREATE POLICY operations_private ON public.operations_journal
    AS RESTRICTIVE FOR SELECT USING (
      data->>'kind' <> 'billing' OR EXISTS (
        SELECT 1 FROM public.memberships m WHERE
        m.organization_id=operations_journal.organization_id
        AND m.user_id=nullif(current_setting('cs.user_id',true),'')::uuid
        AND m.role_name IN ('owner','admin')))""")
    op.execute("""CREATE FUNCTION public.cs_journal_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
    DECLARE prev jsonb;
    BEGIN
      IF NEW.version=1 THEN
        IF NOT coalesce(CASE NEW.action
          WHEN 'review_email' THEN NEW.data->>'kind'='email'
          WHEN 'baseline' THEN NEW.data->>'kind'='file'
          WHEN 'open' THEN NEW.data->>'kind'='incident'
          WHEN 'subscribe' THEN NEW.data->>'kind'='billing'
          WHEN 'assess' THEN NEW.data->>'kind'='posture'
          WHEN 'enforce_mfa' THEN NEW.data->>'kind'='policy'
          ELSE false END,false) THEN
            RAISE EXCEPTION 'Invalid initial operation' USING ERRCODE='23514';
        END IF;
      ELSE
        SELECT data INTO prev FROM public.operations_journal
        WHERE organization_id=NEW.organization_id AND record_id=NEW.record_id
        AND version=NEW.version-1;
        IF prev IS NULL OR prev->>'kind' IS DISTINCT FROM NEW.data->>'kind'
          OR prev->'baseline' IS DISTINCT FROM NEW.data->'baseline'
          OR prev->'source' IS DISTINCT FROM NEW.data->'source'
          OR prev->'evidence' IS DISTINCT FROM NEW.data->'evidence'
          OR (prev->>'kind'='billing' AND
            (prev - ARRAY['state','expires','merchant','checkout']) IS DISTINCT FROM
            (NEW.data - ARRAY['state','expires','merchant','checkout']))
          OR (NEW.action IN ('approve','deny') AND
            (prev->'playbook'->>'requested_by' IS NULL OR
             prev->'playbook'->>'requested_by'=NEW.actor_id::text))
          OR (NEW.action IN ('verify','reject') AND
            (prev->'analysis'->>'author' IS NULL OR
             prev->'analysis'->>'author'=NEW.actor_id::text))
        THEN RAISE EXCEPTION 'Invalid journal transition' USING ERRCODE='23514';
        END IF;
      END IF;
      RETURN NEW;
    END $$""")
    op.execute("""CREATE TRIGGER cs_journal_guard BEFORE INSERT ON public.operations_journal
      FOR EACH ROW EXECUTE FUNCTION public.cs_journal_guard()""")


def downgrade():
    op.execute("DROP TRIGGER cs_journal_guard ON public.operations_journal")
    op.execute("DROP FUNCTION public.cs_journal_guard()")
    op.execute("DROP POLICY operations_private ON public.operations_journal")
    op.execute("DROP POLICY operations_sensitive ON public.operations_journal")
