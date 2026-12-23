-- Approvals become an append-only, per-trail hash chain (#571). Rows recorded
-- before this migration keep entry_hash NULL: legacy, unchained, undigested.
ALTER TABLE trail_approvals DROP CONSTRAINT IF EXISTS trail_approvals_trail_id_approved_by_key;

ALTER TABLE trail_approvals
    ADD COLUMN IF NOT EXISTS action VARCHAR(10) NOT NULL DEFAULT 'approve',
    ADD COLUMN IF NOT EXISTS artifact_digests TEXT[],
    ADD COLUMN IF NOT EXISTS prev_hash VARCHAR(64),
    ADD COLUMN IF NOT EXISTS entry_hash VARCHAR(64);

-- Chain order is created_at, id. A legacy row with no time would sort after the
-- chain in ascending order, so it takes the epoch and sorts first. On a re-run
-- no row matches, so the append-only trigger never fires. FORCE RLS would hide
-- every row from the owner here (no tenant set), so lift it for the backfill
-- under the ALTER TABLE lock, as 0033 does.
DO $$
DECLARE
    was_forced BOOLEAN;
BEGIN
    SELECT relforcerowsecurity INTO was_forced FROM pg_class WHERE oid = 'trail_approvals'::regclass;
    IF was_forced THEN
        ALTER TABLE trail_approvals NO FORCE ROW LEVEL SECURITY;
    END IF;
    UPDATE trail_approvals SET created_at = 'epoch' WHERE created_at IS NULL;
    ALTER TABLE trail_approvals ALTER COLUMN created_at SET NOT NULL;
    IF was_forced THEN
        ALTER TABLE trail_approvals FORCE ROW LEVEL SECURITY;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_trail_approvals_chain ON trail_approvals(trail_id, created_at, id);

-- The app role owns the table, so REVOKE would not bind it; triggers do.
CREATE OR REPLACE FUNCTION fides_trail_approvals_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- The approval's trail must belong to its organization. Under RLS this also
    -- means the trail is visible wherever the approval is, so the parent check
    -- below cannot mistake a hidden trail for a deleted one.
    IF NOT EXISTS (SELECT 1 FROM trails t JOIN flows f ON f.id = t.flow_id
                    WHERE t.id = NEW.trail_id AND f.org_id = NEW.org_id) THEN
      RAISE EXCEPTION 'trail_approvals: trail % is not in organization %', NEW.trail_id, NEW.org_id;
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
    -- Only the FK cascade passes: it runs inside the RI trigger, after the parent row is gone.
    IF NOT EXISTS (SELECT 1 FROM trails WHERE id = OLD.trail_id)
       OR NOT EXISTS (SELECT 1 FROM organizations WHERE id = OLD.org_id) THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION 'trail_approvals is append-only';
END $$;

DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;
CREATE TRIGGER trail_approvals_append_only BEFORE INSERT OR UPDATE OR DELETE ON trail_approvals
    FOR EACH ROW EXECUTE FUNCTION fides_trail_approvals_append_only();

-- Row triggers do not fire for TRUNCATE, which would empty every tenant's history.
DROP TRIGGER IF EXISTS trail_approvals_no_truncate ON trail_approvals;
CREATE TRIGGER trail_approvals_no_truncate BEFORE TRUNCATE ON trail_approvals
    FOR EACH STATEMENT EXECUTE FUNCTION fides_trail_approvals_append_only();
