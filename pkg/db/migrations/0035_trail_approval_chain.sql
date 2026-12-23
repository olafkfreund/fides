-- Approvals become an append-only, per-trail hash chain (#571). Rows recorded
-- before this migration keep entry_hash NULL: legacy, unchained, undigested.
ALTER TABLE trail_approvals DROP CONSTRAINT IF EXISTS trail_approvals_trail_id_approved_by_key;

ALTER TABLE trail_approvals
    ADD COLUMN IF NOT EXISTS action VARCHAR(10) NOT NULL DEFAULT 'approve',
    ADD COLUMN IF NOT EXISTS artifact_digests TEXT[],
    ADD COLUMN IF NOT EXISTS prev_hash VARCHAR(64),
    ADD COLUMN IF NOT EXISTS entry_hash VARCHAR(64);

CREATE INDEX IF NOT EXISTS idx_trail_approvals_chain ON trail_approvals(trail_id, created_at, id);

-- The app role owns the table, so REVOKE would not bind it; a trigger does.
CREATE OR REPLACE FUNCTION fides_trail_approvals_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  -- Only the FK cascade passes: it runs inside the RI trigger, after the parent row is gone.
  IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1
     AND (NOT EXISTS (SELECT 1 FROM trails WHERE id = OLD.trail_id)
          OR NOT EXISTS (SELECT 1 FROM organizations WHERE id = OLD.org_id)) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'trail_approvals is append-only';
END $$;

DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;
CREATE TRIGGER trail_approvals_append_only BEFORE UPDATE OR DELETE ON trail_approvals
    FOR EACH ROW EXECUTE FUNCTION fides_trail_approvals_append_only();
