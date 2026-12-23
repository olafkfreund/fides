-- Rollback for migrations/0035_trail_approval_chain.sql (#571). Run as the
-- table owner BEFORE deploying the reverted code: the old upsert needs the
-- unique constraint restored here. Discards approval history (export audit
-- packs first) and leaves every surviving row legacy, so a later upgrade
-- re-applies 0035 cleanly.
BEGIN;

-- FORCE ROW LEVEL SECURITY binds even the owner, and with no tenant set the
-- deletes below would see no rows. Lift it for this transaction only and
-- restore it at the end. An owner without FORCE is exempt from RLS.
CREATE TEMP TABLE fides_0035_rls ON COMMIT DROP AS
    SELECT relforcerowsecurity AS was_forced FROM pg_class WHERE oid = 'trail_approvals'::regclass;
ALTER TABLE trail_approvals NO FORCE ROW LEVEL SECURITY;

DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;
DROP TRIGGER IF EXISTS trail_approvals_no_truncate ON trail_approvals;
DROP FUNCTION IF EXISTS fides_trail_approvals_append_only();

-- A withdrawn identity must not read as approved to the old reader.
DELETE FROM trail_approvals t
 USING (SELECT DISTINCT ON (trail_id, approved_by) trail_id, approved_by, action
          FROM trail_approvals
         ORDER BY trail_id, approved_by, created_at DESC, id DESC) l
 WHERE l.action = 'revoke' AND t.trail_id = l.trail_id AND t.approved_by = l.approved_by;

-- One row per identity, the latest.
DELETE FROM trail_approvals a
 USING trail_approvals b
 WHERE a.trail_id = b.trail_id AND a.approved_by = b.approved_by
   AND (a.created_at, a.id) < (b.created_at, b.id);

DROP INDEX IF EXISTS idx_trail_approvals_chain;
ALTER TABLE trail_approvals
    DROP COLUMN IF EXISTS action,
    DROP COLUMN IF EXISTS artifact_digests,
    DROP COLUMN IF EXISTS prev_hash,
    DROP COLUMN IF EXISTS entry_hash,
    ALTER COLUMN created_at DROP NOT NULL;

ALTER TABLE trail_approvals
    ADD CONSTRAINT trail_approvals_trail_id_approved_by_key UNIQUE (trail_id, approved_by);

DELETE FROM schema_migrations WHERE version = '0035_trail_approval_chain.sql';

DO $$
BEGIN
  IF (SELECT was_forced FROM fides_0035_rls) THEN
    ALTER TABLE trail_approvals FORCE ROW LEVEL SECURITY;
  END IF;
END $$;

COMMIT;
