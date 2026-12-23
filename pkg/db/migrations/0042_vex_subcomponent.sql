-- VEX statements (#587): a component purl lives in subcomponent, product is the
-- artifact digest or '' (org-wide).
ALTER TABLE vex_statements ADD COLUMN IF NOT EXISTS subcomponent VARCHAR(512) NOT NULL DEFAULT '';
ALTER TABLE vex_statements ADD COLUMN IF NOT EXISTS source VARCHAR(20) NOT NULL DEFAULT 'api';

-- ALTER TABLE holds an exclusive lock until the migration commits, so the table
-- owner can lift FORCE to move the purl products.
DO $$
DECLARE
    was_forced BOOLEAN;
BEGIN
    SELECT relforcerowsecurity INTO was_forced
        FROM pg_class WHERE oid = 'vex_statements'::regclass;
    IF was_forced THEN
        ALTER TABLE vex_statements NO FORCE ROW LEVEL SECURITY;
    END IF;
    UPDATE vex_statements SET subcomponent = product, product = ''
        WHERE product LIKE 'pkg:%' AND subcomponent = '';
    IF was_forced THEN
        ALTER TABLE vex_statements FORCE ROW LEVEL SECURITY;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_vex_latest
    ON vex_statements (org_id, cve_id, product, subcomponent, created_at DESC, id DESC);
