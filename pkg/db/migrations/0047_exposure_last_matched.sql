-- Record when the exposure match job last ran for a tenant (#588). NULL means never.
ALTER TABLE vuln_match_orgs ADD COLUMN IF NOT EXISTS last_matched_at TIMESTAMPTZ;

-- Unlike the SELECT and INSERT policies, an update needs the tenant scope: the
-- job always runs scoped.
DROP POLICY IF EXISTS vuln_match_org_update ON vuln_match_orgs;
CREATE POLICY vuln_match_org_update ON vuln_match_orgs FOR UPDATE
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT UPDATE ON vuln_match_orgs TO fides_app;
    END IF;
END $$;
