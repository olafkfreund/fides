-- CRA triage candidates (#593): a KEV exposure in production waits here for a
-- human to confirm awareness or dismiss. A candidate is not a case.
CREATE TABLE IF NOT EXISTS cra_candidates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    exposures JSONB NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'dismissed', 'confirmed')),
    detected_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_at TIMESTAMPTZ,
    decided_by JSONB,
    decision_reason TEXT,
    case_id UUID,
    UNIQUE (org_id, vuln_id),
    FOREIGN KEY (org_id, case_id) REFERENCES cra_cases(org_id, id) ON DELETE SET NULL (case_id)
);

ALTER TABLE cra_candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE cra_candidates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON cra_candidates;
CREATE POLICY tenant_isolation ON cra_candidates
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE ON cra_candidates TO fides_app;
    END IF;
END $$;
