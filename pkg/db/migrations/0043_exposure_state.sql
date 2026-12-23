-- Exposure episodes (#585): one open row per (environment, service, vulnerability,
-- package) currently running. The job closes rows; nothing deletes them.
CREATE TABLE IF NOT EXISTS exposure_state (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    environment_id UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    service_name VARCHAR(255) NOT NULL,
    vuln_id VARCHAR(128) NOT NULL,
    package_name VARCHAR(255) NOT NULL DEFAULT '',
    artifact_sha256 VARCHAR(64) NOT NULL,
    kev BOOLEAN NOT NULL DEFAULT false,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at TIMESTAMPTZ,
    last_snapshot_id UUID
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_exposure_open
    ON exposure_state (org_id, environment_id, service_name, vuln_id, package_name)
    WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_exposure_org_open
    ON exposure_state (org_id) WHERE closed_at IS NULL;

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE ON exposure_state TO fides_app;
    END IF;
END $$;

-- Background tenant discovery exposes only UUIDs. Component and finding
-- reads still require the tenant scope, like the tenant lookups made by outbox sinks.
CREATE TABLE IF NOT EXISTS vuln_match_orgs (
    org_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE
);

ALTER TABLE vuln_match_orgs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vuln_match_orgs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON vuln_match_orgs;
CREATE POLICY tenant_isolation ON vuln_match_orgs FOR SELECT
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid
        OR NULLIF(current_setting('app.current_org', true), '') IS NULL);
DROP POLICY IF EXISTS vuln_match_org_insert ON vuln_match_orgs;
-- Unset scope is allowed too: with FIDES_RLS_ENABLED=false, ingest writes are
-- unscoped and the register trigger must not fail them.
CREATE POLICY vuln_match_org_insert ON vuln_match_orgs FOR INSERT
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid
        OR NULLIF(current_setting('app.current_org', true), '') IS NULL);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT ON vuln_match_orgs TO fides_app;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION vuln_register_match_org() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    EXECUTE format('INSERT INTO %I.vuln_match_orgs (org_id) VALUES ($1) ON CONFLICT DO NOTHING', TG_TABLE_SCHEMA)
        USING NEW.org_id;
    RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS vuln_register_match_org ON sbom_components;
CREATE TRIGGER vuln_register_match_org AFTER INSERT ON sbom_components
    FOR EACH ROW EXECUTE FUNCTION vuln_register_match_org();
DROP TRIGGER IF EXISTS vuln_register_match_org ON vulnerability_findings;
CREATE TRIGGER vuln_register_match_org AFTER INSERT ON vulnerability_findings
    FOR EACH ROW EXECUTE FUNCTION vuln_register_match_org();

-- Backfill existing tenants: orgs with SBOMs or with scanner findings only.
DO $$
DECLARE
    sbom_forced BOOLEAN;
    findings_forced BOOLEAN;
BEGIN
    SELECT relforcerowsecurity INTO sbom_forced
        FROM pg_class WHERE oid = 'sbom_components'::regclass;
    SELECT relforcerowsecurity INTO findings_forced
        FROM pg_class WHERE oid = 'vulnerability_findings'::regclass;
    IF sbom_forced THEN
        ALTER TABLE sbom_components NO FORCE ROW LEVEL SECURITY;
    END IF;
    IF findings_forced THEN
        ALTER TABLE vulnerability_findings NO FORCE ROW LEVEL SECURITY;
    END IF;
    ALTER TABLE vuln_match_orgs NO FORCE ROW LEVEL SECURITY;
    INSERT INTO vuln_match_orgs (org_id)
    SELECT org_id FROM sbom_components
    UNION
    SELECT org_id FROM vulnerability_findings
    ON CONFLICT DO NOTHING;
    ALTER TABLE vuln_match_orgs FORCE ROW LEVEL SECURITY;
    IF sbom_forced THEN
        ALTER TABLE sbom_components FORCE ROW LEVEL SECURITY;
    END IF;
    IF findings_forced THEN
        ALTER TABLE vulnerability_findings FORCE ROW LEVEL SECURITY;
    END IF;
END $$;
