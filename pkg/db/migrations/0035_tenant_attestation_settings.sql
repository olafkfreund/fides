-- Per-tenant attestation policy (#572). A missing row means every setting is off.
CREATE TABLE IF NOT EXISTS tenant_attestation_settings (
    org_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    strict_attestation_schemas BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE tenant_attestation_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_attestation_settings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON tenant_attestation_settings;
CREATE POLICY tenant_isolation ON tenant_attestation_settings
    USING (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE ON tenant_attestation_settings TO fides_app;
    END IF;
END $$;
