-- Per-tenant attestation policy (#572). A missing row means every setting is off.
-- Like the other tenant_* settings tables, its RLS policy comes from
-- schema-rls.sql when FIDES_RLS_ENABLED applies it; forcing RLS here would hide
-- a stored setting from every request when RLS is off (no app.current_org).
CREATE TABLE IF NOT EXISTS tenant_attestation_settings (
    org_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    strict_attestation_schemas BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE ON tenant_attestation_settings TO fides_app;
    END IF;
END $$;
