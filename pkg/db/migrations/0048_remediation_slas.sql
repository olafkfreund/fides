-- Remediation SLA days per severity (#589). No row, or a NULL, means no SLA.
CREATE TABLE IF NOT EXISTS remediation_slas (
    org_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    critical_days INTEGER CHECK (critical_days BETWEEN 1 AND 3650),
    high_days INTEGER CHECK (high_days BETWEEN 1 AND 3650),
    medium_days INTEGER CHECK (medium_days BETWEEN 1 AND 3650),
    low_days INTEGER CHECK (low_days BETWEEN 1 AND 3650),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by VARCHAR(255) NOT NULL DEFAULT ''
);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE ON remediation_slas TO fides_app;
    END IF;
END $$;
