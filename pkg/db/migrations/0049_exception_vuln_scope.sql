-- Vulnerability risk acceptance (#591): a control_exceptions row with
-- vuln_id <> '' accepts a vulnerability. It is not a control waiver.
-- package_purl '' = any package; environment_id NULL = any environment.
ALTER TABLE control_exceptions ADD COLUMN IF NOT EXISTS vuln_id VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE control_exceptions ADD COLUMN IF NOT EXISTS package_purl VARCHAR(512) NOT NULL DEFAULT '';
ALTER TABLE control_exceptions ADD COLUMN IF NOT EXISTS environment_id UUID REFERENCES environments(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS idx_control_exceptions_vuln ON control_exceptions (org_id, vuln_id) WHERE vuln_id <> '';
