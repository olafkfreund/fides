-- OSV advisories (issue #584). Public data every tenant shares: global, no
-- org_id, deliberately NOT listed in schema-rls.sql. Only pkg/vulnfeed writes.
-- An advisory can sit in several ecosystem dumps, so the keys include it.
CREATE TABLE IF NOT EXISTS osv_advisories (
    id VARCHAR(128) NOT NULL,
    ecosystem VARCHAR(32) NOT NULL,
    aliases TEXT[] NOT NULL DEFAULT '{}',
    summary TEXT NOT NULL DEFAULT '',
    severity VARCHAR(10) NOT NULL DEFAULT 'UNKNOWN',
    cvss NUMERIC(3,1),
    published TIMESTAMPTZ,
    modified TIMESTAMPTZ NOT NULL,
    withdrawn TIMESTAMPTZ,
    PRIMARY KEY (id, ecosystem)
);
CREATE TABLE IF NOT EXISTS osv_affected (
    advisory_id VARCHAR(128) NOT NULL,
    ecosystem VARCHAR(32) NOT NULL,
    package_name VARCHAR(512) NOT NULL,
    ranges JSONB NOT NULL DEFAULT '[]',
    versions TEXT[] NOT NULL DEFAULT '{}',
    FOREIGN KEY (advisory_id, ecosystem) REFERENCES osv_advisories (id, ecosystem) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_osv_affected_pkg ON osv_affected (ecosystem, package_name);
CREATE INDEX IF NOT EXISTS idx_osv_affected_advisory ON osv_affected (advisory_id, ecosystem);
CREATE INDEX IF NOT EXISTS idx_osv_advisories_aliases ON osv_advisories USING GIN (aliases);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON osv_advisories, osv_affected TO fides_app;
    END IF;
END $$;
