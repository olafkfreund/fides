-- Public vulnerability feeds (CISA KEV, FIRST EPSS; OSV later), issue #583.
-- These tables hold public data that every tenant shares: they are global,
-- have no org_id, and are deliberately NOT listed in schema-rls.sql.
-- Only pkg/vulnfeed writes them; no API, CLI or MCP handler does.
CREATE TABLE IF NOT EXISTS vuln_feed_state (
    feed VARCHAR(32) PRIMARY KEY,           -- 'kev' | 'epss' | 'osv:<Ecosystem>'
    revision VARCHAR(128) NOT NULL,         -- KEV catalogVersion, EPSS score_date
    imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    row_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kev_entries (
    cve_id VARCHAR(32) PRIMARY KEY,
    vendor VARCHAR(255) NOT NULL DEFAULT '',
    product VARCHAR(255) NOT NULL DEFAULT '',
    date_added DATE,
    due_date DATE,
    known_ransomware BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id VARCHAR(32) PRIMARY KEY,
    score NUMERIC(6,5) NOT NULL,
    percentile NUMERIC(6,5) NOT NULL,
    score_date DATE NOT NULL
);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_feed_state, kev_entries, epss_scores TO fides_app;
    END IF;
END $$;
