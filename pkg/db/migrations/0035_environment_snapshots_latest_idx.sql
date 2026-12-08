-- Latest-snapshot lookups (#579) order by (environment_id, created_at DESC NULLS LAST, id DESC).
CREATE INDEX IF NOT EXISTS idx_environment_snapshots_latest
    ON environment_snapshots (environment_id, created_at DESC NULLS LAST, id DESC);
