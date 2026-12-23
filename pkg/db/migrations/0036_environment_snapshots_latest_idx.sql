-- Latest-snapshot lookups (#579) order by (environment_id, created_at DESC NULLS LAST, id DESC).
CREATE INDEX IF NOT EXISTS idx_environment_snapshots_latest
    ON environment_snapshots (environment_id, created_at DESC NULLS LAST, id DESC);

-- First-sighting lookups (#579) match a runtime digest, including sightings
-- recorded before the artifact was registered (artifact_sha256 NULL).
CREATE INDEX IF NOT EXISTS idx_snapshot_artifacts_runtime_digest
    ON snapshot_artifacts (runtime_digest);
