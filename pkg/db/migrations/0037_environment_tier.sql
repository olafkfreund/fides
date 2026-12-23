-- An environment's lifecycle tier: production, staging or dev (#586).
--
-- environments.type is the runtime (k8s, ecs, lambda, ...), not the stage, and
-- nothing else marked production. Remediation SLAs and the exposure view need
-- to know which environments are production, so the tier is set explicitly.
--
-- NULL means unset. Existing environments stay unset: the tier is never
-- inferred from the type, the name or the tags.
ALTER TABLE environments ADD COLUMN IF NOT EXISTS tier TEXT;

-- Postgres has no ADD CONSTRAINT IF NOT EXISTS. Match on the table as well as
-- the name: another schema's environments table may already have one.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                 WHERE conname = 'environments_tier_check'
                   AND conrelid = 'environments'::regclass) THEN
    ALTER TABLE environments ADD CONSTRAINT environments_tier_check
      CHECK (tier IN ('production', 'staging', 'dev'));
  END IF;
END $$;
