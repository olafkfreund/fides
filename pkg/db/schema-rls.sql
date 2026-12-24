-- Fides Row-Level Security (RLS) — OPT-IN tenant-isolation backstop (H2)
--
-- This is defense-in-depth UNDER the application-layer org scoping. Do NOT apply
-- it until the application sets the `app.current_org` GUC on every database
-- session, otherwise all queries will return zero rows.
--
-- Application wiring required before enabling:
--   Every tenant-scoped query must run on a connection where app.current_org is
--   set to the authenticated principal's org. Use the helpers in pkg/db:
--     - db.ScopedConn(ctx, pool, org)  -> pins a conn with the GUC set (request scope)
--     - db.WithOrgScope(ctx, pool, org, fn) -> tx with SET LOCAL (self-contained work)
--   These are proven against this schema by pkg/db's RLS integration test
--   (TestScopedConnEnforcesTenantIsolationIntegration), which runs in CI.
--
-- The DB role the app connects as must NOT be a superuser or have BYPASSRLS,
-- or these policies are ignored. Create a least-privilege application role:
--
--   CREATE ROLE fides_app LOGIN PASSWORD '...' NOSUPERUSER NOBYPASSRLS;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO fides_app;
--   GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO fides_app;
--   GRANT CREATE, USAGE ON SCHEMA public TO fides_app;
--   GRANT <table owner> TO fides_app;
--
-- The last two grants are not optional, because the serving role is also the
-- role that applies this file on boot: CREATE FUNCTION below needs CREATE on
-- the schema, and ALTER TABLE ... ENABLE ROW LEVEL SECURITY needs ownership of
-- every table. Without them the server dies with "permission denied for schema
-- public", then with "must be owner of table tenant_auth_configs" -- so an
-- operator following an earlier version of this recipe hit one fatal error,
-- fixed it as instructed, and hit the next. charts/fides/templates/
-- sql-configmap.yaml has always had all four; only this comment was short.

-- Helper: read the current tenant from the session GUC as a uuid.
CREATE OR REPLACE FUNCTION fides_current_org() RETURNS uuid
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.current_org', true), '')::uuid
$$;

-- Apply RLS to every table that carries a direct org_id column.
DO $$
DECLARE
  t text;
  tenant_tables text[] := ARRAY[
    'tenant_auth_configs',
    'tenant_storage_settings',
    'tenant_vault_settings',
    'tenant_llm_settings',
    'flows',
    'artifacts',
    'attestation_types',
    'environments',
    'policies',
    'system_audit_logs',
    'users',
    'sso_group_mappings',
    'tenant_webhooks',
    'tenant_git_providers',
    'tenant_servicenow_settings',
    'tenant_slack_settings',
    'tenant_attestation_settings',
    'controls',
    'trail_approvals',
    'logical_environments',
    'remediation_actions',
    'change_control_links',
    'deployment_anchors',
    -- Added once a gate existed to notice they were missing
    -- (TestEveryOrgScopedTableHasAnRLSPolicyIntegration, #497). Every one is
    -- read only from pkg/api request handlers -- none is touched by the events
    -- dispatcher, the auth path or a startup job -- so a policy cannot hide a
    -- row from a connection that has no tenant set. That is the property that
    -- decides whether a table belongs here; see the DISABLE block at the end of
    -- this file for the three where it does not hold.
    'artifact_vulnerabilities',
    'vulnerability_findings',
    'control_exceptions',
    'sbom_components',
    'service_owners',
    'trail_anchors',
    'training_records',
    'vex_statements',
    'exposure_state',
    'cra_candidates',
    'remediation_slas'
  ];
  -- NOTE: integration_events is deliberately NOT in this list. It is a system
  -- outbox that the background events dispatcher drains across ALL tenants on a
  -- non-request connection (no app.current_org), so RLS would hide every row and
  -- break delivery. Tenant-facing reads of it are scoped by org_id in the query.
  --
  -- service_accounts and service_account_keys are ALSO deliberately excluded (see
  -- the DISABLE/DROP block at the end of this file). The authentication path looks
  -- a key up by its public prefix on a non-request connection, BEFORE the tenant
  -- is known, so RLS (no app.current_org yet) would hide every row and no
  -- portal-issued API key could ever authenticate. Isolation for these tables is
  -- enforced in-query: every management handler filters by org_id.
BEGIN
  FOREACH t IN ARRAY tenant_tables LOOP
    -- The chart's pre-upgrade seed job runs this before the server has migrated.
    IF to_regclass(t) IS NULL THEN CONTINUE; END IF;
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format($f$
      CREATE POLICY tenant_isolation ON %I
        USING (org_id = fides_current_org())
        WITH CHECK (org_id = fides_current_org())
    $f$, t);
  END LOOP;
END $$;

-- Tables scoped indirectly (via a parent's org_id). Their policy references the
-- parent by foreign key; because the parent table is itself RLS-protected, the
-- subquery `SELECT id FROM parent` already returns only the current tenant's
-- rows, so the isolation chains automatically (flows -> trails -> attestations
-- -> llm_assessments/evidence_attachments; environments -> environment_snapshots
-- -> snapshot_artifacts; environments -> environment_mcp_servers).
DO $$
DECLARE
  rec record;
  child_tables jsonb := '[
    {"tbl": "trails",                  "fk": "flow_id",        "parent": "flows"},
    {"tbl": "attestations",            "fk": "trail_id",       "parent": "trails"},
    {"tbl": "llm_assessments",         "fk": "attestation_id", "parent": "attestations"},
    {"tbl": "evidence_attachments",    "fk": "attestation_id", "parent": "attestations"},
    {"tbl": "environment_snapshots",   "fk": "environment_id", "parent": "environments"},
    {"tbl": "snapshot_artifacts",      "fk": "snapshot_id",    "parent": "environment_snapshots"},
    {"tbl": "environment_mcp_servers", "fk": "environment_id", "parent": "environments"},
    {"tbl": "environment_allowlist",   "fk": "environment_id", "parent": "environments"},
    {"tbl": "environment_policies",    "fk": "environment_id", "parent": "environments"},
    {"tbl": "logical_environment_members", "fk": "logical_id", "parent": "logical_environments"}
  ]'::jsonb;
BEGIN
  FOR rec IN SELECT * FROM jsonb_to_recordset(child_tables) AS x(tbl text, fk text, parent text) LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', rec.tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', rec.tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', rec.tbl);
    EXECUTE format($f$
      CREATE POLICY tenant_isolation ON %I
        USING (%I IN (SELECT id FROM %I))
        WITH CHECK (%I IN (SELECT id FROM %I))
    $f$, rec.tbl, rec.fk, rec.parent, rec.fk, rec.parent);
  END LOOP;
END $$;

-- The organizations root table: a session may only see its own org row.
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON organizations;
CREATE POLICY tenant_isolation ON organizations
  USING (id = fides_current_org())
  WITH CHECK (id = fides_current_org());

-- Exclude the service-account tables from RLS, and self-heal deployments that
-- applied an earlier version of this file (which put them under tenant_isolation
-- and broke API-key authentication — the pre-auth lookup runs with no
-- app.current_org set). Isolation for these tables is enforced in-query by every
-- management handler (WHERE org_id = ...); the auth lookup is intentionally
-- cross-tenant, keyed on the public prefix.
ALTER TABLE service_account_keys DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON service_account_keys;
ALTER TABLE service_accounts DISABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON service_accounts;
