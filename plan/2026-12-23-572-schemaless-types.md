---
status: approved
issue: 572
spec: spec/2026-12-23-572-schemaless-types.md
tiers:
  1: "heavy — migration with RLS and grants, plus an Admin-only tenant setting that gates a security verdict"
  2: "standard — a new integration test only; its red run is the check"
  3: "heavy — security: changes the stored compliance verdict that the change gate and admission trust"
  4: "standard — a new read-only endpoint and a CLI subcommand, each with its own test"
  5: "light — OpenAPI entries and documentation, checked by the OpenAPI tests, the parity script and greps"
  6: "light — gates only, no edits"
reviewers:
  - codex       # plan review (agent-team on)
  - codex-diff  # diff review (agent-team on)
files:
  - pkg/db/schema-rls.sql  # RLS for the settings table via ApplyRLS (codex-diff r1 F1; added under the owner pre-approval)
  - schema-rls.sql  # copy kept identical
  - charts/fides/files/schema-rls.sql  # copy kept identical
  - plan/2026-12-23-572-schemaless-types.md
  - pkg/db/migrations/0035_tenant_attestation_settings.sql  # the lead may renumber at merge
  - pkg/api/strict_schemas.go
  - pkg/api/strict_schemas_integration_test.go
  - pkg/api/server.go
  - pkg/api/ingest_handlers.go
  - pkg/api/auth_routes_test.go
  - pkg/api/attestation_schema_integration_test.go  # the migration helper's file list
  - pkg/api/swagger.go
  - cmd/cli/attestation_types.go
  - cmd/cli/main.go  # top-level help lists the subcommands (codex r1 F7)
  - cmd/cli/attestation_types_test.go
  - docs/UPGRADING.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/features.md
  - web/features.md
dependencies: []
---

# Plan: Schema-less attestation types no longer count as compliant

## Summary of the approved decisions

Today `evaluateAttestationTypeCompliance`
(`pkg/api/attestation_schema.go:306-328`) returns `compliant: true` when the
tenant has no `attestation_types` row for the type (`:314-316`).
`checkAttestationType` does the same for a row with no schema and no jq
rules (`:343-344`). Ingest stores that verdict (`ingest_handlers.go:212-217`).
The change gate (`change_gate.go:19-20`), the compliance API
(`compliance_handlers.go:48`) and admission (`pkg/admission/checker.go:48`)
all trust it.

**Base.** The branch is rebased onto `fix/569-reserved-attestation-types`
(`05d6e35`), so `isReservedAttestationType` (`pkg/api/reserved_types.go`)
is present for steps 3 and 4. #569 merges first.

Decisions (spec D1–D5):

- **D1:** a per-tenant setting, `strict_attestation_schemas`, off by
  default.
  - Stored in a new `tenant_attestation_settings` table and read and
    written through `GET` / `POST /api/v1/tenant/attestation-settings`,
    following `tenant_slack_settings` (`pkg/api/slack_config.go`,
    `server.go:153-154`).
  - **Schema-less** means no type row, or a row with `schema` NULL (not
    oversize) and no jq rules. A jq-only type is not schema-less.
  - When the setting is on, a schema-less ingest is stored with
    `is_compliant = false` and exactly one validation error:
    `Code: "schema_missing"`, with the message
    `no JSON Schema or jq rules are registered for attestation type "<type>"`.
  - An empty `type_name` gets no special case (codex r1 F3). It is
    schema-less unless the tenant registered a type named `""` with a
    schema or jq rules; the create handler accepts that name
    (`attestation_types.go:54-66`).
- **D2:** `GET /api/v1/attestation-types/schemaless` is open to any
  authenticated role. It returns
  `{"strict_attestation_schemas": bool, "types": [...]}`, one entry per
  non-exempt schema-less type in use, with these fields:
  - `type_name` and `registered`;
  - the `attestations` and `compliant_attestations` counts;
  - `trail_count`, and `trails`: up to 50 trail ids ordered by id, for
    trails on which the type is **met** today, i.e. `bool_and(is_compliant)`
    per trail and type, as the gate computes it. A trail where the type
    already fails is not listed;
  - `controls`: the keys of non-archived controls that require the type.

  The report lists **candidates, not a prediction** (codex r1 F2): a
  listed control changes verdict only if it is not waived and not already
  failing or missing another type. The OpenAPI description and
  `UPGRADING.md` say so.

  The CLI gets `fides attestation-type schemaless`. There is no MCP tool:
  it is not trivial, because `cmd/mcp/read_only_test.go:46` requires a
  classification for every tool.
- **D3:** the strict check runs **only in the ingest handler**, so the
  server's own writers (flags, ServiceNow, CRA, SoD, branch protection,
  attest fetch) never meet it. `strictSchemaExempt(t)` is
  `isReservedAttestationType(t) || t == "code.authorship"`. Ingest and the
  report both use it. `code.authorship` already has a built-in, fail-closed
  check (`ingest_handlers.go:219-233`). This is the smaller option: no
  schemas to write for the server's types.
- **D4:** the setting is read inside the ingest transaction. Stored rows
  are never rewritten.
  - **The boundary is the settings read** (codex r1 F1). An ingest that
    reads the setting after the Admin's `POST` commits applies it.
  - An ingest already in flight may have read the old value and commit
    after the `POST` returns, once it gets the trail's chain lock
    (`attestation_chain.go:72`). That window is one request long.
  - It is documented, not coordinated: a shared lock would serialize every
    ingest of a tenant.
  - The gate keeps reading the stored `bool_and(is_compliant)` for each
    type.
  - An old compliant schema-less attestation keeps a trail's type met until
    a new attestation of that type lands on that trail.
  - Turn the setting on only after every ingest replica runs the new image.
    Rollback keeps the stored value; clear it before rolling back if it
    must stay off after a later roll-forward (codex r1 F6).
- **D5:** a new top section in `docs/UPGRADING.md`, plus OpenAPI for the
  report and the settings pair. The CLI and features docs are updated in
  both `docs/` and `web/`.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 with the setting on, a schema-less ingest is stored non-compliant with an error naming the type | `TestIntegrationStrictAttestationSchemas` cases 2-4 | pre-merge |
| O2 with the setting off, verdicts are unchanged | `TestIntegrationStrictAttestationSchemas` case 1 and the existing `TestAttestationSchemaLifecycleIntegration` | pre-merge |
| O3 any role can read the schema-less report before turning the setting on | `TestIntegrationSchemalessReport` and the CLI unit test | pre-merge |
| O4 the setting never fails the server's own evidence | `TestIntegrationStrictAttestationSchemas` cases 6-7 | pre-merge |
| O5 stored verdicts are never rewritten | `TestIntegrationStrictAttestationSchemas` case 8 | pre-merge |

## Steps

1. **Storage and the settings endpoints.**
   - `pkg/db/migrations/0035_tenant_attestation_settings.sql` (new).
     `CREATE TABLE IF NOT EXISTS tenant_attestation_settings (org_id UUID
     PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
     strict_attestation_schemas BOOLEAN NOT NULL DEFAULT FALSE, updated_at
     TIMESTAMPTZ NOT NULL DEFAULT now())`. Then copy the RLS block shape
     of `0032_cra_cases.sql:107-127` for this one table:
     - `ENABLE` and `FORCE ROW LEVEL SECURITY`;
     - `DROP POLICY IF EXISTS tenant_isolation`, then `CREATE POLICY
       tenant_isolation`, `USING` and `WITH CHECK` on
       `org_id = NULLIF(current_setting('app.current_org', true), '')::uuid`;
     - `GRANT SELECT, INSERT, UPDATE ON tenant_attestation_settings TO
       fides_app` inside `IF EXISTS (SELECT FROM pg_roles WHERE rolname =
       'fides_app')`.
   - `pkg/api/strict_schemas.go` (new):
     - `strictAttestationSchemas(ctx, orgID) (bool, error)` runs
       `SELECT strict_attestation_schemas FROM tenant_attestation_settings
       WHERE org_id = $1` through `s.q(ctx)`. `sql.ErrNoRows` means false.
     - `handleGetAttestationSettings` returns
       `{"strict_attestation_schemas": bool}`.
     - `handleSaveAttestationSettings` decodes
       ``struct{ Strict *bool `json:"strict_attestation_schemas"` }``. A nil
       value is a 400, `strict_attestation_schemas is required`. It then
       upserts `INSERT … ON CONFLICT (org_id) DO UPDATE SET
       strict_attestation_schemas = EXCLUDED.strict_attestation_schemas,
       updated_at = now()`, logs one line
       (`tenant %s set strict_attestation_schemas=%t`), and returns 200 with
       the same JSON.
     - Both handlers follow `slack_config.go:9-58` (`principalOrg`,
       `internalError`, `badRequest`).
   - `pkg/api/server.go`: after `:154`, register
     `GET /api/v1/tenant/attestation-settings` (plain) and
     `POST /api/v1/tenant/attestation-settings` with
     `withMutationRole(auth.RoleAdmin, …)`.
   - `pkg/api/auth_routes_test.go:57`: add, next to the Slack entry,
     ``{"POST /api/v1/tenant/attestation-settings", "", `{"strict_attestation_schemas":true}`, adminOnly, 200, "tenant_attestation_settings", false}``.
   - `pkg/api/attestation_schema_integration_test.go:19`: append
     `"0035_tenant_attestation_settings.sql"` to the helper's file list.
   - `pkg/api/strict_schemas_integration_test.go` (new):
     `TestIntegrationAttestationSettings`.
     - A Viewer `GET` with no row returns false.
     - A Writer `POST` returns 403.
     - An Admin `POST` of `{}` returns 400. An Admin `POST` of `true`
       returns 200, and a `GET` then returns true.
     - The other tenant's `GET` still returns false (per-tenant).
   - In the same file, add `TestIntegrationAttestationSettingsRLS`,
     following `TestCRARemindersIntegration`
     (`cra_reminders_integration_test.go:19-70`).
     - Run `db.Migrate` and `db.ApplyRLS`.
     - The migration's grant (codex r1 F4). If `fides_app` does not exist,
       `CREATE ROLE fides_app NOLOGIN`, and register a cleanup that runs
       `DROP OWNED BY fides_app; DROP ROLE fides_app` only when the test
       created it.
       - Then execute the 0035 file text again: it is idempotent, and its
         `IF EXISTS` grant now fires.
       - Assert `has_table_privilege('fides_app',
         'tenant_attestation_settings', p)` for `SELECT`, `INSERT` and
         `UPDATE`.
       - No test in the repo references `fides_app` today, so nothing else
         depends on its absence.
     - Create a login role that is not a superuser, with
       `GRANT USAGE ON SCHEMA public` and `GRANT SELECT ON organizations`.
       Grant table access **only** through `GRANT fides_app TO <role>`, so
       the writes below exercise the migration's grant.
     - Use three orgs, A, B and C, none with a settings row.
     - Inside `db.WithOrgScope(A)`, insert A's row: it succeeds (grant and
       policy allow it).
     - Inside `db.WithOrgScope(B)`:
       - a `SELECT` of A's row returns no row;
       - an `INSERT` with `org_id = C` fails with `*pq.Error` code `42501`
         (an RLS `WITH CHECK` denial; C has no row, so no duplicate key is
         possible);
       - an `UPDATE … WHERE org_id = A` affects 0 rows.

   → verify by `go test -p 1 ./pkg/api/ ./pkg/db/ -run '^(TestIntegrationAttestationSettings|TestIntegrationAttestationSettingsRLS|TestEveryOrgScopedTableHasAnRLSPolicyIntegration|TestMutationAuthorizationIntegration)$' -count=1 -v -timeout 30m`
   with `FIDES_TEST_DB_DSN` set, plus
   `go test ./pkg/api -run '^TestMutationRouteInventory$' -count=1`.
   - Red, before the code: both new tests fail. The routes return 404 or
     405, and the table does not exist.
   - Check that the tests ran (`--- PASS`, not `--- SKIP`): without
     `FIDES_TEST_DB_DSN` they skip.
   - Green afterwards.

   Deps: none
   Traps:
   - Do not touch `schema.sql` or `0001_init.sql`: they are byte-identical
     and checked by a unit test.
   - Do not add the table to the three `schema-rls.sql` copies. The newer
     migrations (0032, 0033) carry their own RLS. Do confirm that
     `TestEveryOrgScopedTableHasAnRLSPolicyIntegration`
     (`pkg/db/rls_coverage_test.go:113`) still passes.
   - Tests that build their database from `schema.sql` only get the table
     through the helper list edited above.
   - `auth_routes_test.go` fails with "classify new route" if the `POST`
     is not listed.
   - The integration Postgres needs `-c fsync=off`, and gosec needs
     `GOTOOLCHAIN=go1.26.0`.
   - Heavy-step evidence: record the red run as `- 1 red:`.

2. **Red test for strict ingest.** In `pkg/api/strict_schemas_integration_test.go`, add
   `TestIntegrationStrictAttestationSchemas`, built on
   `newRouteAuthFixture(t)` (`auth_routes_integration_test.go:64`).
   - Use `serveMutation` with the Admin session to `POST
     /api/v1/attestations`. Each case reads back `is_compliant` and
     `validation_errors` with `GET /api/v1/attestations/{id}`, as
     `attestation_schema_integration_test.go:72-90` does.
   - Set the flag with the step 1 endpoint.
   - Each case is its own `t.Run` subtest, so a fatal assertion in one does
     not hide the red result of the others.
   - Cases:
     1. Flag off (no row, then an explicit `false`): an unknown type
        `release-check` with `{"ok":false}` is compliant, and
        `validation_errors` is empty.
     2. Flag on, an unknown type: `is_compliant` is false, with exactly one
        error. Its `code` is `schema_missing`, and its message contains
        `"release-check"`.
     3. Flag on, a type registered with neither schema nor rules
        (`{"name":"bare"}`): non-compliant, `schema_missing`.
     4. Empty `type_name` (codex r1 F3), two subtests:
        - 4a. Flag on, with no type named `""`: non-compliant,
          `schema_missing`, and the message contains `""`.
        - 4b. Flag on, after inserting a type named `""` with jq rule
          `.ok == true` directly into `attestation_types` (the create
          handler accepts it too): a typeless `{"ok":true}` report is
          compliant. Delete the row afterwards.
     5. Flag on, a jq-only type (`{"name":"jqonly","jq_rules":[".ok ==
        true"]}`) with `{"ok":true}`: compliant. A type with a schema and a
        valid payload: compliant.
     6. Flag on, `code.authorship` with an AI author and a human reviewer:
        compliant. Copy a passing payload from the existing authorship
        tests; `grep -rn code.authorship pkg/api/*_test.go`.
     7. Flag on, `POST /api/v1/flags/changed` as a Writer: the stored
        `flag.changed` attestation is compliant. Copy the body shape from
        `flags_integration_test.go`.
     8. D4 (codex r1 F5).
        - Seed an **unwaived** control `strict-probe` with
          `required_types = ARRAY['probe-type']`, on the own org. The
          fixture's `fixture` control is waived and needs a different type;
          do not rely on it.
        - With the flag off, record a `probe-type` attestation on a fresh
          trail (compliant). `s.computeChangeGate(ctx, org, trail)` (as in
          `exceptions_integration_test.go:65`) lists `strict-probe` in
          `passed`.
        - Turn the flag on. The stored `is_compliant` is still true, and
          `strict-probe` is still in `passed`.
        - Report a new `probe-type` attestation on the same trail. It is
          stored non-compliant, and `strict-probe` is now in `failed`.
        - Assert on the control lists, not on `recommendation`: the gate
          also needs a human sign-off to approve (`change_gate.go:183`).
     9. Flag on for `f.other["org"]` only: the own tenant's unknown type
        stays compliant.

   → verify by `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m`.
   Expected red: subtests 2, 3, 4a and 8 (its last two assertions) fail;
   every other subtest passes. Check that they ran rather than skipped.
   Deps: 1
   Traps:
   - The test name must contain `Integration` so that CI's
     `-run 'Integration|EndToEnd'` selects it.
   - Use a fresh trail per case: the gate groups by trail.

3. **Ingest.** `pkg/api/ingest_handlers.go:212-217`. After the `check, err
   := s.evaluateAttestationTypeCompliance(…)` error branch (`:212-216`),
   immediately before `isCompliant := check.compliant` (`:217`), insert:
   - `if schemaless(check) && !strictSchemaExempt(req.TypeName)`. Read
     `strict, err := s.strictAttestationSchemas(r.Context(), orgID)`; on an
     error, `internalError` and return.
   - If `strict`, set `check.compliant = false`, `check.failedRules = nil`,
     and `check.reasons = schemaReason("schema_missing",
     fmt.Sprintf("no JSON Schema or jq rules are registered for attestation
     type %q", req.TypeName))`.
   - In `strict_schemas.go`, add:
     - `func schemaless(c attestationTypeCheck) bool { p := c.policy;
       return p == nil || (p.Schema == nil && p.SchemaSHA256 == nil &&
       len(p.Rules) == 0) }`
     - `func strictSchemaExempt(t string) bool { return
       isReservedAttestationType(t) || t == "code.authorship" }`, with a
       one-line comment: server-written types (#569) and types with a
       built-in check.

   → verify by the step 2 command: every subtest passes. Then
   `go test -p 1 ./pkg/api/ -run 'Integration' -count=1 -timeout 30m`:
   no existing test changes verdict.
   Deps: 2
   Traps:
   - Do **not** change `evaluateAttestationTypeCompliance`: the server
     writers share it (D3).
   - `r` is the transaction-scoped request at that point
     (`ingest_handlers.go:201-211`), so the setting read joins the append
     transaction (D4). The boundary is that read (D4); no extra locking.
   - Read the setting only on the schema-less path, so a registered type
     costs no extra query.
   - `check.policy` stays nil for an unknown type. `appendAttestation`
     already accepts that.
   - Heavy-step evidence: record the step 2 red run as `- 3 red:`.

4. **The report and the CLI.**
   - `strict_schemas.go`: `handleSchemalessReport`.
     - `principalOrg`, then the setting through `strictAttestationSchemas`.
     - One query in two levels (codex r1 F2).
     - Inner: the tenant's attestations, joined `attestations a → trails t
       → flows f` with `f.org_id = $1`, `LEFT JOIN attestation_types at ON
       at.org_id = $1 AND at.name = a.type_name`, filtered by `WHERE at.id
       IS NULL OR (at.schema IS NULL AND COALESCE(cardinality(at.jq_rules),
       0) = 0)`.
     - The inner level groups by `a.type_name, (at.id IS NOT NULL),
       a.trail_id`. It selects `count(*)`, `count(*) FILTER (WHERE
       a.is_compliant)`, and `bool_and(a.is_compliant) AS met`: the gate's
       per-trail rule.
     - Outer: group that by `type_name, registered`, selecting
       `sum(n)`, `sum(compliant_n)`, `count(*) FILTER (WHERE met)` as
       `trail_count`, and `(array_agg(trail_id ORDER BY trail_id) FILTER
       (WHERE met))[1:50]` as `trails`.
     - The empty name needs no special case: the join on `at.name =
       a.type_name` also matches a type named `""` (F3).
     - Skip any row where `strictSchemaExempt` holds.
     - Then a second query, `SELECT key, required_types FROM controls WHERE
       org_id = $1 AND NOT archived ORDER BY key`, matched in Go.
     - Close each `rows` before the next query, and check `rows.Err()`: the
       single-connection RLS rule (`change_gate.go:46-51`).
     - Encode with `types` as `[]` (never `null`), ordered by `type_name`.
   - `server.go:194`: after the attestation-types `DELETE`, register `GET
     /api/v1/attestation-types/schemaless`, plain, with no role wrapper.
   - In the same test file, add `TestIntegrationSchemalessReport`:
     - Seed, on the own tenant:
       - an unknown type with 2 compliant attestations on trail T1, plus 1
         compliant and 1 non-compliant on trail T2 (mixed: the type already
         fails there). Expect `attestations` 4, `compliant_attestations` 3,
         `trail_count` 1, and `trails` = [T1] (F2);
       - a registered bare type, which is listed with `registered: true`;
       - a jq-only type, which must be absent;
       - `flag.changed` and `code.authorship` rows inserted directly, also
         absent;
       - a control requiring the unknown type;
       - typeless rows (`type_name` `""`). They are listed while no `""`
         type exists. After inserting a `""` type with a jq rule, a second
         read no longer lists them (F3).
     - Seed 51 compliant trails for one more type, to prove the cap of 50
       and `trail_count` 51.
     - The other tenant's schema-less rows must not appear.
     - Read as a Viewer: 200 with the exact counts, `registered`, the
       controls and the cap.
   - `cmd/cli/main.go:171` (codex r1 F7): change the help text to
     `Manage type definitions (create|list|get|update|delete|schemaless)`.
   - `cmd/cli/attestation_types.go`:
     - add `schemaless` to the usage line (`:28`) and to the `switch`
       (`:36-45`), with no flags;
     - in the dispatch (`:62-78`), `case "schemaless": return
       getRequest(config, path+"/schemaless")`.
   - `cmd/cli/attestation_types_test.go`: a case asserting a `GET` of
     `/api/v1/attestation-types/schemaless`, added to the table in
     `TestAttestationTypeCommands` (`:14`).

   → verify by `go test -p 1 ./pkg/api/ -run '^TestIntegrationSchemalessReport$' -count=1 -v -timeout 30m`
   and `go test ./cmd/cli -run AttestationType -count=1`.
   Deps: 1, 3 (`strictSchemaExempt`)
   Traps:
   - The literal route must be registered as written. Go's `ServeMux`
     prefers it to `/attestation-types/{id}`. Prove it in the test: a
     `GET` returns the report, not a 400 "invalid id".
   - Under RLS, every request shares one connection: never hold two open
     `rows`.

5. **Docs.**
   - `pkg/api/swagger.go`:
     - after the `/attestation-types/{id}` entry (from `:1051`), add
       `"/attestation-types/schemaless"` with a `get` (tag `Attestation
       Types`; 200 with an inline object schema of the D2 fields; 401). Its
       description says the trails and controls are candidates, not a
       predicted verdict (F2);
     - next to `/tenant/slack` (`:3515`), add
       `"/tenant/attestation-settings"` with a `get` (200, 401) and a
       `post` (a request body with the boolean; 200, 400, 401, 403),
       following that entry's shape.
   - `docs/UPGRADING.md`: a new top section above `## Reserved attestation
     types` (`:10`, #569's section on this base; codex r1 F7), titled
     `## Strict attestation schemas`, in short points:
     - With the new tenant setting on, an attestation whose type has no
       JSON Schema and no jq rules is stored non-compliant (error
       `schema_missing`). The setting is off by default, and nothing
       changes until an Admin sets it.
     - Read the report first: `fides attestation-type schemaless`, or `GET
       /api/v1/attestation-types/schemaless`. For each listed type,
       register a schema or a jq rule (`.compliant == true` covers the
       CLI's normalized `junit`/`trivy`/`snyk` payloads).
     - The report lists candidates, not a prediction (F2). Its trails are
       those where the type is met today. Its controls reference the type,
       but one that is waived, or already failing or missing for another
       type, does not change verdict.
     - Turn it on with `POST /api/v1/tenant/attestation-settings
       {"strict_attestation_schemas": true}` (Admin); turn it off the same
       way.
     - Turn it on only after every ingest replica runs this release (F6).
       A replica still on the old image ignores the setting.
     - An ingest already in flight when the setting flips may still record
       under the old value (F1).
     - Before rolling back to an older release, clear the setting if it
       must stay off. Rollback keeps the stored value, and a later
       roll-forward applies it again (F6).
     - It applies to new attestations only. Existing verdicts stay. A
       trail keeps passing on old evidence until a new attestation of that
       type lands on it.
     - Server-written types and `code.authorship` are exempt. The report
       may list `slsa-provenance` rows written by `attest fetch`, which the
       setting never changes.
   - `docs/cli-reference.md` and `web/cli-reference.md`, after `:31`: the
     row `| \`fides attestation-type schemaless\` | List schema-less
     attestation types in use and the trails and controls the strict
     setting would affect |`.
   - `docs/features.md` and `web/features.md`, after `:42` (the schema
     paragraph): two sentences. A type with no schema and no jq rules
     counts as compliant unless the tenant turns on
     `strict_attestation_schemas`; see `UPGRADING.md` and the report.

   → verify by
   `go test ./pkg/api -run 'OpenAPI|Documented|Swagger' -count=1` → ok;
   `bash scripts/check-docs-web-parity.sh` → exit 0;
   `grep -c '"/attestation-types/schemaless"\|"/tenant/attestation-settings"' pkg/api/swagger.go` → 2;
   `grep -n '^## Strict attestation schemas' docs/UPGRADING.md` → one line,
   above `## Reserved attestation types`;
   `npx --no-install markdownlint-cli2 docs/UPGRADING.md docs/cli-reference.md docs/features.md` → 0 issues.
   Deps: 1, 4 (the final paths)
   Traps:
   - `web/*.md` copies are hand-kept docs served by Go. They are not
     portal build output; edit both copies identically.
   - Do not edit portal build output under `web/` (`web/_next`, the
     HTML).
   - `docs/UPGRADING.md` has no `web/` copy.

6. **Gates** (manager).
   → `go build ./... && go vet ./...`; `go test -p 1 -count=1 ./...`;
   the CI integration command
   `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m`
   against `postgres:15-alpine` on port 55472 (keyword DSN, as in
   `.github/workflows/go-build.yml`); and
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`
   → 0 issues.
   Deps: 1-5
   Traps: remove the Postgres container afterwards.

## Post-merge

1. After the CI deploy to sarc-aws, and only with the owner's OK: read
   `GET /api/v1/attestation-types/schemaless` for the main tenant and
   confirm a 200 with the setting false. Read-only; do not flip the
   setting.

## Tests

- Steps 1 and 2 record red, before steps 1 and 3 respectively, and are
  green after.
- The step 4, 5 and 6 commands as listed.

## Rollback

- Revert the merge commit.
- The table stays (migrations are forward-only); it is harmless while
  unread.
- Attestations stored non-compliant while the flag was on keep that
  verdict. They were recorded under the tenant's chosen policy.
- To stop new strict verdicts without a revert, an Admin posts
  `{"strict_attestation_schemas": false}`.
- Clear the setting **before** the revert is deployed if it must stay off
  later: the row survives the revert, and a roll-forward applies it again
  (codex r1 F6).

## Deviations

- **Some step 2 and step 4 cases set the flag by SQL upsert**
  (`strictFixture.setStrict`): cases 1-7 and 9, and the report test. Case 9
  needs the other tenant's flag, and the fixture has no Admin session for
  that tenant. Case 8, which proves O5, flips the setting through the own
  tenant's Admin `POST` (codex-diff r1 F2). `TestIntegrationAttestationSettings`
  proves the endpoint itself, including persistence and tenant scope.
- **The table's RLS moved from migration 0035 into `schema-rls.sql`**
  (codex-diff r1 F1). Step 1 copied 0032's forced RLS. But 0032's handlers
  set `app.current_org` themselves, and with `FIDES_RLS_ENABLED=false`
  nothing sets it for this table. A non-superuser application role then got
  a 500 on the Admin `POST`, and ingest read a stored `true` as off (fail
  open).
  - The table now follows its `tenant_*` siblings, such as
    `tenant_slack_settings`. It has no RLS of its own; `ApplyRLS` adds the
    `tenant_isolation` policy when RLS is enabled.
  - The migration keeps only the table and the conditional `fides_app`
    grant.
  - Files outside `files:`: `pkg/db/schema-rls.sql`, `schema-rls.sql` and
    `charts/fides/files/schema-rls.sql`, which stay byte-identical with
    one line added to each.
  - New test: `TestIntegrationStrictSettingHonouredWithRLSOff`.
  - The read already fails closed: only `sql.ErrNoRows` means off, and any
    other error is a 500 that records nothing.

- Merge: migration renumbered 0035 -> 0036 at merge time because another branch merged 0035 first; file renamed and references updated, no SQL change.

## Evidence

- 1: pkg/db/migrations/0035_tenant_attestation_settings.sql
- 1: pkg/api/strict_schemas.go
- 1: pkg/api/strict_schemas_integration_test.go
- 1 red: `go test -p 1 ./pkg/api/ -run '^(TestIntegrationAttestationSettings|TestIntegrationAttestationSettingsRLS)$' -count=1 -v -timeout 30m` (FIDES_TEST_DB_DSN on postgres:15-alpine :55472, before the code) → FAIL: settings GET got `404 page not found`; RLS test `open ../../pkg/db/migrations/0035_tenant_attestation_settings.sql: no such file or directory`
- 1: `go test -p 1 ./pkg/api/ ./pkg/db/ -run '^(TestIntegrationAttestationSettings|TestIntegrationAttestationSettingsRLS|TestEveryOrgScopedTableHasAnRLSPolicyIntegration|TestMutationAuthorizationIntegration)$' -count=1 -v -timeout 30m` → PASS all four (RLS coverage "40 of 43 org-scoped tables have a policy, 0 in the known backlog"); `go test ./pkg/api -run '^TestMutationRouteInventory$' -count=1` → ok
- 2: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` (before step 3) → FAIL exactly as planned: subtests 2, 3, 4a fail (`got {compliant:true reasons:[]}`), 8 fails at the post-flip strict report (its passed-before and passed-after-flip assertions pass); 1, 4b, 5, 6, 7, 9 PASS
- 3 red: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` (before step 3) → FAIL on subtests 2, 3, 4a, 8, as recorded for step 2
- 3: pkg/api/ingest_handlers.go
- 3: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` → PASS, all 10 subtests
- 4: `go test -p 1 ./pkg/api/ -run '^TestIntegrationSchemalessReport$' -count=1 -v -timeout 30m` before the handler → FAIL `expected HTTP 200, got 400 invalid attestation type id`; after → PASS
- 4: `go test ./cmd/cli -run AttestationType -count=1` → FAIL `usage: fides attestation-type <create|list|get|update|delete> [flags]` before, ok after
- 4: cmd/cli/attestation_types.go
- 4: cmd/cli/main.go
- 5: pkg/api/swagger.go
- 5: docs/UPGRADING.md
- 5: `go test ./pkg/api -run 'OpenAPI|Documented|Swagger' -count=1 -v` → TestEveryRouteIsDocumented FAIL before the entries, all PASS after; `bash scripts/check-docs-web-parity.sh` → "docs/ and web/ document the same sections.", rc 0; `grep -c '"/attestation-types/schemaless"\|"/tenant/attestation-settings"' pkg/api/swagger.go` → 2; `grep -n -E '^## (Strict attestation schemas|Reserved attestation types)' docs/UPGRADING.md` → 10 and 46; `markdownlint-cli2 docs/UPGRADING.md docs/cli-reference.md docs/features.md web/cli-reference.md web/features.md` → 0 errors
- 3: `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m` (the step 6 run, a superset of the step 3 regression command) → all 5 packages ok, no FAIL or SKIP; no existing test changed verdict
- 6: `go build ./... && go vet ./...` → ok; `go test -p 1 -count=1 ./...` (FIDES_TEST_DB_DSN unset) → rc 0, 32 packages ok
- 6: `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m` (keyword DSN, postgres:15-alpine :55472) → rc 0, all 5 packages ok, 62 top-level PASS, 0 FAIL, 0 SKIP
- 6: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high -quiet ./...` → rc 0, no issues
- deviation red: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictSettingHonouredWithRLSOff$' -count=1 -v -timeout 30m` (forced-RLS 0035, fresh postgres:15-alpine :55472) → FAIL: with a stored true, ingest stored `{compliant:true reasons:[]}` (fail open); in the first version, the Admin POST through the application role got `500 internal server error`
- deviation: `go test -p 1 ./pkg/api/ ./pkg/db/ -run '^(TestIntegrationStrictSettingHonouredWithRLSOff|TestIntegrationStrictAttestationSchemas|TestIntegrationAttestationSettings|TestIntegrationAttestationSettingsRLS|TestIntegrationSchemalessReport|TestEveryOrgScopedTableHasAnRLSPolicyIntegration|TestMutationAuthorizationIntegration|TestDocumentedMutationRolesIntegration)$' -count=1 -v -timeout 30m` (after the fix) → all 8 PASS; RLS coverage "40 of 43 org-scoped tables have a policy, 0 in the known backlog"; `cmp` of the three schema-rls.sql copies → identical
- deviation: after the codex-diff r1 fixes, `go build ./... && go vet ./...` → ok; `go test -p 1 -count=1 ./...` → rc 0, 32 packages ok; `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m` (fresh postgres:15-alpine :55472) → rc 0, all 5 packages ok, 63 top-level PASS, 0 FAIL, 0 SKIP; gosec (go1.26.0, -severity medium -confidence high) → rc 0, no issues
- O1: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` → PASS subtests 2, 3, 4a
- O2: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` → PASS subtest 1
- O3: `go test -p 1 ./pkg/api/ -run '^TestIntegrationSchemalessReport$' -count=1 -v -timeout 30m` → PASS
- O4: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` → PASS subtests 6, 7
- O5: `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m` → PASS subtest 8

## Review triage

- codex r1: 7 findings
- codex r1 F1 [blocker] O5 promised a commit boundary, but an in-flight ingest can read the old setting, wait on the trail lock, and commit after the flip => fixed (spec D4 and plan D4: the boundary is the settings read, and the one-request window is documented in UPGRADING.md; coordinating would serialize every ingest of a tenant)
- codex r1 F2 [blocker] the report listed trails with any compliant row and every referencing control as verdict changes => fixed (plan step 4: trails are those where bool_and(is_compliant) holds per trail and type, as in the gate; controls and the report are documented as candidates in the API and UPGRADING; the test covers a mixed trail)
- codex r1 F3 [blocker] an empty type_name with an existing `""` type definition was unresolved => fixed (spec D1: no special case, `""` resolves like any name; plan cases 4a and 4b plus the report test cover both states)
- codex r1 F4 the RLS test could pass on a duplicate key and granted privileges itself => fixed (plan step 1: SQLSTATE 42501 on an insert for a third org with no row; the role gets access only through fides_app; the migration re-run with fides_app present, then has_table_privilege)
- codex r1 F5 the gate assertion could stay "hold" throughout => fixed (plan case 8: an unwaived strict-probe control is in passed before and after the flip and in failed after a new report; asserts on the control lists, not recommendation)
- codex r1 F6 UPGRADING omitted rolling-upgrade and rollback effects => fixed (plan step 5 and Rollback: enable after every replica upgrades; clear the setting before rolling back)
- codex r1 F7 stale branch references, the wrong UPGRADING insertion point, and the CLI help was missing => fixed (plan: rebased base noted, ingest :212-217, swagger :1051 and :3515, the section goes above `## Reserved attestation types`, cmd/cli/main.go:171 added to step 4 and files:)
- codex-diff r1: 2 findings
- codex-diff r1 F1 [blocker] with FIDES_RLS_ENABLED=false, forced RLS on tenant_attestation_settings made the Admin POST fail and hid a stored true from ingest, which then read it as off (fail open) => fixed (pkg/db/migrations/0035_tenant_attestation_settings.sql, pkg/db/schema-rls.sql, schema-rls.sql, charts/fides/files/schema-rls.sql: RLS comes from schema-rls.sql as for the tenant_* siblings; red then green in TestIntegrationStrictSettingHonouredWithRLSOff, pkg/api/strict_schemas_integration_test.go)
- codex-diff r1 F2 case 8 flipped the setting by SQL, so it did not prove O5 through the Admin endpoint => fixed (pkg/api/strict_schemas_integration_test.go: case 8 flips through the own tenant's Admin POST; Deviations updated)
