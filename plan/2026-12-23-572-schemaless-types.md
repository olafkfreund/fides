---
status: draft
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
rules (`:343-344`). Ingest stores that verdict (`ingest_handlers.go:203-208`).
The change gate (`change_gate.go:19-20`), the compliance API
(`compliance_handlers.go:48`) and admission (`pkg/admission/checker.go:48`)
all trust it.

**Base.** Steps 3 and 4 call `isReservedAttestationType` from #569
(`pkg/api/reserved_types.go`, PR #596). The lead merges #569 first (order 1
of 7) and rebases this branch onto that `main` before Phase B. Steps 1 and 2
do not need it.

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
- **D2:** `GET /api/v1/attestation-types/schemaless` is open to any
  authenticated role. It returns
  `{"strict_attestation_schemas": bool, "types": [...]}`, one entry per
  non-exempt schema-less type in use, with these fields:
  - `type_name` and `registered`;
  - the `attestations` and `compliant_attestations` counts;
  - `trail_count`, and `trails`: up to 50 trail ids ordered by id, for
    trails that hold a compliant attestation of the type;
  - `controls`: the keys of non-archived controls that require the type.

  The CLI gets `fides attestation-type schemaless`. There is no MCP tool:
  it is not trivial, because `cmd/mcp/read_only_test.go:46` requires a
  classification for every tool.
- **D3:** the strict check runs **only in the ingest handler**, so the
  server's own writers (flags, ServiceNow, CRA, SoD, branch protection,
  attest fetch) never meet it. `strictSchemaExempt(t)` is
  `isReservedAttestationType(t) || t == "code.authorship"`. Ingest and the
  report both use it. `code.authorship` already has a built-in, fail-closed
  check (`ingest_handlers.go:214-224`). This is the smaller option: no
  schemas to write for the server's types.
- **D4:** the setting is read inside the ingest transaction, so it covers
  attestations recorded after it commits. Stored rows are never rewritten.
  - The gate keeps reading the stored `bool_and(is_compliant)` for each
    type.
  - An old compliant schema-less attestation keeps a trail's type met until
    a new attestation of that type lands on that trail.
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
     - Run `db.Migrate` and `db.ApplyRLS`, then create a login role that is
       not a superuser and grant it `SELECT, INSERT, UPDATE` on the table.
     - Inside `db.WithOrgScope(org A)`, insert A's row.
     - Inside `db.WithOrgScope(org B)`, a `SELECT` of A's row returns no
       row, and an `INSERT` with `org_id = A` fails the policy.

   → verify by `go test -p 1 ./pkg/api/ ./pkg/db/ -run '^(TestIntegrationAttestationSettings|TestIntegrationAttestationSettingsRLS|TestEveryOrgScopedTableHasAnRLSPolicyIntegration|TestMutationAuthorizationIntegration)$' -count=1 -v -timeout 30m`
   with `FIDES_TEST_DB_DSN` set, plus
   `go test ./pkg/api -run '^TestMutationRouteInventory$' -count=1`.
   - Red, before the code: both new tests fail. The routes return 404 or
     405, and the table does not exist.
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
   - Cases:
     1. Flag off (no row, then an explicit `false`): an unknown type
        `release-check` with `{"ok":false}` is compliant, and
        `validation_errors` is empty.
     2. Flag on, an unknown type: `is_compliant` is false, with exactly one
        error. Its `code` is `schema_missing`, and its message contains
        `"release-check"`.
     3. Flag on, a type registered with neither schema nor rules
        (`{"name":"bare"}`): non-compliant, `schema_missing`.
     4. Flag on, an empty `type_name`: non-compliant, `schema_missing`.
     5. Flag on, a jq-only type (`{"name":"jqonly","jq_rules":[".ok ==
        true"]}`) with `{"ok":true}`: compliant. A type with a schema and a
        valid payload: compliant.
     6. Flag on, `code.authorship` with an AI author and a human reviewer:
        compliant. Copy a passing payload from the existing authorship
        tests; `grep -rn code.authorship pkg/api/*_test.go`.
     7. Flag on, `POST /api/v1/flags/changed` as a Writer: the stored
        `flag.changed` attestation is compliant. Copy the body shape from
        `flags_integration_test.go`.
     8. D4: with the flag off, record an unknown-type attestation on a
        fresh trail (compliant), then turn the flag on.
        - Its stored `is_compliant` is still true.
        - `s.computeChangeGate` for that trail gives the same verdict as
          before the flip.
        - A new attestation of the same type on that trail is stored
          non-compliant.
     9. Flag on for `f.other["org"]` only: the own tenant's unknown type
        stays compliant.

   → verify by `go test -p 1 ./pkg/api/ -run '^TestIntegrationStrictAttestationSchemas$' -count=1 -v -timeout 30m`.
   Expected red: cases 2, 3, 4 and 8 (the last sub-assertion) fail; every
   other case passes.
   Deps: 1
   Traps:
   - The test name must contain `Integration` so that CI's
     `-run 'Integration|EndToEnd'` selects it.
   - Use a fresh trail per case: the gate groups by trail.

3. **Ingest.** `pkg/api/ingest_handlers.go:203-208`. After the `check, err
   := s.evaluateAttestationTypeCompliance(…)` error branch, and before
   `isCompliant := check.compliant`, insert:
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

   → verify by the step 2 command: all 9 cases pass. Then
   `go test -p 1 ./pkg/api/ -run 'Integration' -count=1 -timeout 30m`:
   no existing test changes verdict.
   Deps: 2, and the #569 base
   Traps:
   - Do **not** change `evaluateAttestationTypeCompliance`: the server
     writers share it (D3).
   - `r` is the transaction-scoped request at that point
     (`ingest_handlers.go:192-202`), so the setting read joins the append
     transaction (D4).
   - Read the setting only on the schema-less path, so a registered type
     costs no extra query.
   - `check.policy` stays nil for an unknown type. `appendAttestation`
     already accepts that.
   - Heavy-step evidence: record the step 2 red run as `- 3 red:`.

4. **The report and the CLI.**
   - `strict_schemas.go`: `handleSchemalessReport`.
     - `principalOrg`, then the setting through `strictAttestationSchemas`.
     - One query over the tenant's attestations, joined `attestations a →
       trails t → flows f` with `f.org_id = $1`, `LEFT JOIN
       attestation_types at ON at.org_id = $1 AND at.name = a.type_name`.
     - `WHERE at.id IS NULL OR (at.schema IS NULL AND
       COALESCE(cardinality(at.jq_rules), 0) = 0)`, `GROUP BY a.type_name,
       (at.id IS NOT NULL)`.
     - It selects `count(*)`, `count(*) FILTER (WHERE a.is_compliant)`,
       `count(DISTINCT a.trail_id) FILTER (WHERE a.is_compliant)` and
       `(array_agg(DISTINCT a.trail_id ORDER BY a.trail_id) FILTER (WHERE
       a.is_compliant))[1:50]`.
     - Skip any row where `strictSchemaExempt` holds.
     - Then a second query, `SELECT key, required_types FROM controls WHERE
       org_id = $1 AND NOT archived ORDER BY key`, matched in Go.
     - Close each `rows` before the next query, and check `rows.Err()`: the
       single-connection RLS rule (`change_gate.go:46-51`).
     - Encode with `types` as `[]` (never `null`), ordered by `type_name`.
   - `server.go:194`: after the attestation-types `DELETE`, register `GET
     /api/v1/attestation-types/schemaless`, plain, with no role wrapper.
   - In the same test file, add `TestIntegrationSchemalessReport`:
     - Seed, on the own tenant: an unknown type with 2 compliant and 1
       non-compliant attestation over 2 trails; a registered bare type; a
       jq-only type, which must be absent; `flag.changed` and
       `code.authorship` rows inserted directly, also absent; and a
       control requiring the unknown type.
     - Seed 51 compliant trails for one more type, to prove the cap of 50
       and `trail_count` 51.
     - The other tenant's schema-less rows must not appear.
     - Read as a Viewer: 200 with the exact counts, `registered`, the
       controls and the cap.
   - `cmd/cli/attestation_types.go`:
     - add `schemaless` to the usage line (`:28`) and to the `switch`
       (`:36-45`), with no flags;
     - in the dispatch (`:62-78`), `case "schemaless": return
       getRequest(config, path+"/schemaless")`.
   - `cmd/cli/attestation_types_test.go`: a case asserting a `GET` of
     `/api/v1/attestation-types/schemaless`, following the `list` test
     (`:78`).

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
     - after the `/attestation-types/{id}` entry (from `:1048`), add
       `"/attestation-types/schemaless"` with a `get` (tag `Attestation
       Types`; 200 with an inline object schema of the D2 fields; 401);
     - next to `/tenant/slack` (`:3512`), add
       `"/tenant/attestation-settings"` with a `get` (200, 401) and a
       `post` (a request body with the boolean; 200, 400, 401, 403),
       following that entry's shape.
   - `docs/UPGRADING.md`: a new top section above `## Admission webhook`
     (`:10`), `## Strict attestation schemas`, in short points:
     - With the new tenant setting on, an attestation whose type has no
       JSON Schema and no jq rules is stored non-compliant (error
       `schema_missing`). The setting is off by default, and nothing
       changes until an Admin sets it.
     - Read the report first: `fides attestation-type schemaless`, or `GET
       /api/v1/attestation-types/schemaless`. For each listed type,
       register a schema or a jq rule (`.compliant == true` covers the
       CLI's normalized `junit`/`trivy`/`snyk` payloads).
     - Turn it on with `POST /api/v1/tenant/attestation-settings
       {"strict_attestation_schemas": true}` (Admin); turn it off the same
       way.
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
   above `## Admission webhook`;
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

## Deviations

None yet.

## Evidence

## Review triage
