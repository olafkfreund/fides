---
status: approved
issue: 586
spec: spec/2026-12-23-586-environment-tier.md
tiers:
  1: "standard — new API and migration integration tests; their red run is the check"
  2: "heavy — schema migration on every tenant, regardless of size"
  3: "standard — validation at the API trust boundary and upsert/PATCH semantics, checked by step 1's tests, a unit table and three migrated fixtures"
  4: "light — one OpenAPI schema property plus one unit assertion on it"
  5: "standard — a new CLI subcommand with an httptest behaviour test and two doc rows checked by grep"
  6: "standard — portal UI change; the check is the build plus a manual change-and-reload check"
  7: "light — gates only, no edits"
reviewers:
  - codex        # plan review (agent-team on)
  - codex-diff   # diff review (agent-team on)
files:
  - plan/2026-12-23-586-environment-tier.md
  - pkg/db/migrations/0035_environment_tier.sql
  - pkg/db/environment_tier_migration_integration_test.go
  - pkg/api/environment_handlers.go
  - pkg/api/environment_tier_test.go
  - pkg/api/environment_tier_integration_test.go
  - pkg/api/create_environment_integration_test.go      # fixture: migrate instead of schema.sql (codex r1 F3)
  - pkg/api/environment_archive_integration_test.go     # same
  - pkg/api/list_empty_array_integration_test.go        # same
  - pkg/api/swagger.go
  - cmd/cli/environment.go
  - cmd/cli/environment_tier_test.go
  - cmd/cli/main.go
  - docs/cli-reference.md
  - web/cli-reference.md
  - portal/src/app/(portal)/environments/page.tsx
dependencies: []
---

# Plan: Mark which environments are production

## Summary of the approved decisions

`environments.type` is the runtime, and Fides has no production marker.
This adds an explicit tier. Decisions (spec D1-D10):

- **D1:** nullable `environments.tier`, values `production`, `staging`,
  `dev`; NULL is unset. A CHECK constraint enforces the set. Never inferred
  from `type`, the name or tags.
- **D2:** settable through the environment create and PATCH API, the CLI
  and the portal; shown in list, get, CLI and MCP `list_environments`
  output.
- **D3/D5:** the same role as the other environment fields, which is Admin
  (`pkg/api/server.go:205`, `:207`). No route change. Tenant isolation is
  the existing `org_id` scoping and RLS.
- **D4:** no consumer yet; the CLI reference and OpenAPI describe it.
- **D6:** JSON field `tier`, a string; `""` in a response means unset. A
  string keeps `environmentRecord` comparable.
- **D7:** create: omitted, `null` or `""` keeps the stored tier on the name
  upsert (NULL on a new row), a value sets it. PATCH: omitted or `null`
  keeps, `""` clears, a value sets. A string outside the set is a 400
  `invalid tier: must be production, staging or dev`; matching is exact.
  A non-string (`true`, `5`) fails the decoder and gets the existing
  `badRequest` 400. Nothing is written on any 400.
- **D8:** CLI `fides env create --tier` and new
  `fides env set-tier --env <id> --tier <tier>`. No general update command.
- **D9:** portal: a tier `Chip` next to the name and a per-row tier
  `<select>` that PATCHes. There is no create form to extend.
- **D10:** additive: no switch, no `docs/UPGRADING.md` section. MCP needs no
  change (it passes the list body through, `cmd/mcp/main.go:511-519`).
- **Migration guard:** the constraint check matches `conname` **and**
  `conrelid = 'environments'::regclass` (spec, codex r1 F1).
- **Rollback** is code-only; the nullable column stays (spec, codex r1 F5).

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 tier is production, staging, dev or unset; the DB rejects others | `TestEnvironmentTierMigrationIntegration` and `TestIntegrationEnvironmentTier` case 8 (SQLSTATE 23514) | pre-merge |
| O2 an admin sets and changes the tier via API, CLI and portal | `TestIntegrationEnvironmentTier` cases 1-6; `TestEnvTierCommands`; `npm run build` plus the manual reload check | pre-merge |
| O3 list, get, CLI and MCP output show the tier | `TestIntegrationEnvironmentTier` cases 1, 4 and 7 (key present, a JSON string) | pre-merge |
| O4 existing environments stay unset; re-registration keeps the tier | `TestEnvironmentTierMigrationIntegration` (row seeded before 0035) and `TestIntegrationEnvironmentTier` cases 2-3 | pre-merge |
| O5 OpenAPI and CLI reference describe the field | `TestOpenAPIEnvironmentTier`; the step 5 grep on both CLI references; the parity script | pre-merge |

## Steps

1. **Red tests.** Two new integration tests, run against the unchanged
   code.
   - `pkg/api/environment_tier_integration_test.go`:
     `TestIntegrationEnvironmentTier`.
   - `pkg/db/environment_tier_migration_integration_test.go`:
     `TestEnvironmentTierMigrationIntegration`.
   → verify by, with
   `FIDES_TEST_DB_DSN='host=localhost port=55478 user=postgres password=pg dbname=fides sslmode=disable'`:
   `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v -timeout 30m`
   and `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$' -v`.
   Expected red, case by case:
   - The migration test fails at `ReadFile("migrations/0035_environment_tier.sql")`.
   - API cases 1, 2, 4 and 7 fail: the `tier` key is missing.
   - Case 3 fails on "key present" (today's body has no `tier` key).
   - Case 5 fails: today's handlers ignore `tier` and return 201/200, not 400.
   - Case 8 fails: the column does not exist.
   - Case 6 (Writer 403) already passes. It is a regression guard for D5,
     not a red case.
   Deps: none
   Traps:
   - **API test.**
     - Reuse `newRouteAuthFixture(t)` (`pkg/api/auth_routes_integration_test.go:64`)
       and `serveMutation`, as `TestEnvironmentLifecycleIntegration` does
       (`pkg/api/environment_lifecycle_integration_test.go:18-32`).
       Sessions are `f.sessions[auth.RoleAdmin]`, `[auth.RoleWriter]` and
       `[auth.RoleViewer]`; direct SQL goes through `f.pool`. The fixture
       skips without `FIDES_TEST_DB_DSN`.
     - Decode every response into `map[string]any`. Assert that `tier` is
       present and is a JSON string with the expected value (`""` for
       unset), so an absent key cannot pass.
     - Every case is a `t.Run` subtest that creates its own environment
       (a unique name per case, created with an admin POST inside the
       case). No case depends on another.
   - **API cases:**
     1. create `{"name":"c1","type":"k8s","tier":"production"}`: 201, body
        tier `production`. GET `/api/v1/environments/{id}`: `production`.
     2. create c2 with `staging`, then re-POST c2 three times: without
        `tier`, with `"tier":""` and with `"tier":null`. Each is 201 and
        keeps `staging` (O4, D7). Then re-POST with `"tier":"dev"`: `dev`.
     3. create c3 without `tier`: GET has tier `""`, present.
     4. create c4. PATCH `{"tier":"staging"}`: 200 `staging`. PATCH
        `{"tier":"dev"}`: `dev` (one successful `dev` write). PATCH
        `{"name":"c4b"}` keeps `dev`, and so does PATCH `{"tier":null}`.
        PATCH `{"tier":""}`: `""`. GET after each confirms the value.
     5. create c5 with `production`. POST (c5-new) and PATCH (c5) with
        `"Production"`, `"prod"` and `"development"`: 400, body containing
        `invalid tier`. Then POST and PATCH with `"tier":true`: 400. After
        all of these, GET c5 is still `production` and c5-new does not
        exist (list `?name=c5-new` is empty).
     6. create c6 with `production`; Writer PATCH `{"tier":"dev"}`: 403;
        GET is still `production`.
     7. create c7 with `production`; viewer list
        `GET /api/v1/environments?name=c7`: the item's tier is `production`.
     8. create c8; `f.pool.Exec("UPDATE environments SET tier = 'prod' WHERE id = $1", id)`
        returns a `*pq.Error` with `Code == "23514"`.
     The name must contain `Integration` (CI runs
     `-run 'Integration|EndToEnd'`).
   - **Migration test** (copy `pkg/db/event_deliveries_integration_test.go:18-48`):
     - Begin a tx and `defer tx.Rollback()`. Then
       `CREATE TEMP TABLE environments (id UUID PRIMARY KEY, org_id UUID, name TEXT, type TEXT)`,
       `SET LOCAL search_path = pg_temp`, and insert one row named
       `prod-eks` with type `k8s`.
     - Exec the 0035 SQL **twice** in the tx. Assert
       `SELECT tier IS NULL FROM environments` is true (O4: nothing
       inferred).
     - Then, inside a `SAVEPOINT`, `UPDATE … SET tier = 'prod'` returns
       SQLSTATE `23514`. After `ROLLBACK TO SAVEPOINT`,
       `UPDATE … SET tier = 'production'` succeeds.
     - The temp table shadows any `public.environments`, which in the
       shared database may already carry `environments_tier_check`. With a
       name-only guard the CHECK would be skipped and the `'prod'` update
       would succeed, so this test is the F1 regression check.
   Skills: none

2. **Migration.** `pkg/db/migrations/0035_environment_tier.sql` (new).
   - A short header comment: why, NULL = unset, never inferred.
   - `ALTER TABLE environments ADD COLUMN IF NOT EXISTS tier TEXT;`
   - A `DO $$` block that adds `environments_tier_check`
     `CHECK (tier IN ('production','staging','dev'))` only when no
     `pg_constraint` row has `conname = 'environments_tier_check' AND conrelid = 'environments'::regclass`.
   → verify by step 1's migration test (green) and API case 8 (green; the
   other API cases stay red until step 3). Also
   `go test -p 1 -count=1 ./pkg/db/ -run Integration -timeout 30m` with the
   DSN.
   Deps: 1
   Traps:
   - Do not edit `schema.sql` or `pkg/db/migrations/0001_init.sql`
     (`pkg/db/migrate_test.go:19-25` keeps them identical).
   - `TestMigrateIntegration` runs `Migrate` twice, but the runner skips
     recorded files (`pkg/db/migrate.go:40-48`). It does **not** prove
     re-execution is safe; step 1's double exec does.
   - Postgres has no `ADD CONSTRAINT IF NOT EXISTS`; hence the guard.
   - No backfill, so no FORCE RLS toggle; no `schema-rls.sql` change
     (`environments` is already listed, `schema-rls.sql:51`).
   - Re-check `ls pkg/db/migrations | tail -1` before creating; the lead
     renumbers at merge on a clash. The migration test's `ReadFile` path
     must follow a renumber.
   - Red line for Evidence: step 1's migration test and case 8 before this
     step.
   Skills: none

3. **Handlers, plus the three schema.sql fixtures.**
   `pkg/api/environment_handlers.go`, `pkg/api/environment_tier_test.go`
   (new, unit), and the fixtures.
   - `:29-33` `createEnvironmentReq`: add `Tier string` (tag `json:"tier"`).
     A JSON `null` decodes to `""`, which is D7's "keep".
   - New `validEnvironmentTier(s string) bool`: `""`, `production`,
     `staging`, `dev`.
   - `:44-52` create: after decoding, reject an invalid tier with
     `http.Error(w, "invalid tier: must be production, staging or dev", 400)`.
     A non-string already fails `Decode` and returns `badRequest` at
     `:45-47`.
   - `:53-61` create SQL:
     - add `tier` to the column list, inserted as `NULLIF($7, '')`;
     - append `tier = COALESCE(EXCLUDED.tier, environments.tier)` to the
       `SET`;
     - change the end to `RETURNING id, COALESCE(tier, '')` and scan into
       `id` and a `tier` variable;
     - pass `req.Tier` as `$7`, and keep `$6` (`create_only`) where it is.
   - `:72-74` the 201 body: add `"tier": tier` (the stored one).
   - `:95-97` get: select `COALESCE(tier, '')` after `archived`.
   - `:112-125` PATCH: add `Tier *string` (tag `json:"tier"`) to the
     request struct. `null` and omission both give `nil` (keep, D7). Reject
     a non-nil invalid tier with the same 400.
   - `:127-132` PATCH SQL: add
     `tier = CASE WHEN $6::text IS NULL THEN tier ELSE NULLIF($6, '') END`
     and `COALESCE(tier, '')` to `RETURNING`. Pass `req.Tier` as `$6`.
   - `:139` `writeEnvironmentRecord`: scan `&env.Tier` last.
   - `:161-170` `environmentView`: add `Tier string` (tag `json:"tier"`).
   - `:183-186` and `:202` list: select `COALESCE(tier, '')` before
     `archived` (keep `/* page keys */` after the last column) and scan
     `&ev.Tier`.
   - `:328-330` audit export: select and scan the tier too.
   - Unit test `TestValidEnvironmentTier`, a table:
     - true: the three values and `""`;
     - false: `Production`, `prod`, `development`, `" production"`.
   - **Fixtures (codex r1 F3).** Three tests load only root `schema.sql`
     and then call a handler that now reads `tier`:
     - `create_environment_integration_test.go:34-35`;
     - `environment_archive_integration_test.go:172-173`;
     - `list_empty_array_integration_test.go:36-37`.
     Replace each `os.ReadFile(…schema.sql)` + `pool.Exec` with
     `db.Migrate(context.Background(), pool)` (fatal on error), and drop
     imports that become unused.
   → verify by step 1's API test (all green), then each of these alone
   against a **fresh** Postgres container (no other test run first):
   `go test -p 1 -count=1 ./pkg/api/ -run '^TestCreateEnvironment$'`,
   then `-run '^TestRecreatingAnArchivedEnvironmentUnarchivesIt$'`,
   then `-run '^TestListEndpointsEmptyReturnArray$'`. Finally
   `go test -count=1 ./pkg/api/ -run 'TestValidEnvironmentTier|TestEnvironmentLifecycleIntegration|Archiv'`.
   Deps: 2
   Traps:
   - Every SELECT that feeds `writeEnvironmentRecord` must add the tier in
     the same position as its scan. Create's `RETURNING` is separate; get
     and PATCH share the scan.
   - `$6::text` needs the cast, or Postgres cannot type an untyped NULL in
     `CASE`.
   - Keep the `ON CONFLICT … WHERE NOT $6` guard of `create_only` intact.
   - Do not change routes or roles (D5).
   Skills: none

4. **OpenAPI.** `pkg/api/swagger.go:3899-3909` `EnvironmentFields`: add
   `"tier": { "type": "string", "enum": ["", "production", "staging", "dev"],
   "description": "Lifecycle tier. Empty means unset. On create, omitted,
   null or empty keeps the stored tier; on PATCH, empty clears it." }`.
   Add `TestOpenAPIEnvironmentTier` to `pkg/api/environment_tier_test.go`:
   - unmarshal `SwaggerJSON`;
   - read `components.schemas.EnvironmentFields.properties.tier`;
   - assert that `enum` equals exactly those four values and that
     `description` contains `clears`.
   → verify by
   `go test -count=1 ./pkg/api/ -run 'TestOpenAPIEnvironmentTier|TestOpenAPIDocumentIsValidJSON|TestSwaggerJSONValid|Documented'`.
   Deps: 3
   Traps: POST, PATCH and the `Environment` response all reference this
   schema (`:673`, `:714`, `:4052`), so edit it once. The file is JSON
   inside a Go raw string: keep the commas valid.
   Skills: none

5. **CLI and docs.**
   - `cmd/cli/environment.go:18-33` `handleEnvCreate`:
     - add `tier := cmd.String("tier", "", "lifecycle tier: production|staging|dev")`;
     - send `"tier": *tier`;
     - add `[--tier <t>]` to the usage line and the comment.
   - Same file, new `handleEnvSetTier` (copy `handleEnvArchive`,
     `:135-150`):
     - flags `--env` and `--tier`, both required;
     - call `jsonRequest(config, http.MethodPatch, "/api/v1/environments/"+*env, map[string]any{"tier": *tier})`
       (`cmd/cli/requests.go:64`), then `fail` and print the body.
   - `cmd/cli/main.go:133-147`: add `case "set-tier":`, and add `set-tier`
     to the `env` usage line at `:146`. Add a `printUsage` line after
     `:203`.
   - `cmd/cli/environment_tier_test.go` (new), `TestEnvTierCommands`. Copy
     the httptest pattern of `cmd/cli/attestation_types_test.go:37-54`: the
     server records method, path and the decoded body, and returns `{}`.
     - `handleEnvCreate(cfg, ["--name","n","--tier","dev"])`: `POST`
       `/api/v1/environments` with body `tier` = `dev`.
     - `handleEnvSetTier(cfg, ["--env",id,"--tier","production"])`:
       `PATCH` `/api/v1/environments/<id>` with body exactly
       `{"tier":"production"}`.
   - `docs/cli-reference.md:125` and `web/cli-reference.md:125`:
     - add `[--tier production\|staging\|dev]` to the `env create` row;
     - add a row after `:128`: `fides env set-tier --env <id> --tier <t>`,
       "Set an environment's lifecycle tier (Admin). Fides never infers it
       from the runtime type."
   → verify by:
   - `go build ./... && go vet ./cmd/cli/ && go test -count=1 ./cmd/cli/ -run TestEnvTierCommands`;
   - the dispatch smoke check
     `go run ./cmd/cli env set-tier 2>&1 | grep -q 'fides env set-tier --env'`,
     which proves `main.go` routes to the handler (its usage line);
   - `for f in docs/cli-reference.md web/cli-reference.md; do grep -q 'fides env set-tier --env' $f && grep -q 'env create.*--tier' $f || echo MISSING $f; done`,
     which prints nothing;
   - `bash scripts/check-docs-web-parity.sh`.
   Deps: 3
   Traps: keep the `docs/` and `web/` rows identical. Escape `|` inside
   table cells as `\|`. `environment.go` may need `net/http` imported. The
   handlers call `os.Exit` only on usage or request failure, so the success
   paths are safe to call in a test.
   Skills: none

6. **Portal.** `portal/src/app/(portal)/environments/page.tsx`.
   - `:12-15` `Env`: add `tier?: string`.
   - `:5`: import `api` from `@/lib/api` alongside `apiPost`.
   - Next to `setArchived` (`:59-67`) add `setTier(id, tier)` with the
     same shape. It calls `api("PATCH", path, { tier })` with the path
     `/api/v1/environments/${id}`, then `load(path)`, and puts errors into
     `setErr`.
   - `:186-187`: after the runtime chip, show
     `{e.tier && <span className="ml-2"><Chip tone={e.tier === "production" ? "gold" : "muted"}>{e.tier}</Chip></span>}`.
   - In the row's action group (`:190-200`), add a `<select>`:
     - `aria-label="Tier"`, value `e.tier ?? ""`;
     - options unset (`""`), production, staging, dev;
     - `onClick` and `onKeyDown` stop propagation;
     - `onChange` calls `setTier`; disabled while `busy === e.id`.
   → verify by
   `cd portal && NODE_ENV=development npm ci --include=dev && unset NODE_ENV && npm run build`
   (succeeds). Then a manual check with `npm run dev` against a local
   server: set a row to `staging`, reload, confirm the chip; set it to
   unset, reload, confirm no chip. Record the result in Evidence. The
   portal has no test framework, and adding one is out of scope.
   Deps: 3
   Traps:
   - Read `portal/AGENTS.md` first (Next 16).
   - Edit only `portal/src/…`. Do not touch `web/`: `Dockerfile.server:12-13,36-40`
     builds the portal and replaces `web/` in the image. The HTML still in
     git under `web/` is stale (last changed in `8d4abc3`), and recent
     portal PRs leave it alone; so does this one.
   - The two-step `NODE_ENV` sequence in `CLAUDE.md`: a set `NODE_ENV`
     breaks prerender with a misleading `useContext` error.
   - The row is a `role="button"` div: the select must stop click and
     keydown propagation, or changing it also selects the row.
   Skills: none

7. **Gates.** No edits.
   → verify by:
   - `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   - gosec:
     `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   - the integration suite on port 55478:
     `go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd'`;
   - `bash scripts/check-docs-web-parity.sh`;
   - `markdownlint-cli2` on the changed `.md` files.
   Deps: 1-6
   Traps: run Postgres with `-c fsync=off`; use the keyword DSN form; remove
   the container afterwards.
   Skills: none

## Post-merge

1. Owner check in the portal (needs a browser and an admin login): on the
   Environments page, set a row's tier to `staging`, reload, and confirm
   the `staging` chip. Then set it to "no tier", reload, and confirm the
   chip is gone. Also set a tier on a row reached via Load More and
   confirm it stays in place with the new chip. (Moved from step 6, codex
   diff r1 F3.)
2. After the next sarc-aws deploy, confirm the migration applied:
   `GET /api/v1/environments` returns `"tier": ""` on existing
   environments. Setting real tiers is the owner's call, not part of this
   issue.

## Tests

- New tests:
  - `TestIntegrationEnvironmentTier` (independent cases, above);
  - `TestEnvironmentTierMigrationIntegration` (upgrade, idempotence, CHECK);
  - `TestValidEnvironmentTier` and `TestOpenAPIEnvironmentTier` (unit);
  - `TestEnvTierCommands` (CLI, httptest).
- Existing tests that must stay green: `TestEnvironmentLifecycleIntegration`,
  `TestCreateEnvironment`, the archive tests and the empty-list test (each
  run alone on a fresh database after step 3), the OpenAPI drift tests,
  and the `pkg/db` migration tests.
- Expected: all pass; the portal build succeeds; the parity script and the
  doc grep print no differences.

## Rollback

- Revert the PR (code only). The nullable column and its CHECK stay;
  nothing reads them once the code is reverted, and a later re-deploy of
  this change finds them in place.
- Do not drop the column by hand: `Migrate` skips files already recorded
  in `schema_migrations` (`pkg/db/migrate.go:40-48`). A dropped column
  would never come back, and the handlers would fail on it.

## Deviations

- Step 1: case 6 (Writer 403) was red too, but only because its follow-up
  GET had no `tier` key. The 403 assertion itself passed before the fix,
  as forecast.
- Step 6: the portal build at HEAD already fails locally:
  `Module not found: Can't resolve 'zod-to-json-schema'`, imported by
  `@mcp-b/webmcp-ts-sdk` through `src/lib/webmcp.ts`. It is an optional peer
  that npm 11.19.1 `npm ci` does not install, although `package-lock.json`
  lists it. Not caused by this change: the HEAD page fails the same way. To
  verify the change, I ran `npm install --no-save zod-to-json-schema@3.25.2`
  (node_modules only; lockfile and package.json unchanged), then built.
- Step 6: the manual change-and-reload check in a browser was not done.
  It needs a seeded admin login and a browser session. Persistence is
  covered at the API level (step 1 case 4: PATCH set/clear, then GET). The
  lead or owner should do the browser check before merge.
  Superseded: moved to Post-merge 1 as an owner check (codex diff r1 F3).
- codex diff r1 F1: `EnvironmentFields.tier` (the request schema) is now
  `nullable` with `null` in its enum, matching D7. The `Environment`
  response adds a non-null `tier` string through its `allOf`, which narrows
  it back. `TestOpenAPIEnvironmentTier` asserts both.
- codex diff r1 F2: the portal's `setTier` no longer reloads the list,
  which reset paging and could apply a stale filter. It keeps a per-row
  override from the PATCH response (`tierOverrides`) inside `page.tsx`.
  `usePagedList` does not expose `setItems`, and changing the hook would
  go outside `files:`.

- Merge: migration renumbered 0035 -> 0037 at merge time because another branch merged 0035 first; file renamed and references updated, no SQL change.

## Evidence

- 1 red: `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v` → FAIL: all 8 subtests; tier key missing (`tier = <nil> (present as string: false)`), case 8 `column "tier" of relation "environments" does not exist (42703)`
- 1 red: `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$' -v` → FAIL: `open migrations/0035_environment_tier.sql: file does not exist`
- 1: pkg/api/environment_tier_integration_test.go
- 1: pkg/db/environment_tier_migration_integration_test.go
- 2 red: `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$' -v` → FAIL: `open migrations/0035_environment_tier.sql: file does not exist` (before the migration)
- 2: `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$' -v` → `--- PASS: TestEnvironmentTierMigrationIntegration`
- 2: `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v` → `--- PASS: …/database_rejects_an_unknown_tier`, other 7 still FAIL (expected until step 3)
- 2: `go test -p 1 -count=1 ./pkg/db/ -run Integration` → `ok fides/pkg/db`
- 2: `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$'` with the `conrelid` line temporarily removed → FAIL `tier 'prod': err = <nil>, want SQLSTATE 23514` (the F1 guard matters; file restored)
- 3: `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v` → PASS, all 8 subtests
- 3: `go test -count=1 -p 1 ./pkg/api/ -run 'TestValidEnvironmentTier|TestEnvironmentLifecycleIntegration|Archiv'` → `ok fides/pkg/api`
- 3: `go test -p 1 -count=1 ./pkg/api/ -run '^TestCreateEnvironment$'` (fresh container) → `--- PASS: TestCreateEnvironment`
- 3: `go test -p 1 -count=1 ./pkg/api/ -run '^TestRecreatingAnArchivedEnvironmentUnarchivesIt$'` (fresh container) → `--- PASS`
- 3: `go test -p 1 -count=1 ./pkg/api/ -run '^TestListEndpointsEmptyReturnArray$'` (fresh container) → `--- PASS`
- 4: `go test -count=1 ./pkg/api/ -run 'TestOpenAPIEnvironmentTier|TestOpenAPIDocumentIsValidJSON|TestSwaggerJSONValid|Documented|TestValidEnvironmentTier' -v` → PASS (TestOpenAPIEnvironmentTier, TestEveryRouteIsDocumented, TestEveryDocumentedPathIsRegistered, TestSwaggerJSONValid)
- 5: `go test -count=1 ./cmd/cli/ -run TestEnvTierCommands -v` → `--- PASS: TestEnvTierCommands` (create --tier, set-tier)
- 5: `go run ./cmd/cli env set-tier 2>&1 | grep -q 'fides env set-tier --env' && echo dispatch-ok` → dispatch-ok
- 5: `for f in docs/cli-reference.md web/cli-reference.md; do grep -q 'fides env set-tier --env' $f && grep -q 'env create.*--tier' $f || echo MISSING $f; done` → (no output)
- 5: `bash scripts/check-docs-web-parity.sh` → docs/ and web/ document the same sections.
- 6: `unset NODE_ENV && npm run build` (after the `--no-save` peer install, see Deviations) → exit 0, `✓ Compiled successfully`, `/environments` prerendered
- 6: `npx --no-install tsc --noEmit -p .` → exit 0
- 6: `npx --no-install eslint 'src/app/(portal)/environments/page.tsx'` → exit 0- 7: `go build ./... && go vet ./...` → BUILD_VET_OK
- 7: `go test -p 1 -count=1 -timeout 30m ./...` (with FIDES_TEST_DB_DSN) → exit 0, no FAIL
- 7: `go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd'` → exit 0, all ok
- 7: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` → Files 165, Issues 0
- 7: `bash scripts/check-docs-web-parity.sh` → docs/ and web/ document the same sections.
- 7: `markdownlint-cli2 plan/… spec/… intent/… docs/cli-reference.md web/cli-reference.md` → 0 errors
- O1: `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$'` → PASS (23514 for 'prod')
- O1: pkg/db/migrations/0035_environment_tier.sql
- O2: `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v` → PASS (cases 1-6)
- O2: `go test -count=1 ./cmd/cli/ -run TestEnvTierCommands` → ok
- O3: `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v` → PASS (cases 1, 4, 7: tier present as a JSON string)
- O4: `go test -p 1 -count=1 ./pkg/db/ -run '^TestEnvironmentTierMigrationIntegration$'` → PASS (seeded row tier IS NULL after two applies)
- O4: `go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v` → PASS (cases 2-3)
- O5: `go test -count=1 ./pkg/api/ -run TestOpenAPIEnvironmentTier` → ok
- O5: `bash scripts/check-docs-web-parity.sh` → docs/ and web/ document the same sections.
- 4 red: `go test -count=1 ./pkg/api/ -run '^TestOpenAPIEnvironmentTier$'` against 5b518d5's swagger.go → FAIL: request tier not nullable/no null in enum; response has no tier string (codex diff r1 F1)
- 4: `go test -count=1 ./pkg/api/ -run 'TestOpenAPIEnvironmentTier|TestOpenAPIDocumentIsValidJSON|TestSwaggerJSONValid|Documented' -v` → PASS (after codex diff r1 F1)
- 6: `unset NODE_ENV && npm run build` (with the `--no-save` zod-to-json-schema workaround) → exit 0, `✓ Compiled successfully`, `/environments` prerendered (after codex diff r1 F2)
- 6: `npx --no-install tsc --noEmit -p .` → exit 0 (after codex diff r1 F2)
- 6: `npx --no-install eslint 'src/app/(portal)/environments/page.tsx'` → exit 0 (after codex diff r1 F2)

## Review triage

- codex r1: 7 findings
- codex r1 F1 [blocker] Migration guard matches only conname, so another schema's environments_tier_check can skip the CHECK => fixed (plan: guard adds conrelid = 'environments'::regclass; TestEnvironmentTierMigrationIntegration runs it in a temp schema that shadows public)
- codex r1 F2 [blocker] Explicit JSON null and non-string tier slip past D7 => fixed (plan: spec D7 now defines null as omitted on both routes, matching PATCH's other *string fields; non-string is the decoder's 400; cases 2, 4 and 5 test null, true and that a rejected write changes nothing)
- codex r1 F3 [blocker] Three schema.sql-only fixtures will hit a missing tier column => fixed (plan: step 3 switches them to db.Migrate, adds them to files:, verifies each alone on a fresh database)
- codex r1 F4 [blocker] No pre-merge upgrade check for O4; red forecasts inaccurate; cases not independent => fixed (plan: migration test seeds a row before 0035 and runs it twice; API test decodes to a map and asserts the key; every case has its own setup; red forecast per case, Writer 403 marked as a guard, not red)
- codex r1 F5 Rollback by dropping the column leaves 0035 in schema_migrations => fixed (plan: rollback is code-only; dropping the column is explicitly ruled out)
- codex r1 F6 CLI and portal need behavioural checks => fixed (plan: TestEnvTierCommands with httptest plus a dispatch smoke check; a successful dev write in case 4; portal manual change-and-reload check, since the portal has no test framework)
- codex r1 F7 O5 checks pass without the docs => fixed (plan: TestOpenAPIEnvironmentTier asserts the enum and description; a grep asserts both CLI-reference rows in docs/ and web/)
- codex-diff r1: 3 findings
- codex-diff r1 F1 OpenAPI tier request schema rejects JSON null although D7 accepts it => fixed (plan: EnvironmentFields.tier nullable with null in enum; Environment response narrows tier to a non-null string; TestOpenAPIEnvironmentTier covers both)
- codex-diff r1 F2 Portal tier update reloads the list, losing Load More pages and racing the filter => fixed (plan: setTier applies the PATCH response as a per-row override and no longer reloads)
- codex-diff r1 F3 Pre-merge portal set-and-clear browser check not done => rejected: needs a browser and admin login; moved to Post-merge 1 as an owner check
