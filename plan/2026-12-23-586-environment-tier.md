---
status: draft
issue: 586
spec: spec/2026-12-23-586-environment-tier.md
tiers:
  1: "standard — new integration test; its red run is the check"
  2: "heavy — schema migration on every tenant, regardless of size"
  3: "standard — validation at the API trust boundary and upsert/PATCH semantics, checked by step 1's test and a unit table"
  4: "light — one OpenAPI schema property, checked by the existing drift tests"
  5: "light — one CLI flag, one subcommand and two doc rows, checked by build, vet and the parity script"
  6: "standard — portal UI change; the check is the build plus a manual look"
  7: "light — gates only, no edits"
reviewers:
  - codex        # plan review (agent-team on)
  - codex-diff   # diff review (agent-team on)
files:
  - plan/2026-12-23-586-environment-tier.md
  - pkg/db/migrations/0035_environment_tier.sql
  - pkg/api/environment_handlers.go
  - pkg/api/environment_tier_test.go
  - pkg/api/environment_tier_integration_test.go
  - pkg/api/swagger.go
  - cmd/cli/environment.go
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
- **D7:** create: omitted or `""` keeps the stored tier on the name upsert
  (NULL on a new row), a value sets it. PATCH: omitted keeps, `""` clears,
  a value sets. Anything else is a 400
  `invalid tier: must be production, staging or dev`; matching is exact.
- **D8:** CLI `fides env create --tier` and new
  `fides env set-tier --env <id> --tier <tier>`. No general update command.
- **D9:** portal: a tier `Chip` next to the name and a per-row tier
  `<select>` that PATCHes. There is no create form to extend.
- **D10:** additive: no switch, no `docs/UPGRADING.md` section. MCP needs no
  change (it passes the list body through, `cmd/mcp/main.go:511-519`).

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 tier is production, staging, dev or unset; the DB rejects others | `TestIntegrationEnvironmentTier` direct-insert case (SQLSTATE 23514) | pre-merge |
| O2 an admin sets and changes the tier via API, CLI and portal | `TestIntegrationEnvironmentTier` create/PATCH/clear/403 cases; `go build ./cmd/cli`; `npm run build` | pre-merge |
| O3 list, get, CLI and MCP output show the tier | `TestIntegrationEnvironmentTier` GET, PATCH and list reads | pre-merge |
| O4 existing environments stay unset; re-registration keeps the tier | `TestIntegrationEnvironmentTier` upsert-without-tier and new-row cases | pre-merge |
| O5 OpenAPI and CLI reference describe the field | `go test ./pkg/api -run 'OpenAPI\|Documented\|Swagger'`; `bash scripts/check-docs-web-parity.sh` | pre-merge |

## Steps

1. **Red test.** `pkg/api/environment_tier_integration_test.go` (new):
   `TestIntegrationEnvironmentTier`, run against the unchanged code.
   → verify by
   `FIDES_TEST_DB_DSN='host=localhost port=55478 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationEnvironmentTier$' -v -timeout 30m`.
   Expected red: every case that reads or rejects a tier fails (the column
   does not exist, and the handlers ignore `tier`).
   Deps: none
   Traps:
   - Reuse `newRouteAuthFixture(t)` (`pkg/api/auth_routes_integration_test.go:64`)
     and `serveMutation`, as `TestEnvironmentLifecycleIntegration` does
     (`pkg/api/environment_lifecycle_integration_test.go:18-32`). Sessions:
     `f.sessions[auth.RoleAdmin]`, `[auth.RoleWriter]`, `[auth.RoleViewer]`.
     Direct SQL goes through `f.pool`. The fixture skips without
     `FIDES_TEST_DB_DSN`.
   - Decode responses into a local struct with `Tier string`, not
     `environmentRecord`, so the test compiles before step 3.
   - Cases (`t.Run` subtests), each with its own environment name:
     1. create `{"name":"t-prod","type":"k8s","tier":"production"}` → 201,
        body `tier` = `production`; GET → `production`.
     2. re-POST the same name without `tier` → 201, `tier` still
        `production` (O4); and with `"tier":""` → still `production`.
     3. create without `tier` → GET `tier` = `""` (O4).
     4. PATCH `{"tier":"staging"}` → 200 `staging`; PATCH `{"name":"x2"}`
        keeps `staging`; PATCH `{"tier":""}` → `""`.
     5. invalid: POST and PATCH with `Production`, `prod` and
        `development` → 400 with body containing `invalid tier`.
     6. Writer PATCH `{"tier":"dev"}` → 403 (D5).
     7. list `GET /api/v1/environments?name=t-prod` (viewer) → the item has
        `tier` = `production` (O3).
     8. `f.pool.Exec("UPDATE environments SET tier = 'prod' WHERE id = $1")`
        → a `*pq.Error` with `Code == "23514"` (O1).
   - The name must contain `Integration` (CI runs `-run 'Integration|EndToEnd'`).
   Skills: none

2. **Migration.** `pkg/db/migrations/0035_environment_tier.sql` (new): a
   short header comment (why, NULL = unset, never inferred), then the
   statement from the spec:
   `ALTER TABLE environments ADD COLUMN IF NOT EXISTS tier TEXT;` and a
   `DO $$` block that adds `environments_tier_check`
   `CHECK (tier IN ('production','staging','dev'))` only when
   `pg_constraint` has no row of that name.
   → verify by step 1's command (case 8 turns green; the others stay red
   until step 3), and
   `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/db/ -run Integration -timeout 30m`
   (applies every migration twice on a fresh schema).
   Deps: 1
   Traps:
   - Do not edit `schema.sql` or `pkg/db/migrations/0001_init.sql`
     (`pkg/db/migrate_test.go:19-25` keeps them identical).
   - Idempotent: `ADD COLUMN IF NOT EXISTS`, and the constraint guard;
     Postgres has no `ADD CONSTRAINT IF NOT EXISTS`.
   - No backfill, so no FORCE RLS toggle; no `schema-rls.sql` change
     (`environments` is already listed, `schema-rls.sql:51`).
   - Re-check `ls pkg/db/migrations | tail -1` before creating; the lead
     renumbers at merge on a clash.
   - Red line for Evidence: step 1's case 8 before this step.
   Skills: none

3. **Handlers.** `pkg/api/environment_handlers.go`, plus
   `pkg/api/environment_tier_test.go` (new, unit).
   - `:29-33` `createEnvironmentReq`: add `Tier string` (tag `json:"tier"`).
   - New `validEnvironmentTier(s string) bool`: `""`, `production`,
     `staging`, `dev`.
   - `:44-52` create: after decoding, reject an invalid tier with
     `http.Error(w, "invalid tier: must be production, staging or dev", 400)`.
   - `:53-61` create SQL: add `tier` to the column list with
     `NULLIF($7, '')`; append to the `SET`
     `tier = COALESCE(EXCLUDED.tier, environments.tier)`; `RETURNING id,
     COALESCE(tier, '')`; scan into `id` and a `tier` variable, and pass
     `req.Tier` as `$7`. Keep `$6` (`create_only`) where it is.
   - `:72-74` the 201 body: add `"tier": tier` (the stored one).
   - `:95-97` get: select `COALESCE(tier, '')` after `archived`.
   - `:112-125` PATCH: add `Tier *string` (tag `json:"tier"`) to the request
     struct; reject a non-nil invalid tier with the same 400.
   - `:127-132` PATCH SQL: add
     `tier = CASE WHEN $6::text IS NULL THEN tier ELSE NULLIF($6, '') END`
     and `COALESCE(tier, '')` to `RETURNING`; pass `req.Tier` as `$6`.
   - `:139` `writeEnvironmentRecord`: scan `&env.Tier` last.
   - `:161-170` `environmentView`: add `Tier string` (tag `json:"tier"`).
   - `:183-186` and `:202` list: select `COALESCE(tier, '')` before
     `archived` (keep `/* page keys */` after the last column) and scan
     `&ev.Tier`.
   - `:328-330` audit export: select and scan the tier too.
   - Unit test `TestValidEnvironmentTier`: a table with the three values and
     `""` true; `Production`, `prod`, `development`, `" production"` false.
   → verify by step 1's command (all green) and
   `go test -count=1 ./pkg/api/ -run 'TestValidEnvironmentTier|TestEnvironmentLifecycleIntegration|TestCreateEnvironment|Archiv'`
   with `FIDES_TEST_DB_DSN` set.
   Deps: 2
   Traps:
   - Every SELECT that feeds `writeEnvironmentRecord` must add the tier in
     the same position as its scan: create-return is separate, but get and
     PATCH share the scan.
   - `$6::text` needs the cast, or Postgres cannot type an untyped NULL in
     `CASE`.
   - Keep the `ON CONFLICT … WHERE NOT $6` guard of `create_only` intact.
   - Do not change routes or roles (D5).
   Skills: none

4. **OpenAPI.** `pkg/api/swagger.go:3899-3909` `EnvironmentFields`: add
   `"tier": { "type": "string", "enum": ["", "production", "staging", "dev"],
   "description": "Lifecycle tier. Empty means unset. On create, omitted or
   empty keeps the stored tier; on PATCH, empty clears it." }`.
   → verify by `go test -count=1 ./pkg/api/ -run 'Documented|OpenAPI|Swagger'`.
   Deps: 3
   Traps: POST, PATCH and the `Environment` response all reference this
   schema (`:673`, `:714`, `:4052`); edit it once. The file is JSON inside a
   Go raw string: keep commas valid.
   Skills: none

5. **CLI and docs.**
   - `cmd/cli/environment.go:18-33` `handleEnvCreate`: add
     `tier := cmd.String("tier", "", "lifecycle tier: production|staging|dev")`,
     send `"tier": *tier`, and add `[--tier <t>]` to the usage line and the
     comment.
   - Same file, new `handleEnvSetTier` (copy `handleEnvArchive`,
     `:135-150`): flags `--env` and `--tier`, both required; call
     `jsonRequest(config, http.MethodPatch, "/api/v1/environments/"+*env,
     map[string]any{"tier": *tier})` (`cmd/cli/requests.go:64`), `fail`,
     print the body.
   - `cmd/cli/main.go:133-147`: add `case "set-tier":` and `set-tier` to the
     `env` usage line at `:146`; add a `printUsage` line after `:203`.
   - `docs/cli-reference.md:125` and `web/cli-reference.md:125`: add
     `[--tier production\|staging\|dev]` to the `env create` row; add a row
     after `:128`: `fides env set-tier --env <id> --tier <t>` "Set an
     environment's lifecycle tier (Admin). Fides never infers it from the
     runtime type."
   → verify by `go build ./... && go vet ./cmd/cli/` and
   `bash scripts/check-docs-web-parity.sh`.
   Deps: 3
   Traps: keep the `docs/` and `web/` rows identical; escape `|` inside
   table cells as `\|`. `net/http` may need importing in `environment.go`.
   Skills: none

6. **Portal.** `portal/src/app/(portal)/environments/page.tsx`.
   - `:12-15` `Env`: add `tier?: string`.
   - `:5` import `api` from `@/lib/api` alongside `apiPost`.
   - Next to `setArchived` (`:59-67`) add `setTier(id, tier)`, the same
     shape: it calls `api("PATCH", path, { tier })` with the path
     `/api/v1/environments/${id}`, then `load(path)`, errors into `setErr`.
   - `:186-187`: after the runtime chip, show
     `{e.tier && <span className="ml-2"><Chip tone={e.tier === "production" ? "gold" : "muted"}>{e.tier}</Chip></span>}`.
   - In the row's action group (`:190-200`), a `<select>` with an
     `aria-label="Tier"`, value `e.tier ?? ""`, options unset (`""`),
     production, staging, dev; `onClick` stops propagation; `onChange`
     calls `setTier`; disabled while `busy === e.id`.
   → verify by
   `cd portal && NODE_ENV=development npm ci --include=dev && unset NODE_ENV && npm run build`
   (succeeds), then a manual look in `npm run dev` against a local server.
   Deps: 3
   Traps:
   - Read `portal/AGENTS.md` first (Next 16).
   - Edit only `portal/src/…`. Do not touch `web/`: `Dockerfile.server:12-13,36-40`
     builds the portal and replaces `web/` in the image. The HTML still in
     git under `web/` is stale (last changed in `8d4abc3`), and recent
     portal PRs leave it alone; so does this one.
   - The two-step `NODE_ENV` dance in `CLAUDE.md`; a set `NODE_ENV` breaks
     prerender with a misleading `useContext` error.
   - The row is a `role="button"` div: the select must stop click and
     keydown propagation, or changing it also selects the row.
   Skills: none

7. **Gates.** No edits.
   → verify by `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   gosec
   (`GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`);
   the integration suite on port 55478
   (`go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd'`);
   `bash scripts/check-docs-web-parity.sh`; `markdownlint-cli2` on the
   changed `.md` files.
   Deps: 1-6
   Traps: run Postgres with `-c fsync=off`; use the keyword DSN form; remove
   the container afterwards.
   Skills: none

## Post-merge

1. After the next sarc-aws deploy, confirm the migration applied:
   `GET /api/v1/environments` returns `"tier": ""` on existing
   environments. Setting real tiers is the owner's call, not part of this
   issue.

## Tests

- New: `TestIntegrationEnvironmentTier` (8 cases, above) and
  `TestValidEnvironmentTier` (unit table).
- Existing that must stay green: `TestEnvironmentLifecycleIntegration`,
  `TestCreateEnvironment`, the archive tests in
  `environment_archive_integration_test.go`, the OpenAPI drift tests, and
  `pkg/db` migration tests.
- Expected: all pass; portal build succeeds; parity script prints no
  differences.

## Rollback

- Revert the PR. The column can stay: it is nullable, and nothing reads it
  once the code is reverted.
- To remove it as well:
  `ALTER TABLE environments DROP CONSTRAINT IF EXISTS environments_tier_check, DROP COLUMN IF EXISTS tier;`
  This loses any tiers set since the deploy.

## Deviations

None yet.

## Evidence

## Review triage
