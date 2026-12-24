---
status: approved
issue: 591
spec: spec/2026-12-23-591-vuln-risk-acceptance.md
tiers:
  1: "heavy — migration and a change to what the change gate reads"
  2: "heavy — security: writes that mark risk accepted, tenant check with no RLS backstop"
  3: "heavy — tenant isolation; a wrong answer hides exposure"
  4: "heavy — security: parses untrusted input and writes acceptances in one transaction"
  5: "standard — CLI flags, a subcommand and an MCP parameter with request tests"
  6: "standard — portal page, checked by the build"
  7: "standard — documentation in several files, checked by parity and lint"
  8: "light — gates only, no edits"
reviewers:
  - codex        # plan review: agent-team on and steps are heavy
  - codex-diff   # diff review: a provider other than the implementer (Claude)
files:
  - plan/2026-12-23-591-vuln-risk-acceptance.md
  - spec/2026-12-23-591-vuln-risk-acceptance.md
  - intent/2026-12-23-591-vuln-risk-acceptance.md
  - pkg/db/migrations/0049_exception_vuln_scope.sql
  - pkg/db/migrate_test.go
  - pkg/db/rls_coverage_test.go
  - pkg/api/exceptions.go
  - pkg/api/exceptions_import.go
  - pkg/api/exceptions_import_test.go
  - pkg/api/exceptions_integration_test.go
  - pkg/api/vuln_exceptions_integration_test.go
  - pkg/api/change_gate.go
  - pkg/api/audit_pack.go
  - pkg/api/exposure.go
  - pkg/api/exposure_test.go
  - pkg/api/exposure_integration_test.go
  - pkg/api/server.go
  - pkg/api/swagger.go
  - pkg/api/auth_routes_test.go
  - pkg/api/auth_routes_integration_test.go
  - pkg/api/documented_mutation_roles_integration_test.go
  - pkg/api/pagination_integration_test.go
  - cmd/cli/governance.go
  - cmd/cli/governance_test.go
  - cmd/cli/exposure.go
  - cmd/cli/exposure_test.go
  - cmd/cli/requests.go
  - cmd/cli/main.go
  - cmd/cli/main_cover2_test.go
  - cmd/mcp/main.go
  - cmd/mcp/read_only_test.go
  - cmd/mcp/pagination_test.go
  - go.mod
  - go.sum
  - "portal/src/app/(portal)/exceptions/page.tsx"
  - portal/src/lib/api.ts
  - docs/exposure.md
  - web/exposure.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/mcp-server.md
  - web/mcp-server.md
  - docs/features.md
  - web/features.md
  - docs/first-run.md
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
dependencies:
  - go.mod   # go.yaml.in/yaml/v3 v3.0.4 from indirect to direct
  - go.sum
---

# Plan: Vulnerability risk acceptance and `.snyk` import

Base: `fix/588-exposure-api` (PR #616). Rebase on `main` once it is merged. Do
not depend on #589 code.

## Summary of the approved decisions

A vulnerability acceptance is a `control_exceptions` row with `vuln_id <> ''`.
It marks findings; it never hides them. It is not VEX.

- **D1:** no feature switch.
- **D2:** the change gate reads only `vuln_id = ''`; the audit pack keeps
  vulnerability rows and adds their scope.
- **D3:** with `vuln_id`, `control_key` defaults to `vulnerability` (else 400),
  `approved_by` is required, `vuln_id` <= 128 bytes. `package_purl` or
  `environment_id` without `vuln_id` is 400. The environment must belong to the
  caller's org. Expiry rules unchanged.
- **D4:** `package_purl` has no version, qualifiers or subpath (else 400); `/@`
  is stored as `/%40`; findings are compared without `?`, `#` and `@version`.
- **D5:** a package scope matches an item when its findings carry at least one
  purl and all carried purls equal it.
- **D6:** `vuln_id` matches the `vuln_id` or an alias of any finding in the item.
- **D7:** each exposure entry has `accepted`; the item is accepted when all
  running entries are, or, with none running, when an acceptance without an
  environment matches. `accepted_by` = every active acceptance covering any part.
- **D8:** `accepted=true|false` applies to the same entry as `environment`,
  `tier`, `running` when any is set, else to the item.
- **D9:** active = `NOT revoked AND expires_at > now()`; events unchanged.
- **D10:** Snyk import: Admin, 1 MiB, `approved_by` required, one row per id and
  path, one transaction, `[path: ...]` prefix and warning for non-`*` paths,
  skip what has no future expiry or no reason.
- **D11:** an entry identical to any existing row, revoked or not, is skipped as
  `already imported`.
- **D12:** `fides exception` gains `--vuln`, `--package`, `--env`, `import-snyk`;
  `fides exposure` and MCP `get_exposure` gain `accepted`.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 An admin can accept a vulnerability until a date, scoped | `TestIntegrationVulnException` | pre-merge |
| O2 The exposure list marks and filters accepted findings correctly | `TestIntegrationVulnException` | pre-merge |
| O3 An acceptance never waives a control | `TestIntegrationVulnExceptionDoesNotWaiveControls` | pre-merge |
| O4 A `.snyk` file imports; ignores without a future expiry are refused | `TestIntegrationImportSnyk`, `TestParseSnykIgnores` | pre-merge |
| O5 CLI, MCP, portal and docs agree | step 8 gates | pre-merge |

## Steps

Integration check setup, used below as `$PG`:

```bash
docker run -d --rm --name fides-591-pg -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides \
  -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=$(docker port fides-591-pg 5432 | head -1 | cut -d: -f2) user=postgres password=pg dbname=fides sslmode=disable"
```

1. Migration and readers. New
   `pkg/db/migrations/0049_exception_vuln_scope.sql`:

   ```sql
   ALTER TABLE control_exceptions ADD COLUMN IF NOT EXISTS vuln_id VARCHAR(128) NOT NULL DEFAULT '';
   ALTER TABLE control_exceptions ADD COLUMN IF NOT EXISTS package_purl VARCHAR(512) NOT NULL DEFAULT '';
   ALTER TABLE control_exceptions ADD COLUMN IF NOT EXISTS environment_id UUID REFERENCES environments(id) ON DELETE CASCADE;
   CREATE INDEX IF NOT EXISTS idx_control_exceptions_vuln ON control_exceptions (org_id, vuln_id) WHERE vuln_id <> '';
   ```

   `pkg/api/change_gate.go:113-115`: add `AND vuln_id = ''`.
   `pkg/api/audit_pack.go:46-62`: select the three columns and add them to the
   entry when `vuln_id` is set. `pkg/api/exceptions_integration_test.go:37`:
   apply 0049 after 0023.
   New `TestIntegrationVulnExceptionDoesNotWaiveControls` in
   `pkg/api/vuln_exceptions_integration_test.go`: a failing control keyed
   `vulnerability` and one keyed otherwise, a vulnerability row inserted by SQL,
   both stay `failed` and `waivers` is empty.
   Red: write the migration and test first, run before the `change_gate.go`
   edit; the `vulnerability` control shows as waived.
   → verify by `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ -run 'Integration'`.
   Deps: none.
   Traps: never edit `schema.sql` or `0001_init.sql`; the migration is
   idempotent; the gate swallows a waiver query error
   (`change_gate.go:113`), so a test that skips 0049 loses all waivers silently;
   no new table, so `schema-rls.sql` is unchanged.
   Skills: none.

2. Create and list. `pkg/api/exceptions.go:12-72`: add `vuln_id`,
   `package_purl`, `environment_id` to `createExceptionReq`; apply D3 and D4
   (validate the purl with `packageurl.FromString` after `/@` → `/%40`; reject a
   version, qualifiers, subpath or over 512 bytes; reject NUL bytes); check the
   environment with `SELECT EXISTS(SELECT 1 FROM environments WHERE id=$1 AND
   org_id=$2)` through `s.q`; insert and echo the fields.
   `exceptions.go:86-108`: return `vuln_id`, `package_purl`, `environment_id`
   (null when unset) and `environment_name` from a subquery on `environments`
   with `e.org_id = $1`, keeping `/* page keys */`.
   `pkg/api/swagger.go:2222-2267`: describe the new request and response fields.
   Test: the create and validation cases of `TestIntegrationVulnException`
   (no approver, wrong `control_key`, scope without `vuln_id`, versioned purl,
   foreign-org environment → 400; existing control waiver still 201).
   Red: run the test before the edit; the foreign environment returns 201.
   → verify by `go test -p 1 -count=1 ./pkg/api/ -run 'Integration|OpenAPI|Documented|Registered'`.
   Deps: 1.
   Traps: `artifacts.sha256` and environment ids are not protected by RLS on
   every path, so filter `org_id` explicitly; keep the existing 400 messages.
   Skills: none.

3. Exposure. `pkg/api/exposure.go`:
   - `:21-29` add `Accepted bool` to `exposureEntry`; `:48` drop the comment and
     add `AcceptedBy []string` (`accepted_by`, never null).
   - `:118-178` in `exposureSQL`: CTE `acc` (active rows of `$1` with
     `vuln_id <> ''`); move `grouped` before `ex` and add to it `bases`,
     `array_agg(DISTINCT base) FILTER (WHERE f.package_purl <> '')`, with base =
     `regexp_replace(regexp_replace(replace(f.package_purl,'/@','/%40'),'[?#].*$',''),'@[^/@]*$','')`;
     CTE `cover` = `f` joined to `acc` on `a.vuln_id = f.vuln_id OR a.vuln_id =
     ANY(f.aliases)`, joined to `grouped`, where `a.package_purl = '' OR
     g.bases = ARRAY[a.package_purl]`, distinct (group key, id, environment);
     each entry gets `'accepted', EXISTS(cover for the key with environment NULL
     or e.id)`; the outer row gets `accepted` per D7 and `accepted_by`.
   - `:176-177` `$9` accepted filter per D8: inside the entry `EXISTS`
     (`x->>'accepted' = $9`) when `$6`, `$7` or `$8` is set, else on the item.
   - `:181-218` add `accepted` to the names and the true/false check; return
     `$2..$9`. `:240-258` scan the two new columns.

   `pkg/api/swagger.go:59-160`: add the `accepted` parameter.
   Tests, `TestIntegrationVulnException`: scoped to a vuln → `accepted: true`
   and the id in `accepted_by`; `expires_at` in the past → false; revoked →
   false; package scope matches only that package, and a purl-less Snyk row in
   the same item does not block; a mixed-purl item stays false; environment
   scope: entry true, item false while another environment runs it, true for
   `environment=<id>&accepted=true`; alias match; `accepted=false` leaves out
   the accepted item; another org's row changes nothing.
   Red: run before the edit; `accepted` is false and the filter is ignored.
   → verify by `go test -p 1 -count=1 ./pkg/api/ -run 'Exposure|VulnException'`.
   Deps: 1, 2.
   Traps: every `environments` join carries `e.org_id = $1`; paging appends its
   arguments after `$9`; #589 may edit the same query.
   Skills: none.

4. Snyk import. New `pkg/api/exceptions_import.go`: `parseSnykIgnores` (pure:
   `map[string][]map[string]{reason, expires string}` under `ignore`, sorted by
   id, returns rows, skipped and warnings per D10) and
   `handleImportSnykIgnores`: read with `http.MaxBytesReader(w, r.Body, 1<<20)`,
   require `approved_by` (trimmed, at most 255 bytes), one transaction with
   `set_config('app.current_org', ...)` copied from `pkg/api/vex.go:236-262`,
   insert with `... SELECT ... WHERE NOT EXISTS` per D11 and count
   `already imported` in `skipped`. Respond
   `{imported, skipped:[{id,path,reason}], warnings}` with empty arrays, not
   null. Register `POST /api/v1/exceptions/import/snyk` with
   `withMutationRole(auth.RoleAdmin, ...)` next to `pkg/api/server.go:135-137`;
   add it to `swagger.go` and to `mutationRoutes`
   (`pkg/api/auth_routes_test.go:52-53`; status 400 with the `approved_by`
   message as the check, because the inventory cannot pass a query string).
   `go mod tidy` promotes `go.yaml.in/yaml/v3`.
   Tests: `TestParseSnykIgnores` (`*`, a path entry, no expiry, past expiry,
   bad date, no reason, unquoted timestamp) and `TestIntegrationImportSnyk`
   (counts, second import imports 0, a revoked entry stays revoked, over 1 MiB →
   4xx, invalid YAML → 400, non-admin 403, `accepted: true` afterwards).
   Red: run before adding the route; it answers 404/405.
   → verify by `go test -p 1 -count=1 ./pkg/api/ -run 'Snyk|MutationRoute|OpenAPI|Registered|Documented'`.
   Deps: 1, 3.
   Traps: never log the body; `go.sum` should not change; no network.
   Skills: none.

5. CLI and MCP. `cmd/cli/governance.go:444-465`: `--vuln`, `--package`, `--env`
   on `create` (`--control` optional with `--vuln`); new `import-snyk --file
   .snyk --approved-by <name> [--reason-prefix <text>]` that sends the file
   bytes as `application/yaml` through a small `postRaw` in
   `cmd/cli/requests.go` (`post` marshals JSON) and prints the response; query
   values escaped with `url.Values`. `cmd/cli/exposure.go:32`: add `accepted`,
   and to `exposureUsage` (`:11-13`). Update the `exception` line in
   `printUsage` (`cmd/cli/main.go`). `cmd/mcp/main.go:354-364`: property
   `accepted`; `:613`: add the key.
   Tests: request-shape cases beside `cmd/cli/main_cover2_test.go:202` and in
   `cmd/cli/exposure_test.go`; an MCP query-string case.
   → verify by `go test -count=1 ./cmd/...`.
   Deps: 2, 3, 4.
   Traps: the command is `exception`, not `exceptions`.
   Skills: none.

6. Portal. `portal/src/app/(portal)/exceptions/page.tsx`: add the fields to the
   type; show Vulnerability, Package and Environment (`environment_name`)
   columns only when some row has one; optional "Vulnerability ID" input that
   sends `vuln_id` and omits `control_key`; label "Approved by" as required for
   it; adjust the page text. Label the new input.
   → verify by `cd portal && NODE_ENV=development npm ci --include=dev && unset NODE_ENV && npm run build`.
   Deps: 2.
   Traps: read `portal/AGENTS.md`; never edit `web/` build output.
   Skills: none.

7. Docs. `docs/exposure.md` and `web/exposure.md`: new `## Accepting risk`
   (not VEX, scope, expiry, per-environment rule, `.snyk` import and its path
   widening) and replace "`accepted` is always `false` for now"; add the
   `accepted` parameter row. `docs/cli-reference.md` and
   `web/cli-reference.md`: `fides exception` rows and `--accepted`.
   `docs/UPGRADING.md` top section: before downgrading, revoke vulnerability
   exceptions, because older versions read them as waivers for the control
   `vulnerability`. `mcp-server.md` and `features.md` pairs and
   `docs/first-run.md:64` where they list these surfaces.
   → verify by `bash scripts/check-docs-web-parity.sh && markdownlint-cli2 docs/*.md web/*.md`.
   Deps: 2, 3, 4, 5.
   Traps: both copies need the same `##`/`###` headings.
   Skills: none.

8. Gates, then remove the container (`docker rm -f fides-591-pg`).
   → verify by the commands under Tests, all exit 0.
   Deps: 1-7.
   Traps: always `-p 1`; packages share one database.
   Skills: none.

## Post-merge

1. Deploy as usual (the server applies 0049 on boot). Confirm
   `GET /api/v1/exposure?accepted=false` answers 200 and the Exceptions page
   loads.

## Tests

```bash
go build ./... && go vet ./...
go test -p 1 -count=1 ./...
go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd'
GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...
bash scripts/check-docs-web-parity.sh
(cd portal && unset NODE_ENV && npm run build)
```

Each new test must fail without its change. Prove it per step as written: add
the test first and run it before the code edit (or remove the edit by hand and
rerun), and record the failing line under Evidence as `- <n> red:`.

## Rollback

First revoke the acceptances
(`UPDATE control_exceptions SET revoked = true WHERE vuln_id <> ''`), then
revert the PR and redeploy. The columns and index can stay; old code ignores
them. Without the revoke, old code treats those rows as waivers for a control
keyed `vulnerability`.

## Deviations

- Step 4: `go mod tidy` also added `golang.org/x/crypto/openpgp` and rewrote
  `go.sum`. Both files were restored from HEAD and `go.yaml.in/yaml/v3` was
  moved to the direct block by hand; `go.sum` is unchanged.
- Step 4: the import answers 200 (the plan named no status).
- Step 5: `printUsage` had no `exception` line, so one was added.
- Step 6: the page had no "Approved by" input, so one was added.
  `portal/src/lib/api.ts` needed no change.
- Step 6: the plan's `npm ci` reaches the npm registry or cache, outside the
  implementer's "Go module downloads only" network rule.
- Step 7: `.claude/skills/fides/reference/configuration.md` needed no change (no
  new setting).
- Step 8: one extra assertion for the audit pack scope was added to
  `TestIntegrationVulnException` after the full gate run; `go vet`, `./pkg/api/`
  and golangci-lint were rerun after it.

## Evidence

- 1 red: `go test ./pkg/api/ -run 'VulnException|ControlException|Exception'` ->
  FAIL, both controls in `waived`
- 1: `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ -run 'Integration'` -> ok
- 2 red: `go test ./pkg/api/ -run 'TestIntegrationVulnException$'` -> FAIL, wrong
  `control_key` and scope without `vuln_id` answer 201
- 2: `go test ./pkg/api/ -run 'VulnException|OpenAPI|Documented|Registered|Exception|Swagger'`
  -> ok
- 3 red: `go test ./pkg/api/ -run 'TestIntegrationVulnException$'` (struct fields
  only) -> FAIL, `accepted` false everywhere
- 3: `go test ./pkg/api/ -run 'Exposure|VulnException'` -> ok
- 4 red: `go test ./pkg/api/ -run 'Snyk'` -> build failure without the parser,
  then `import = 405` before the route
- 4: `go test ./pkg/api/ -run 'Snyk|MutationRoute|OpenAPI|Registered|Documented|VulnException'`
  -> ok
- 5 red: `go test -count=1 ./cmd/...` -> FAIL (`--accepted` unknown; MCP sends no
  `accepted`)
- 5: `go test -count=1 ./cmd/...` -> ok
- 6 red: none, the portal has no test for this page
- 6: `npm ci` and `npm run build` -> ok
- 7 red: `grep -c "Accepting risk" docs/exposure.md web/exposure.md` -> 0, 0
- 7: `bash scripts/check-docs-web-parity.sh` -> ok; `markdownlint-cli2` on the
  changed `.md` files -> 0 errors
- 8 red: `go test -p 1 -count=1 ./...` -> FAIL,
  `TestMutationAuthorizationIntegration` wants the exact `approved_by` message
- 8: `go build ./...`, `go vet ./...` -> ok
- 8: `go test -p 1 -count=1 -timeout 30m ./...` -> ok
- 8: CI integration command (`-run 'Integration|EndToEnd'`, with `./pkg/vulnfeed/`,
  `-timeout 30m`) -> ok
- 8: gosec v2.28.0 -> 0 issues; golangci-lint v2.12.2 -> 0 issues
- 8: container `fides-591-pg` removed

## Review triage

- codex r1: not obtained (quota_exhausted)
- codex-diff r1: not obtained (quota_exhausted)
