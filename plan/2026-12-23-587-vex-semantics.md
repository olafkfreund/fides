---
status: approved
issue: 587
spec: spec/2026-12-23-587-vex-semantics.md
tiers:
  1: "standard — merge of main into a stacked branch, with possible conflicts"
  2: "heavy — migration that moves data under forced RLS"
  3: "heavy — decides what security reports hide"
  4: "heavy — security: write input decides suppression"
  5: "heavy — security: untrusted document import that can suppress findings"
  6: "standard — CLI subcommand with a request test"
  7: "standard — docs in several files with a parity check"
  8: "light — gates only, no edits"
reviewers:
  - codex        # plan review: five heavy steps, and D5 goes beyond the issue
  - codex-diff   # diff review: suppression SQL needs a reader other than the implementer
files:
  - plan/2026-12-23-587-vex-semantics.md
  - pkg/db/migrations/*_vex_subcomponent.sql
  - pkg/db/migrate_test.go
  - pkg/api/vex.go
  - pkg/api/vex_test.go
  - pkg/api/vex_integration_test.go
  - pkg/api/impact.go
  - pkg/api/cra_incidents.go
  - pkg/api/cra_cases.go
  - pkg/api/findings.go
  - pkg/api/findings_integration_test.go
  - pkg/api/impact_integration_test.go
  - pkg/api/cra_incidents_integration_test.go
  - pkg/api/cra_cases_integration_test.go
  - pkg/api/server.go
  - pkg/api/swagger.go
  - pkg/api/swagger_test.go
  - pkg/api/auth_routes_test.go
  - pkg/api/auth_routes_integration_test.go
  - cmd/cli/vuln.go
  - cmd/cli/main.go
  - cmd/cli/request_contract_more_test.go
  - charts/fides/values.yaml
  - docs/UPGRADING.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/features.md
  - web/features.md
dependencies: []
---

# Plan: Correct VEX semantics and OpenVEX import

## Summary of the approved decisions

- **D1:** migration `0042_vex_subcomponent.sql`: `subcomponent`, `source`,
  move purl products under lifted forced RLS, `idx_vex_latest`.
- **D2:** one winner per finding: product set, subcomponent set, newest,
  non-suppressing status, `id`. Suppressed when it is `not_affected` or
  `fixed`.
- **D3:** applies when org matches, `cve_id` is the id or an alias, product is
  `''` or the digest, subcomponent is `''`, the finding's purl, or (finding
  without purl) an SBOM purl.
- **D4:** a subcomponent matches the purl, the purl without qualifiers or
  subpath, or also without `@version`.
- **D5:** a legacy `artifact_vulnerabilities` row is suppressed only if the
  legacy rule says so **and** no open finding with a purl for that artifact
  and id or alias is unsuppressed.
- **D6:** `FIDES_VEX_V2_ENABLED` default off. Off: old rules reading
  `subcomponent`, plus `vex_v2_preview {would_hide, would_show}`. Writes do
  not depend on it.
- **D7:** `POST /api/v1/vex` takes `subcomponent`; purl `product` moves with a
  warning; both set is 400; `cve` over 64 or subcomponent over 512 is 400.
- **D8:** OpenVEX product from `@id`, else `identifiers.purl`; sha256 digest;
  a product without a digest is skipped with a warning (never org-wide).
- **D9:** the import refuses the whole document (400, no rows) for invalid
  input, and caps at 10000 rows and 5 MiB.
- **D10:** `created_at` from statement, else document timestamp, else now;
  future becomes now with a warning.
- **D11:** readers are `impact`, CRA report, CRA case impact links.
  `vexSuppressesFinding` is for #585 and #588.

The spec's worked example table is the expected behaviour for step 3.

## Steps

Test database for the checks (remove it afterwards):

```bash
docker run -d --rm --name fides587-pg -e POSTGRES_PASSWORD=pg \
  -e POSTGRES_DB=fides -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
docker port fides587-pg 5432   # read the port
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=<port> user=postgres password=pg dbname=fides sslmode=disable"
# when done: docker rm -f fides587-pg
```

Line numbers are those of this branch before step 1; after it, find the code
by the names given.

1. **Bring `origin/main` into the branch** (manager only; a worker never
   merges or commits). This branch lacks #597 (#579): here
   `pkg/api/cra_incidents.go:67-73` and `:141-147` still hold two inline
   copies of the VEX SQL, while on main both use `vexSuppressesArtifact`.
   - Check: `go build ./... && grep -c 'FROM vex_statements' pkg/api/cra_incidents.go`
     prints `0`.
   - Deps: none. If #582 is rebased or merged first, take its final form.
   - Traps: main has `0035_environment_snapshots_latest_idx.sql` and this
     branch `0035_vulnerability_findings.sql`; #582 renumbers its own to 0041.
     Do not renumber it here unless #582 already did.

2. **Migration** `pkg/db/migrations/0042_vex_subcomponent.sql` (new).
   - Content: two `ADD COLUMN IF NOT EXISTS` (D1); a `DO $$` block copied in
     shape from `0033_cra_reminders.sql:46-63` (read
     `relforcerowsecurity` of `vex_statements`, `NO FORCE`, then
     `UPDATE vex_statements SET subcomponent = product, product = '' WHERE
     product LIKE 'pkg:%' AND subcomponent = '';`, restore `FORCE`);
     `CREATE INDEX IF NOT EXISTS idx_vex_latest ON vex_statements
     (org_id, cve_id, product, subcomponent, created_at DESC, id DESC);`.
   - Test first: `TestIntegrationVEXSubcomponentBackfill` in
     `pkg/api/vex_integration_test.go`, on `newRouteAuthFixture`
     (`pkg/api/auth_routes_integration_test.go:64`), with the non-superuser
     owner setup of `TestIntegrationFindingsBackfill`
     (`pkg/api/findings_integration_test.go:22`): insert a purl product and a
     digest product, run the migration twice as that owner, expect the purl
     moved and the digest untouched, and `FORCE` still on.
   - Red run: with the `NO FORCE` line removed, the purl row is not moved.
   - Check: `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ -run 'Migrat|VEXSubcomponentBackfill' -v`.
   - Deps: 1.
   - Traps: do not edit `schema.sql` or `0001_init.sql`. No RLS or grant
     change: the table already has both. `vex_statements` rows are org data;
     log none.

3. **Predicates, switch and readers.** New `pkg/api/vex.go`; remove
   `vexSuppressesArtifact` from `pkg/api/impact.go:98-105`; readers
   `impact.go` (`handleImpact`, `:140` and `:205`), `cra_incidents.go`
   (`handleCRAIncidents`, `:67-73` and `:141-147`), `cra_cases.go:323`.
   - `vexV2()` is `os.Getenv("FIDES_VEX_V2_ENABLED") == "true"`;
     `vexSuppresses()` returns the v1 or v2 legacy SQL (alias `av`). Every
     reader calls it.
   - Purl match (D4), for a purl column `p`, with
     `base = regexp_replace(p, '[?#].*$', '')`:
     `vx.subcomponent IN (p, base, regexp_replace(base, '@[^@/]*$', ''))`.
   - Winner (D2), `W(cond)`:

     ```sql
     SELECT 1 FROM (SELECT vx.status FROM vex_statements vx WHERE cond
       ORDER BY (vx.product <> '') DESC, (vx.subcomponent <> '') DESC,
         vx.created_at DESC, (vx.status IN ('not_affected','fixed')), vx.id DESC
       LIMIT 1) w WHERE w.status IN ('not_affected','fixed')
     ```

   - `SBOM(x)`: `EXISTS (SELECT 1 FROM sbom_components sc WHERE sc.org_id =
     x.org_id AND sc.artifact_sha256 = x.artifact_sha256 AND sc.purl <> ''
     AND <match sc.purl>)`.
   - `vexSuppressesFinding` = `W(vx.org_id = vf.org_id AND (vx.cve_id =
     vf.vuln_id OR vx.cve_id = ANY(vf.aliases)) AND vx.product IN ('',
     vf.artifact_sha256) AND (vx.subcomponent = '' OR (vf.package_purl <> ''
     AND <match vf.package_purl>) OR (vf.package_purl = '' AND SBOM(vf))))`.
   - v2 legacy (D5):

     ```sql
     SELECT 1 WHERE EXISTS ( W(vx.org_id = av.org_id AND vx.cve_id = av.cve_id
         AND vx.product IN ('', av.artifact_sha256)
         AND (vx.subcomponent = '' OR SBOM(av))) )
       AND NOT EXISTS (SELECT 1 FROM vulnerability_findings vf
         WHERE vf.org_id = av.org_id AND vf.artifact_sha256 = av.artifact_sha256
           AND (vf.vuln_id = av.cve_id OR av.cve_id = ANY(vf.aliases))
           AND vf.package_purl <> '' AND vf.status = 'open'
           AND NOT EXISTS (vexSuppressesFinding))
     ```

   - v1 (switch off): `vx.org_id = av.org_id AND vx.cve_id = av.cve_id AND
     vx.status = 'not_affected' AND vx.product IN ('', av.artifact_sha256) AND
     (vx.subcomponent = '' OR EXISTS (SELECT 1 FROM sbom_components sc WHERE
     ... AND sc.purl <> '' AND sc.purl = vx.subcomponent))`. For rows written
     before this change it gives the same answer as today.
   - Preview (switch off only): one query per report counting distinct
     artifacts (`impact`) or CVE ids (CRA report, same time window) with
     `count(DISTINCT ...) FILTER (WHERE EXISTS(v2) AND NOT EXISTS(v1))` as
     `would_hide` and the reverse as `would_show`.
   - Tests first (`vex_integration_test.go`, names contain `Integration`,
     `t.Setenv` for the switch): supersession both ways; `fixed`; alias
     (`CVE-X` hides `GHSA-Y`); lodash/minimist; product `A` only; org
     `not_affected` with artifact `affected`; equal timestamps show; a purl
     with qualifiers matches a versionless statement; another tenant's
     statement changes nothing; legacy row with and without findings;
     `impact` and CRA report agree; switch off gives today's answers and the
     expected preview counts. Finding cases query
     `SELECT vf.vuln_id FROM vulnerability_findings vf WHERE EXISTS(...)`.
   - Red run: add the tests with `vexSuppressesFinding` and the v2 SQL equal
     to the v1 rule (match on `cve_id`, `status = 'not_affected'`); record
     which tests fail, then write the real SQL. Record in Evidence.
   - Existing tests that change on purpose:
     `impact_integration_test.go:42`, `:141` and `:209`, and
     `cra_incidents_integration_test.go:39`: add the findings migration (by
     glob `*_vulnerability_findings.sql`) and `*_vex_subcomponent.sql` to the
     applied list. `TestImpactPurlVEXSuppression`
     (`impact_integration_test.go:124`): insert the legacy purl row, then
     apply `*_vex_subcomponent.sql` again so it moves; assert with the switch
     off and on. No assertion is weakened.
   - Check: `go test -p 1 -count=1 ./pkg/api/ -run 'Integration|VEX|Impact|CRA' -v`
     (the two older VEX tests lack `Integration` in their names, so CI's
     filter skips them).
   - Deps: 2.
   - Traps: keep `vx.org_id` tied to the outer row, never a parameter. Keep
     #579's latest-snapshot joins untouched. `v2` sits inside `EXISTS (...)`
     and `NOT EXISTS (...)` as the old constant did.

4. **`POST /api/v1/vex`** (`handleRecordVEX`, `pkg/api/impact.go:59-96`).
   - Accept `subcomponent`; apply D7; insert it (`source` keeps its default);
     add `warnings` to the 201 response when a purl moved.
   - Tests first: `TestIntegrationVEXRecordSubcomponent`: purl `product` is
     stored as subcomponent with a warning; both set, long `cve`, long
     subcomponent are 400 with no row.
   - Red run: the test on the unchanged handler.
   - Check: `go test -p 1 -count=1 ./pkg/api/ -run 'VEX|Impact|Mutation' -v`.
   - Deps: 2.
   - Traps: check for `pkg:` after trimming spaces; keep `requireAdmin`.

5. **OpenVEX import** `POST /api/v1/vex/openvex`, `handleImportOpenVEX` in
   `pkg/api/vex.go`; route beside `pkg/api/server.go:103`; `swagger.go:79`
   (add `/vex/openvex`, update the `/vex` summary); `swagger_test.go:21`;
   a row beside `auth_routes_test.go:40` (`adminOnly`, 201, `vex_statements`).
   - `requireAdmin`; `http.MaxBytesReader(w, r.Body, 5<<20)`; decode
     `timestamp`, `statements[].{vulnerability.name, products[].{@id,
     identifiers.purl, subcomponents[].{@id, identifiers.purl}}, status,
     justification, impact_statement, timestamp}`. Unknown fields are ignored.
   - Validate and build all rows first (D8-D10), then insert in one
     transaction: `db.BeginTx` and `set_config('app.current_org', $1, true)`
     as `framework_catalogs.go:129-137`. `org_id` comes from the principal.
   - Digest: `(?i)@sha256(?::|%3a)([0-9a-f]{64})(?:[?#]|$)`. `justification`
     falls back to `impact_statement`.
   - Reply 201 `{imported, warnings}`; `warnings` is `[]` when empty.
   - Tests first (`TestIntegrationOpenVEX*`): valid document gives the
     expected rows (statement x product x subcomponent) with `source =
     'openvex'`; `%3A` digest; non-digest gives a warning and no row;
     each D9 case gives 400 and zero rows (unknown status in the **second**
     statement); future timestamp becomes now; non-admin is 403. A unit test
     in `vex_test.go` covers the digest parsing.
   - Red run: before the route exists the tests get 404.
   - Check: `go test -p 1 -count=1 ./pkg/api/ -run 'OpenVEX|Mutation|Documented|Registered|Swagger' -v`.
   - Deps: 2 (runs after 3 and 4: same files).
   - Traps: a missing subcomponent identifier must be 400, never `''`, which
     would widen to the whole image. Do not echo document content in errors or
     logs. Nothing is sent to any external service.

6. **CLI** `fides vex import --file vex.json`: in `handleVEX`
   (`cmd/cli/vuln.go:131-147`) branch on `args[0] == "import"`, read the file,
   `post(config, "/api/v1/vex/openvex", json.RawMessage(data), "")`. Add
   `--subcomponent` to `fides vex`; correct the `--product` help and the usage
   line at `cmd/cli/main.go:200`.
   - Test first: a request-contract case in
     `cmd/cli/request_contract_more_test.go` (method, path, body).
   - Red run: the case before the subcommand exists.
   - Check: `go test -count=1 ./cmd/cli/`.
   - Deps: 4, 5.
   - Traps: `json.RawMessage` fails to marshal invalid JSON; that error must
     exit non-zero, which `post` already does.

7. **Docs.** A top section in `docs/UPGRADING.md` (switch, preview field,
   latest statement, `fixed`, aliases, purl products became subcomponents,
   findings may reappear or disappear, rollback SQL, OpenVEX products
   without a digest are skipped with a warning); `docs/cli-reference.md` and `web/cli-reference.md` (rows near
   `:189-191`, `vex import`); `docs/features.md` and `web/features.md`
   (section 21); a commented `FIDES_VEX_V2_ENABLED` under `env:` in
   `charts/fides/values.yaml:54`.
   - Check: `bash scripts/check-docs-web-parity.sh && markdownlint-cli2
     docs/UPGRADING.md docs/cli-reference.md docs/features.md
     web/cli-reference.md web/features.md`.
   - Deps: 3, 5, 6.
   - Traps: `docs/` and `web/` must keep the same `##` and `###` headings.

8. **Gates.**
   - Check: `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`
     with the DSN set;
     `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0
     -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`
     (use the repo's current Go patch version if the module requires a newer
     one); `bash scripts/check-docs-web-parity.sh`; `git diff --stat` lists
     only `files:`.
   - Deps: 1-7.
   - Traps: always `-p 1`; packages share one database.

## Post-merge

1. Confirm `0042` is still free before the merge; renumber if not.
2. After a deploy (owner's OK needed), check the log for applied migrations.
3. Read `vex_v2_preview` on `impact` and the CRA report. Turn on
   `FIDES_VEX_V2_ENABLED` only when the owner has seen the counts.
4. When #585 or #588 lands, it must use `vexSuppressesFinding` and the
   switch. If #585 merged first, apply it at its `// #587:` marker in this PR
   and record a deviation.

## Tests

The commands in step 8 exit 0. New tests:
`TestIntegrationVEXSubcomponentBackfill`, the `TestIntegrationVEX*`
predicate and record tests, `TestIntegrationOpenVEX*`, the digest unit test
and the CLI contract case. Each has its red run named in its step; record the
failing output in Evidence before the fix.

## Rollback

First choice: unset `FIDES_VEX_V2_ENABLED`. To roll the binary back, run this
first (as an owner that bypasses RLS, with the owner's OK), because old code
reads an empty `product` as org-wide:

```sql
BEGIN;
UPDATE vex_statements SET status = 'under_investigation'
  WHERE product <> '' AND subcomponent <> '';  -- old code cannot express these
UPDATE vex_statements SET product = subcomponent, subcomponent = ''
  WHERE product = '' AND subcomponent <> '';
COMMIT;
```

The new columns and index can stay. To apply the migration
again later, delete its row from `schema_migrations`.

## Deviations

- Step 1: nothing to do; `origin/main` was already an ancestor of the branch.
- Step 5: the red run returned 405, not 404: the method patterns on `/api/v1`
  answer an unregistered POST that way.
- Step 5: warnings and errors name a skipped product by position
  (`statement N product M`), not by its identifier, to echo no document content.
- Step 8: `cra_cases.go` gained a `#nosec G202` comment: gosec flags the
  concatenated `vexSuppresses()` call, which returns package constants only.
- Step 8: the test containers were named `fides587-pg-w`, DSN host
  `localhost`.

## Evidence

- 1: `go build ./... && grep -c 'FROM vex_statements' pkg/api/cra_incidents.go` -> build ok, `0`
- 2 red: `go test -p 1 -count=1 ./pkg/api/ -run VEXSubcomponentBackfill` -> FAIL, no `*_vex_subcomponent.sql`
- 2 red: same, `NO FORCE` line replaced by `NULL;` -> FAIL, purl row count = 0, want 1
- 2: `go test -p 1 -count=1 ./pkg/db/ ./pkg/api/ -run 'Migrat|VEXSubcomponentBackfill' -v` -> ok
- 3 red: `go test -p 1 -count=1 ./pkg/api/ -run TestIntegrationVEX` with both predicates equal to the v1 rule -> FAIL: `TestIntegrationVEXWinner` (supersession, fixed, component, artifact scope, versionless, other version, tie, alias) and `TestIntegrationVEXSwitchAndReports` (no preview, v2 answers)
- 3: `go test -p 1 -count=1 ./pkg/api/ -run 'Integration|VEX|Impact|CRA' -v` -> ok (136.8s), no skips
- 4 red: `go test -p 1 -count=1 ./pkg/api/ -run VEXRecordSubcomponent` on the unchanged handler -> FAIL, 201 without `warnings`
- 4: `go test -p 1 -count=1 ./pkg/api/ -run 'VEX|Impact|Mutation'` -> ok
- 5 red: `go test -p 1 -count=1 ./pkg/api/ -run 'OpenVEX|Mutation|Documented|Registered|Swagger'` -> FAIL: 405 on the route, missing swagger path (the unit test alone: `undefined: openVEXDigest`)
- 5: same command -> ok (157.1s)
- 6 red: `go test -count=1 ./cmd/cli/` -> FAIL, `vex import` exits with the usage line
- 6: `go test -count=1 ./cmd/cli/` -> ok
- 7: `bash scripts/check-docs-web-parity.sh && markdownlint-cli2 <5 docs files>` -> same sections, 0 errors
- 8: `go build ./...`, `go vet ./...` -> exit 0
- 8: `go test -p 1 -count=1 -timeout 30m ./...` with the DSN -> exit 0
- 8: CI integration command (`-run 'Integration|EndToEnd' -v`, `-timeout 30m`) -> exit 0, no skips
- 8: gosec v2.28.0 -> 1 issue (G202, `cra_cases.go`), then 0 after the `#nosec`
- 8: golangci-lint v2.12.2 `run ./...` -> 0 issues

## Review triage

- codex r1: not obtained (quota_exhausted, run 160d6197-371d-4aca-9632-c42402188b9b refused; not retried)
- codex-diff r1: not obtained (quota_exhausted, run a4d8cdb3-40a7-4f47-b439-f30587a59836 refused)
