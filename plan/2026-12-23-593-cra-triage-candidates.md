---
status: approved
issue: 593
spec: spec/2026-12-23-593-cra-triage-candidates.md
tiers:
  1: "heavy — migration and RLS"
  2: "standard — event types, stubs and tests; the red run is its check"
  3: "heavy — feeds a legal process; a missed candidate is a missed report"
  4: "heavy — refactors the code that starts the legal clock"
  5: "heavy — authorisation, concurrency and the legal clock"
  6: "standard — local Slack case and a startup warning with a test"
  7: "standard — new CLI subcommands with a test"
  8: "light — documentation only, checked by the parity script and markdownlint"
  9: "light — gates only, no edits"
reviewers:
  - codex        # plan review: agent-team on and steps are heavy
  - codex-diff   # diff review: a provider other than the implementer (Claude)
files:
  - plan/2026-12-23-593-cra-triage-candidates.md
  - pkg/db/migrations/0045_cra_candidates.sql
  - schema-rls.sql
  - pkg/db/schema-rls.sql
  - charts/fides/files/schema-rls.sql
  - pkg/db/rls_coverage_test.go
  - pkg/db/migrate_test.go
  - pkg/events/events.go
  - pkg/api/cra_candidates.go
  - pkg/api/cra_candidates_integration_test.go
  - pkg/api/cra_cases.go
  - pkg/api/cra_cases_integration_test.go
  - pkg/api/exposure_job.go
  - pkg/api/exposure_job_integration_test.go
  - pkg/api/server.go
  - pkg/api/swagger.go
  - pkg/api/swagger_test.go
  - pkg/api/openapi_drift_test.go
  - pkg/slack/slack.go
  - pkg/slack/slack_test.go
  - cmd/server/main.go
  - cmd/cli/cra.go
  - cmd/cli/cra_test.go
  - cmd/cli/main.go
  - docs/features.md
  - web/features.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/setup.md
  - web/setup.md
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
  - .claude/skills/fides/reference/commands.md
dependencies: []
---

# Plan: CRA triage candidates

## Before starting

The code of #585 must be on this branch (`pkg/api/exposure_job.go` with
`matchOrg`, table `exposure_state` from migration 0043). If it is not, stop
and tell the lead. Line numbers for #585 files are therefore given by
function name.

## Summary of the approved decisions

- **D1:** candidates only with `FIDES_CRA_CANDIDATES_ENABLED=true` (default
  off); needs the #585 job; warn if set without it. Routes and CLI always on.
- **D2:** migration 0045: composite case FK with
  `ON DELETE SET NULL (case_id)`, nullable JSONB `decided_by`, forced RLS in
  the migration plus the three RLS copies, SELECT/INSERT/UPDATE.
- **D3:** state-based: every run considers all open production KEV
  exposures.
- **D4:** candidate `vuln_id` is the matching `kev_entries.cve_id`, by
  exposure `vuln_id` or finding alias.
- **D5:** one candidate per tenant and CVE; entry key
  `(exposure_id, artifact_sha256)`; never re-opened.
- **D6:** `cra.candidate.opened` on insert;
  `cra.candidate.new_exposure` on append to a non-open candidate.
- **D7:** Slack message for both types; no ServiceNow.
- **D8:** the job never writes `cra_cases` or `cra_case_deadlines`.
- **D9:** confirm: admin, `awareness_at` and `title` required, not future,
  row lock, 409 unless open, one transaction, 201.
- **D10:** unresolvable artifacts are skipped and returned as
  `unlinked_artifacts`.
- **D11:** shared `(c *craTx) openCase`.
- **D12:** admin role by session or API key.
- **D13:** dismiss: admin, reason 1 to 2000 characters, 409 unless open.
- **D14:** list: any role, optional status, paged.
- **D15:** a closed exposure does not change its candidate.

## Test database (all integration commands)

```bash
docker run -d --rm --name fides-593 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides \
  -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
PORT=$(docker port fides-593 5432 | cut -d: -f2)
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=$PORT user=postgres password=pg dbname=fides sslmode=disable"
# when done: docker rm -f fides-593
```

## Steps

1. **Migration and RLS.** New `pkg/db/migrations/0045_cra_candidates.sql`:
   the table as in the issue with D2's two changes: `decided_by JSONB`, and
   `case_id UUID` with `FOREIGN KEY (org_id, case_id) REFERENCES
   cra_cases(org_id, id) ON DELETE SET NULL (case_id)`; keep
   `UNIQUE (org_id, vuln_id)` and the status CHECK. First create the table
   only, add `'cra_candidates'` nowhere, and run the coverage test to see it
   fail. Then add the policy block as `0032_cra_cases.sql:107-127` for this
   one table (`ENABLE`, `FORCE`, `DROP POLICY IF EXISTS tenant_isolation`,
   `CREATE POLICY`), grant `SELECT, INSERT, UPDATE` inside the `IF EXISTS`
   role guard, and add `'cra_candidates'` to `tenant_tables` after line 81 in
   `schema-rls.sql`, `pkg/db/schema-rls.sql` and
   `charts/fides/files/schema-rls.sql`.
   → verify by `go test -p 1 ./pkg/db/ -count=1 -v` (red before the policy,
   green after)
   Deps: none
   Traps: the three RLS files stay byte-identical (`pkg/db/migrate_test.go`).
   Do not edit `schema.sql` or `0001_init.sql`. Migration must be
   idempotent. 0039 to 0044 are taken.
2. **Events, stubs and red tests.** `pkg/events/events.go` (beside lines
   31-42): `CRACandidateOpened = "cra.candidate.opened"`,
   `CRACandidateNewExposure = "cra.candidate.new_exposure"`, and types
   `CRAExposure{exposure_id, environment, service, artifact_sha256}` and
   `CRACandidate{candidate_id, vuln_id, exposures}`. New
   `pkg/api/cra_candidates.go` with `openCRACandidates(ctx, tx, orgID) error`
   returning nil and handlers `listCRACandidates`, `dismissCRACandidate`,
   `confirmCRACandidate` returning `craError{501}`; register the routes after
   `pkg/api/server.go:151` with
   `s.craRoute(role, false, h)` (role `""` for the list, `auth.RoleAdmin`
   otherwise). New `pkg/api/cra_candidates_integration_test.go` with every
   case under Tests.
   → verify by `go test -p 1 ./pkg/api/ -run 'CRACandidate' -count=1 -v`:
   compiles, tests fail on assertions. Record in Evidence.
   Deps: 1
   Traps: `hasID` must be false: true loads a `cra_cases` row
   (`cra_cases.go:152-163`). `TestOpenAPI` drift tests fail until step 5
   adds swagger. Test setup copies `cra_cases_integration_test.go:49-118`
   (RLS role, session tokens, `s.craNow`); `mustExec`
   (`attestation_chain_integration_test.go:296`), `withUserPassword`
   (`rls_e2e_test.go:390`). `kev_entries` is global: unique CVE ids per run,
   delete them in cleanup.
3. **Create candidates.** `openCRACandidates` in `cra_candidates.go`; call it
   at the end of `matchOrg` in `pkg/api/exposure_job.go`, after the exposure
   state writes, in the same `tx`. Return at once unless
   `os.Getenv("FIDES_CRA_CANDIDATES_ENABLED") == "true"`. Query, scanned
   fully and closed before writing:

   ```sql
   SELECT es.id, k.cve_id, e.name, es.service_name,
          COALESCE(es.artifact_sha256, '')
   FROM exposure_state es
   JOIN environments e ON e.id = es.environment_id AND e.org_id = es.org_id
        AND e.tier = 'production'
   JOIN kev_entries k ON k.cve_id = es.vuln_id OR EXISTS (
        SELECT 1 FROM vulnerability_findings vf
        WHERE vf.org_id = es.org_id AND vf.artifact_sha256 = es.artifact_sha256
          AND vf.vuln_id = es.vuln_id AND k.cve_id = ANY(vf.aliases))
   WHERE es.org_id = $1 AND es.closed_at IS NULL
   ORDER BY k.cve_id, es.id
   ```

   Then per row:

   ```sql
   INSERT INTO cra_candidates (org_id, vuln_id, exposures)
   VALUES ($1, $2, jsonb_build_array($3::jsonb))
   ON CONFLICT (org_id, vuln_id) DO UPDATE
     SET exposures = cra_candidates.exposures || EXCLUDED.exposures
     WHERE NOT cra_candidates.exposures @> jsonb_build_array(jsonb_build_object(
       'exposure_id', $3::jsonb->'exposure_id',
       'artifact_sha256', $3::jsonb->'artifact_sha256'))
   RETURNING id, (xmax = 0), status
   ```

   `sql.ErrNoRows` means nothing new. Collect added entries per candidate id,
   then `events.Enqueue` once per candidate: `opened` when inserted,
   `new_exposure` when not inserted and `status <> 'open'`, else nothing.
   Add a `shortcut:` comment (one upsert per open entry per run; batch if
   slow).
   → verify by `go test -p 1 ./pkg/api/ -run 'CRACandidateDetect' -count=1 -v`;
   then remove the `e.tier` condition and the env check once each, see the
   staging and switch-off cases fail, restore.
   Deps: 2
   Traps: insert and later append in the same run must still report `opened`
   (keep the inserted flag once set). No `INSERT INTO cra_cases` here. Never
   log names.
4. **Share the case code.** `pkg/api/cra_cases.go`: name the anonymous
   request struct at `:247-254` `craCaseInput`; move lines `258-284`
   unchanged (trim, validation, insert, links, deadlines, status, detail)
   into `func (c *craTx) openCase(req craCaseInput) (any, error)`;
   `createCRACase` keeps `readCRARequest` and returns `c.openCase(req)`.
   → verify by `go test -p 1 ./pkg/api/ -run 'TestCRA' -count=1 -v` with no
   edit to existing CRA tests
   Deps: 2
   Traps: no behaviour change, same errors and status. Do not edit
   `refreshDeadlines`.
5. **API handlers and swagger.** In `cra_candidates.go`:
   - list: validate `status` (empty or the three values, else 400); query
     `SELECT <cols> /* page keys */ FROM (SELECT *, detected_at AS created_at
     FROM cra_candidates) c WHERE org_id = $1 AND ($2 = '' OR status = $2)`
     through `s.queryPage(r, c.page, ...)`. `craRoute` already builds the
     page on `created_at, id` (`cra_cases.go:97-101`).
   - both POSTs: parse `r.PathValue("id")` (400), `readCRARequest`, then
     `SELECT ... WHERE org_id = $1 AND id = $2 FOR UPDATE` (404), then
     `status != "open"` gives 409.
   - dismiss: D13; update `status`, `decided_by = c.actor`,
     `decided_at = c.now`, `decision_reason`; return the candidate.
   - confirm: trim `title`; reject empty title or zero `awareness_at` (400).
     From `exposures` take distinct `artifact_sha256`; select those that
     resolve with the same predicate as `addLinks`
     (`cra_cases.go` `a.org_id = $1 AND f.org_id = $1 AND a.sha256 =
     ANY($2)` over `artifacts`, `trails`, `flows`); call `openCase` with
     `Kind: "vulnerability"`, `CVE: vuln_id`, those links; update the
     candidate with `status = 'confirmed'`, `case_id = c.ID`, actor and time;
     return `{<case detail>, candidate_id, unlinked_artifacts}`.
   - `pkg/api/swagger.go` (beside `:209-320`): the three paths, the status
     parameter, 201/400/403/404/409.
   → verify by `go test -p 1 ./pkg/api/ -run 'CRA|OpenAPI|Swagger' -count=1 -v`
   Deps: 3, 4
   Traps: confirm must not supply a default `awareness_at` (not `detected_at`,
   not now). `openCase` sets `c.status = 201`; dismiss stays 200. The
   transaction rolls back on any error, so the candidate stays `open`.
6. **Notify and warn.** `pkg/slack/slack.go`, `formatMessage` (`:71`): a case
   for both types: CVE, candidate id, number of exposures, and "no CRA clock
   is running until an admin confirms" for `opened`. Test in
   `pkg/slack/slack_test.go`, written first and seen failing.
   `cmd/server/main.go` near `:268`: log a warning when
   `FIDES_CRA_CANDIDATES_ENABLED=true` and the exposure job did not start.
   → verify by `go test ./pkg/slack/ -count=1` and `go build ./...`
   Deps: 3
   Traps: the message has no service, environment or package names. An
   unreadable payload still gives a message.
7. **CLI.** `cmd/cli/cra.go`: `handleCRA` hands `candidates` to a new
   function before the existing switch. `fides cra candidates
   [--status open]` uses `getList`; `candidates dismiss --id --reason` and
   `candidates confirm --id --awareness <RFC3339> --title` use
   `jsonRequest`. `--id` must parse as a UUID; all flags required. Update
   the usage strings (`cra.go`, `cmd/cli/main.go:210`). Test in
   `cmd/cli/cra_test.go` (method, path, body), written first.
   → verify by `go test ./cmd/cli/ -run CRA -count=1`
   Deps: 5
   Traps: `--awareness` has no default. Do not change existing subcommands.
8. **Docs.** `docs/features.md:502` and `web/features.md:478` (section 23):
   a "Triage candidates" subsection with "A candidate is not a case: under
   Article 14 the 24-hour clock runs from your awareness, and a feed match is
   not awareness. Confirm a candidate with the time you actually became
   aware, which may be earlier than the detection." and the link already
   cited there; the two event types in the outbound event delivery section.
   `docs/cli-reference.md:163` and `web/cli-reference.md:163`: three rows.
   `docs/setup.md` and `web/setup.md` (beside `:64`): the variable.
   `docs/UPGRADING.md` new top section (above `:10`): off by default, needs
   exposure matching, production tier must be set, first run burst, Slack and
   unfiltered webhooks receive the events. Skill references
   `configuration.md` and `commands.md`.
   → verify by `bash scripts/check-docs-web-parity.sh` and
   `markdownlint-cli2` on the edited files
   Deps: 6, 7
9. **Gates.** `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   CI's integration line (`.github/workflows/go-build.yml:220`) with the test
   database;
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   the parity script. Remove the container.
   Deps: 8
   Traps: always `-p 1`.

## Post-merge

1. After the next deploy the switch is off: `cra_candidates` is empty and
   `fides cra candidates` returns an empty list.
2. Turning it on is the owner's call. Set environment tiers first. Then
   check that the first run adds candidates and no `cra_cases` row, and that
   a second run adds no events.

## Tests

Red run: after step 2 the creation is a stub and the routes return 501, so
each case fails on an assertion. The negative cases (staging, unset tier,
switch off, closed exposure, no case or deadline row) pass against the stub;
prove them by removing their guard once in step 3. Step 4 has no new test:
its oracle is the unmodified `TestCRACasesIntegration`. All names start
`TestIntegrationCRACandidate`. Detection cases seed `exposure_state`,
`kev_entries` and findings directly and call `openCRACandidates`, with the
switch set through `t.Setenv`.

| Test | Asserts |
|---|---|
| `DetectOpens` | production KEV exposure: one candidate, one `opened` event, **zero rows in `cra_cases` and `cra_case_deadlines`**; a second run adds nothing |
| `DetectSkips` | staging, `dev`, unset tier, non-KEV, closed exposure, switch off: no candidate |
| `DetectAlias` | GHSA exposure with a KEV CVE alias gives the CVE; a CVE row for the same one joins it |
| `DetectAppends` | second production service: 2 entries, no second event; new digest appends |
| `DetectAfterDismiss` | still `dismissed`, entry appended, one `new_exposure` event |
| `DetectFromJob` | through `matchOrg`, with #585's seed helpers: a candidate appears, and also for an exposure that was open before the switch was set |
| `Confirm` | `awareness_at` 30h before `craNow`: 201, case `vulnerability` with the CVE, early warning `due_at` = awareness + 24h (already overdue), link present, candidate `confirmed` with `case_id` |
| `ConfirmRejects` | future, missing `awareness_at`, empty title, unknown field: 400; writer and viewer: 403; twice: 409; dismissed: 409; no case row after any of them |
| `ConfirmConcurrent` | two parallel confirms: one 201, one 409, one case |
| `ConfirmUnlinked` | an entry with an unknown digest: 201, listed in `unlinked_artifacts` |
| `Dismiss` | empty reason 400; then `dismissed` with actor and time; again 409 |
| `ListAndTenants` | status filter and paging; under the RLS role another org sees nothing and gets 404 on dismiss and confirm |

## Rollback

Unset `FIDES_CRA_CANDIDATES_ENABLED` and restart: no new candidates.
Reverting the commit is safe: the migration only adds a table, and cases
created by confirm are ordinary CRA cases that the old code reads. Do not
delete them. Undelivered `cra.candidate.*` events stay in
`integration_events`.

## Deviations

- `pkg/api/auth_routes_test.go` and `pkg/api/auth_routes_integration_test.go`
  are not in `files:` but had to change: `TestMutationRouteInventory` fails for
  any new mutating route until it is classified. Added the two candidate routes
  (Admin) and their fixture row.
- Step 3: the negative cases also proved the `closed_at IS NULL` guard by
  removing it once.
- The test database DSN uses `host=localhost` and container `fides-593-db`.

## Evidence

- 1 red: `go test -p 1 ./pkg/db/ -count=1` (table only) -> FAIL, `cra_candidates` has no RLS policy
- 1: `go test -p 1 ./pkg/db/ -count=1` -> ok
- 2 red: `go test -p 1 ./pkg/api/ -run CRACandidate -count=1` -> 11 FAIL on assertions (501 or no candidate); `DetectSkips` passes against the stub
- 3: `go test -p 1 ./pkg/api/ -run CRACandidateDetect -count=1 -v` -> 6 PASS
- 3 guard proof: same test `DetectSkips` without `e.tier`, without the env check, without `closed_at IS NULL` -> FAIL each time; restored
- 4: `go test -p 1 ./pkg/api/ -run TestCRA -count=1 -v` -> PASS, no CRA test edited (refactor, no red run)
- 5: `go test -p 1 ./pkg/api/ -run 'CRA|OpenAPI|Swagger|Documented' -count=1 -v` -> PASS, 131 of 131 routes documented
- 6 red: `go test ./pkg/slack/ -count=1` -> FAIL `TestCRACandidateMessage`, empty message
- 6: `go test ./pkg/slack/ -count=1` -> ok; `go build ./...` -> ok
- 7 red: `go test ./cmd/cli/ -run CRA -count=1` -> FAIL, `unknown subcommand "candidates"`
- 7: `go test ./cmd/cli/ -run CRA -count=1` -> ok
- 8: `bash scripts/check-docs-web-parity.sh` -> same sections; `markdownlint-cli2` on 9 files -> 0 errors
- 9 red: `go test -p 1 -count=1 ./...` -> FAIL `TestMutationRouteInventory` (see Deviations)
- 9: `go build ./...`, `go vet ./...`, `go test -p 1 -count=1 ./...` -> all ok
- 9: CI integration command with `-timeout 30m` -> ok, no FAIL
- 9: gosec v2.28.0 -> 0 issues; golangci-lint v2.12.2 -> 0 issues

## Review triage

- codex r1: not obtained (quota_exhausted)
- codex-diff r1: not obtained (quota_exhausted)
