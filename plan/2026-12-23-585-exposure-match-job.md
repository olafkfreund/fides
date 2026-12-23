---
status: approved
issue: 585
spec: spec/2026-12-23-585-exposure-match-job.md
tiers:
  1: "heavy — migration and RLS"
  2: "standard — event types, a job skeleton and tests; the red run is its check"
  3: "heavy — no reliable oracle for matching; it writes finding status"
  4: "heavy — concurrency and tenant isolation; closed events are compliance claims"
  5: "heavy — changes what is suppressed"
  6: "heavy — deployment switch and a cross-tenant background job"
  7: "light — documentation only, checked by the parity script and markdownlint"
  8: "light — gates only, no edits"
reviewers:
  - codex        # plan review: agent-team on and steps are heavy
  - codex-diff   # diff review: a provider other than the implementer (Claude)
files:
  - plan/2026-12-23-585-exposure-match-job.md
  - pkg/db/migrations/0043_exposure_state.sql
  - schema-rls.sql
  - pkg/db/schema-rls.sql
  - charts/fides/files/schema-rls.sql
  - pkg/db/rls_coverage_test.go
  - pkg/db/migrate_test.go
  - pkg/events/events.go
  - pkg/api/exposure_job.go
  - pkg/api/exposure_job_test.go
  - pkg/api/exposure_job_integration_test.go
  - cmd/server/main.go
  - docs/setup.md
  - web/setup.md
  - docs/features.md
  - web/features.md
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
dependencies: []
---

# Plan: Per-org exposure match job

## Summary of the approved decisions

- **D1:** job starts only with `FIDES_EXPOSURE_MATCH_ENABLED=true` (default
  off) and the feeds on. Interval `FIDES_EXPOSURE_MATCH_INTERVAL`, default
  `1h`; bad or non-positive values log and use `1h`. Independent of
  `FIDES_EVENTS_ENABLED`.
- **D2:** migration 0043: `exposure_state` (RLS, SELECT/INSERT/UPDATE) and
  `vuln_match_orgs`, registered by triggers on `sbom_components` **and**
  `vulnerability_findings`.
- **D3:** CRA-reminder runner shape; one tenant transaction per org; errors
  joined; run at start, then on the ticker.
- **D4:** `pg_try_advisory_xact_lock(hashtext('fides-exposure-'||org))`;
  not obtained, return nil.
- **D5:** feed findings: join advisories on id and ecosystem; one `Match`
  per advisory; withdraw and resolve only rows with `source='osv' AND
  attestation_id IS NULL`; log counts only.
- **D6:** one current row per (environment, service, vuln_id, package_name);
  latest started digest; `kev` is an OR.
- **D7:** never close while the service runs an unevaluated artifact.
- **D8:** events on transitions only, in the state transaction; `kev` never
  goes back to false.
- **D9:** payload as in the issue; `tier` is `production`, `staging`, `dev`
  or `""`.
- **D10:** VEX only through `exposureVEXFilter()`.
- **D11:** no network calls in matching.

## Test database (all integration commands)

```bash
docker run -d --rm --name fides-585 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides \
  -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
PORT=$(docker port fides-585 5432 | cut -d: -f2)
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=$PORT user=postgres password=pg dbname=fides sslmode=disable"
# when done: docker rm -f fides-585
```

## Steps

1. **Migration and RLS.** New
   `pkg/db/migrations/0043_exposure_state.sql`: the two tables and indexes
   from the issue (`exposure_state`: `id`, `org_id`, `environment_id` (FK
   environments, cascade), `service_name VARCHAR(255)`,
   `vuln_id VARCHAR(128)`, `package_name VARCHAR(255) DEFAULT ''`,
   `artifact_sha256 VARCHAR(64)`, `kev BOOLEAN DEFAULT false`,
   `opened_at`, `closed_at`, `last_snapshot_id UUID`; partial unique index
   `uq_exposure_open` on `(org_id, environment_id, service_name, vuln_id,
   package_name) WHERE closed_at IS NULL`; partial index
   `idx_exposure_org_open` on `(org_id)`). Grant
   `SELECT, INSERT, UPDATE ON exposure_state` to `fides_app` inside the
   `IF EXISTS` guard. Then copy `0033_cra_reminders.sql:11-63` with
   `cra_reminder_orgs` renamed to `vuln_match_orgs` and
   `cra_register_reminder_org` to `vuln_register_match_org`; create the
   trigger `AFTER INSERT` on `sbom_components` and on
   `vulnerability_findings`; backfill from the union of both, lifting
   `FORCE` on both sources and restoring it.
   Run once with no RLS list change to record red, then add
   `'exposure_state'` to `tenant_tables` (`schema-rls.sql:43-82`, same lines
   in `pkg/db/schema-rls.sql` and `charts/fides/files/schema-rls.sql`).
   → verify by `go test -p 1 ./pkg/db/ -count=1 -v`
   Deps: none
   Traps: the three RLS files stay byte-identical
   (`pkg/db/migrate_test.go:32`). Do not edit `schema.sql` or
   `0001_init.sql`. Migrations must be idempotent. 0039 and 0042 belong to
   #571 and #587. Do not add `vuln_match_orgs` to `tenant_tables`; its own
   policies allow the unscoped read.
2. **Skeleton and red tests.** `pkg/events/events.go:31-42`: add
   `ExposureOpened`, `ExposureKEVListed`, `ExposureClosed` and the
   `Exposure` struct from the issue. New `pkg/api/exposure_job.go` with
   `RunExposureMatching(ctx, pool, interval, now)`, `sweepExposure`,
   `matchOrg(ctx, tx, orgID, now) error` and
   `ExposureMatchingFromEnv(feedsOn bool) (time.Duration, bool)` as stubs
   that do nothing. New `pkg/api/exposure_job_integration_test.go` and
   `pkg/api/exposure_job_test.go` with every case under Tests.
   → verify by `go test -p 1 ./pkg/api/ -run 'Exposure' -count=1 -v`:
   compiles, and each test fails on an assertion (the negative-only cases
   named under Tests excepted). Record the output in Evidence.
   Deps: 1
   Traps: integration names must contain `Integration`. Seed with `mustExec`
   (`attestation_chain_integration_test.go:296`); copy the setup
   (`db.Migrate`, `db.ApplyRLS`, a LOGIN role with explicit grants,
   `withUserPassword`, `rls_e2e_test.go:390`) from
   `cra_reminders_integration_test.go:19-60`. The database is shared and
   `osv_*` and `kev_entries` are global: use per-run unique advisory ids,
   CVE ids and package names (lodash shape) and delete them in cleanup. Call
   `matchOrg` for the test's own orgs; other tests leave orgs behind.
3. **Feed findings.** `pkg/api/exposure_job.go`, `matchOrg` part 1, per D4
   and D5. Lock first. Then
   `SELECT DISTINCT artifact_sha256, name, version, purl FROM sbom_components
   WHERE org_id = $1 AND purl <> ''` into a slice. For each:
   `vulnfeed.Coordinates(purl)` (`pkg/vulnfeed/purl.go:33`); cache by
   (ecosystem, name) the result of
   `SELECT a.id, a.aliases, a.severity, a.cvss, a.modified,
   a.withdrawn IS NOT NULL, f.ranges, f.versions FROM osv_affected f
   JOIN osv_advisories a ON a.id = f.advisory_id AND a.ecosystem =
   f.ecosystem WHERE f.ecosystem = $1 AND f.package_name = $2`, merged per
   advisory id; `vulnfeed.Match` (`pkg/vulnfeed/match.go:110`); upsert the
   `Affected`, not withdrawn ones like `pkg/api/findings.go:119-135`, with
   `source='osv'`, `advisory_revision` = `modified` in RFC 3339,
   `first_seen_at` and `last_seen_at` = `now`, `status='open'`. Do not set
   `attestation_id` in the insert or the update. After the loop, first set
   `status='withdrawn'` where the id exists in `osv_advisories` and no row of
   that id has `withdrawn IS NULL`; then set `status='resolved'` where
   `status='open' AND last_seen_at < now`. Both filtered on
   `org_id`, `source='osv'`, `attestation_id IS NULL`.
   `now = now.UTC().Truncate(time.Microsecond)` at the top. Add a
   `shortcut:` comment (one transaction and one statement per match; batch if
   a large tenant is slow).
   → verify by the `ExposureFindings`, `ExposureUnsupported` and
   `ExposureLock` tests
   Deps: 2
   Traps: scan all rows and close them before the next query. `cvss` is
   nullable. `aliases` must not be nil (`pq.Array([]string{})`). Never log a
   purl or name.
4. **Exposure state.** `matchOrg` part 2, per D6 to D9. Current set:
   `WITH latest AS (` + `latestSnapshotsSQL` (`pkg/api/impact.go:112`) +
   `)` joining `snapshot_artifacts sa`, `environments e` (`e.org_id = $1`)
   and `vulnerability_findings vf` (`vf.org_id = $1`, same digest,
   `status='open'`, `package_purl <> ''`), grouped by environment, snapshot,
   service, vuln_id, package_name, name and tier. `artifact_sha256` =
   `(array_agg(vf.artifact_sha256 ORDER BY sa.started_at DESC NULLS LAST,
   vf.artifact_sha256))[1]`; `kev` = `bool_or(EXISTS (SELECT 1 FROM
   kev_entries k WHERE k.cve_id = vf.vuln_id OR k.cve_id = ANY(vf.aliases)))`.
   Put `exposureVEXFilter()` at the end of the `WHERE`. Then read the open
   rows (`org_id = $1 AND closed_at IS NULL`), joined to `environments` for
   name and tier, with a column `held`: true when the latest snapshot of that
   environment has a row with the same `service_name` whose
   `artifact_sha256` is NULL, or has neither a `sbom_components` row with
   `purl <> ''` nor a `vulnerability_findings` row for `$1`. Diff in Go on
   (environment_id, service_name, vuln_id, package_name): insert, update,
   close, or leave alone, and `events.Enqueue(ctx, tx, orgID, type, payload)`
   (`pkg/events/events.go:65`) as in D8.
   → verify by `go test -p 1 ./pkg/api/ -run 'IntegrationExposure' -count=1 -v`.
   For D7, also remove the `held` condition once, see
   `ExposureUnevaluatedHolds` fail, and restore it.
   Deps: 3
   Traps: every join to `environments` filters `org_id`; `artifacts.sha256`
   is global (`impact.go:107-111`). `runtime_digest` is not the artifact
   digest. Close both result sets before writing. An archived environment is
   not in `latest`, so its episodes close; the open-rows query must still
   find its name.
5. **VEX seam.** `exposureVEXFilter()` in `pkg/api/exposure_job.go`. If
   `grep -n vexSuppressesFinding pkg/api/vex.go` matches (the lead rebases on
   main after #587), return
   `" AND NOT EXISTS (" + vexSuppressesFinding + ")"` and keep the findings
   alias `vf`; add `TestIntegrationExposureVEX`. If it does not match, return
   `""` with a `// #587:` comment, and record under Deviations that the VEX
   test was not written and the wiring is owed.
   → verify by `go test -p 1 ./pkg/api/ -run 'IntegrationExposure' -count=1 -v`
   Deps: 4
   Traps: do not copy VEX SQL into this file and do not edit `vex.go`. The
   RLS test role then needs `SELECT ON vex_statements`.
6. **Runner and wiring.** `RunExposureMatching` and `sweepExposure` as
   `pkg/api/cra_reminders.go:20-66`, reading `vuln_match_orgs`;
   `ExposureMatchingFromEnv` per D1. In `cmd/server/main.go:268-271`, call it
   with the feed runner's `ok` and start
   `go api.RunExposureMatching(ctx, db, interval, time.Now)` after the feed
   runner, with one log line naming the interval.
   → verify by `go test -p 1 ./pkg/api/ -run 'Exposure' -count=1 -v` and
   `go build ./...`
   Deps: 4
   Traps: keep it outside the `FIDES_EVENTS_ENABLED` block (`:220-263`).
   `time.NewTicker` panics on a non-positive duration. When the switch is on
   and the feeds are off, `ok` is false: the helper must still be called so
   it can warn.
7. **Docs.** Variables in `docs/setup.md` and `web/setup.md` (beside
   `FIDES_VULN_FEEDS`, line 64); the three events in `docs/features.md`
   (about line 227) and `web/features.md` (about line 224); a top section in
   `docs/UPGRADING.md`: off by default, first run emits one `opened` per
   current exposure, unfiltered webhooks and SIEM receive them, held episodes
   (D7), turning it off freezes the state; rows in
   `.claude/skills/fides/reference/configuration.md` (about line 108).
   → verify by `bash scripts/check-docs-web-parity.sh` and
   `markdownlint-cli2` on the edited files
   Deps: 6
   Traps: `docs/` and `web/` copies keep the same headings. There is no
   `web/UPGRADING.md`.
8. **Gates.**
   `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`; CI's
   integration line (`.github/workflows/go-build.yml:220`) with the test
   database;
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   the parity script. Remove the container.
   Deps: 5, 7
   Traps: always `-p 1`.

## Post-merge

1. On the next deploy the switch is off: confirm the server log has no
   exposure line and `exposure_state` is empty.
2. Turning it on is the owner's call. Then check one run's log, the row
   count, and that a second run adds no events.

## Tests

Red run: after step 2 the job is a stub, so each test below must fail on an
assertion. `UnevaluatedHolds`, `StoppedArtifactNoEvent` and the non-osv half
of `Findings` assert that nothing happens and pass against the stub; prove
them by removing their guard once in steps 3 and 4 and seeing them fail.
The RLS coverage test is proved red in step 1.

All names start `TestIntegrationExposure` unless noted.

| Test | Asserts |
|---|---|
| `Opens` | one `osv` finding, fixed `4.17.21`, one open row, one `opened` event with env name and tier |
| `Idempotent` | a second run adds no rows and no events |
| `RebuildKeepsEpisode` | new digest, same package: same row, new digest, no event |
| `Closes` | service dropped: `closed_at`, one `closed` event; a rebuild with a fixed SBOM also closes |
| `UnevaluatedHolds` | rebuild with no SBOM, and a NULL digest: row stays open, no event |
| `LateDeploy` | digest first deployed after a run: next run fires `opened` |
| `KEVAddedLater` | KEV row for the alias: one `kev_listed`, none on the next run |
| `StoppedArtifactNoEvent` | artifact only in an older snapshot: nothing |
| `ScannerOnlyOrg` | org with findings and no SBOM is found by the sweep and opens |
| `Findings` | withdrawn advisory gives `withdrawn`; removed component gives `resolved`; an `osv` row with an `attestation_id` is untouched; one advisory with two affected rows keeps the lowest fix |
| `Unsupported` | `pkg:deb/...`: no finding; the log has the count and no purl |
| `TenantIsolation` | under the RLS role, two orgs with the same package get their own rows; B's run changes nothing of A's |
| `Lock` | with the org's advisory lock held by another transaction, `matchOrg` writes nothing and returns nil; then two concurrent runs leave one row and one event |
| `VEX` (step 5) | a `not_affected` statement: no row; added later: the row closes |
| `TestExposureMatchingFromEnv` (unit) | unset, `true` with feeds off, `true` with feeds on, bad and negative interval |

## Rollback

Set `FIDES_EXPOSURE_MATCH_ENABLED` to anything but `true` and restart: the job
stops. Reverting the commit is safe: the migration is additive, the tables
and triggers stay and only record org ids. Undelivered `exposure.*` events
stay in `integration_events`. Job-written findings can be removed per tenant
with `DELETE FROM vulnerability_findings WHERE source='osv' AND
attestation_id IS NULL`.

## Deviations

- **D9 payload not checked against the issue.** `events.Exposure` is "as in
  the issue", but the struct is not in the repo and the run allowed no GitHub
  access. Fields were derived from `exposure_state` and D9: `environment_id`,
  `environment_name`, `tier`, `service_name`, `vuln_id`, `package_name`,
  `artifact_sha256`, `kev`, `opened_at`, `closed_at` (omitted until closed).
  Compare with the issue before merge.
- **D2: `vuln_match_org_insert` also accepts an unset tenant scope.** With the
  plan's copy of 0033 (scoped insert only), the register trigger rejects every
  unscoped SBOM or finding write, which is how a `FIDES_RLS_ENABLED=false`
  deployment on a non-superuser role writes. A scoped session is still confined
  to its own org. Added `TestIntegrationExposureRegistryScope`.
- **Outside `files:`: `pkg/api/findings_integration_test.go`** (one line).
  `TestIntegrationFindingsBackfill` reruns 0041 as a limited owner role; the
  0043 trigger needs that role to hold SELECT, INSERT on `vuln_match_orgs`.
  The same applies to any runtime role with hand-written grants (`fides_app` is
  granted by the migration).
- Step 5: `vexSuppressesFinding` is on the branch, so the filter is wired and
  `TestIntegrationExposureVEX` is written. No VEX wiring is owed.
- D9 (manager, after implementation): payload JSON names aligned with issue #585, which #593 and #595 build on: `exposure_id`, `environment`, `service`, `package` and `at` added or renamed; `opened_at`/`closed_at` kept as extras. Integration test asserts `exposure_id` and `at`.

## Evidence

- 1 red: `go test -p 1 ./pkg/db/ -count=1` (no RLS list change) -> FAIL
  `TestEveryOrgScopedTableHasAnRLSPolicyIntegration`: `exposure_state` has no
  RLS policy.
- 1: same with `-v` -> ok, 43 of 46 org-scoped tables have a policy.
- 2 red: `go test -p 1 ./pkg/api/ -run Exposure -count=1 -v` (stubs) -> FAIL on
  assertions; passing as expected: `UnevaluatedHolds`,
  `StoppedArtifactNoEvent` and the env cases that expect the job off.
- 3: `go test -p 1 ./pkg/api/ -run 'IntegrationExposure(Findings|Unsupported)'`
  -> ok (`Lock` needs step 4).
- 3 red (guard proof): `attestation_id IS NULL` removed -> `Findings` FAIL,
  `osv resolved scan`, want `osv open scan`; restored.
- 4: `go test -p 1 ./pkg/api/ -run IntegrationExposure -count=1 -v` -> all pass
  but `ScannerOnlyOrg` (needs the sweep, step 6).
- 4 red (guard proofs): `held` removed -> `UnevaluatedHolds` FAIL (row closed);
  latest-snapshot join replaced by all snapshots -> `StoppedArtifactNoEvent`
  FAIL (row opened); both restored -> ok.
- 5 red: `-run IntegrationExposureVEX` before the filter -> FAIL, row open
  despite `not_affected`.
- 5: `-run IntegrationExposure` -> `VEX` passes.
- 6: `go build ./...` ok; `go test -p 1 ./pkg/api/ -run Exposure -count=1 -v`
  -> all pass, including `ScannerOnlyOrg` (red at step 2).
- 7: `bash scripts/check-docs-web-parity.sh` -> ok;
  `markdownlint-cli2` on 6 files -> 0 errors.
- 8 red: `go test -p 1 -count=1 ./...` -> FAIL
  `TestIntegrationFindingsBackfill`: permission denied for `vuln_match_orgs`.
- 8 red: `-run IntegrationExposureRegistry` before the policy change -> FAIL,
  unscoped register violates row-level security.
- 8 (fresh database): `go build ./...` ok; `go vet ./...` ok;
  `go test -p 1 -count=1 ./...` ok (33 packages);
  `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/
  ./pkg/vulnfeed/ -run 'Integration|EndToEnd' -timeout 30m -v` ok, 0 skips;
  gosec v2.28.0 -> 0 issues; golangci-lint v2.12.2 -> 0 issues.

## Review triage

- codex r1: not obtained (quota_exhausted, run refused; run_id af5ebf2d-c1d7-40d3-a221-0a9ef7ac6afb)
- codex-diff r1: not obtained (quota_exhausted, run refused; run_id ef6d37a6-ca69-4435-a96e-219f780f7a7c)
