---
status: draft
issue: 583
spec: spec/2026-12-23-583-vulnfeed-kev-epss.md
tiers:
  1: "heavy — migration (new global tables and grants)"
  2: "heavy — security: outbound fetch, path traversal and size caps at a trust boundary"
  3: "heavy — concurrency (advisory lock across replicas) and a bulk delete-and-replace that must never leave a partial table"
  4: "standard — new runner loop and default-off wiring, checked by unit tests"
  5: "light — one package added to the CI integration list"
  6: "light — documentation and one Helm value, checked by the parity script"
  7: "light — gates and a local smoke run, no edits"
reviewers:
  - codex       # plan review (agent-team on)
  - codex-diff  # diff review (agent-team on)
files:
  - plan/2026-12-23-583-vulnfeed-kev-epss.md
  - pkg/db/migrations/0035_vuln_feeds.sql
  - pkg/db/vuln_feeds_integration_test.go
  - pkg/vulnfeed/feed.go
  - pkg/vulnfeed/feed_test.go
  - pkg/vulnfeed/kev.go
  - pkg/vulnfeed/epss.go
  - pkg/vulnfeed/import_test.go
  - pkg/vulnfeed/import_integration_test.go
  - pkg/vulnfeed/run.go
  - pkg/vulnfeed/run_test.go
  - pkg/vulnfeed/testdata/known_exploited_vulnerabilities.json
  - cmd/server/main.go
  - .github/workflows/go-build.yml
  - docs/setup.md
  - web/setup.md
  - .claude/skills/fides/reference/configuration.md
  - charts/fides/values.yaml
dependencies: []
---

# Plan: Import CISA KEV and FIRST EPSS public feeds

## Summary of the approved decisions

Fides has no store of public vulnerability feeds. This plan adds
`pkg/vulnfeed`, which loads CISA KEV and FIRST EPSS into three global tables,
off by default. OSV (#584) and matching (#585) come later.

Decisions (spec D1–D11):

- **D1:** Public bulk files only, behind one `Opener`.
  - Download mode and air-gapped import mode differ only in the opener.
  - Air-gapped import is `FIDES_VULN_FEEDS=import` reading
    `FIDES_VULN_FEEDS_DIR`. There is no CLI command and no API endpoint:
    the CLI cannot reach the database, and the issue puts API changes out
    of scope.
  - No tenant data is ever sent.
- **D2:** The tables `vuln_feed_state`, `kev_entries` and `epss_scores` are
  global.
  - They have no `org_id`, no RLS, and are not in `schema-rls.sql`.
  - The migration grants `fides_app` `SELECT, INSERT, UPDATE, DELETE` in
    the guarded `pg_roles` block, and an integration test pins the grants.
  - Only `pkg/vulnfeed` writes the tables, enforced by code.
  - Recorded limitation: the importer runs as `fides_app`, and the Helm
    default privileges already grant it SIUD on every table. A separate
    importer role is a follow-up.
- **D3:** The settings, all off by default:
  - `FIDES_VULN_FEEDS=off|download|import`, default `off`;
  - `FIDES_VULN_FEEDS_DIR`, required for `import`;
  - `FIDES_VULN_FEEDS_INTERVAL`, default `24h`.

  Download uses `outbound.NewHTTPSClient(2 * time.Minute)` through an
  injected `*http.Client`. Tests use a stub `RoundTripper`, with no network.
- **D4:** Idempotent by revision (KEV `catalogVersion`, EPSS `score_date`
  in `vuln_feed_state`). A new revision replaces a feed's rows in one
  transaction under `pg_try_advisory_xact_lock(hashtext('fides-vulnfeed-<feed>'))`.
  EPSS streams gzip → CSV → `pq.CopyIn`.
- **D5:** No matching job, no OSV.
- **D6:** The caps (KEV 50 MiB, EPSS 100 MiB decompressed) return an error;
  they never truncate silently.
- **D7:** These fail the import and roll back, keeping the old rows:
  - zero entries or zero good rows;
  - an empty revision, or one over 128 characters;
  - more than 1% bad EPSS rows.
- **D8:** The revision is re-checked inside the transaction after the lock.
  The losing replica gets `ErrBusy`.
- **D9:** Bad settings log via `WarnVulnFeedConfig()` and fall back:
  - an unknown mode, or `import` with no dir, runs nothing;
  - a bad interval uses `24h`.
- **D10:** Both default URLs were verified on 2026-12-23. The EPSS URL's
  302 is same-origin, so `outbound`'s redirect rule allows it.
- **D11:** The EPSS revision is the whole `score_date` value. The row date
  is its first 10 characters. The header line must be
  `cve,epss,percentile`.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Unset or `off` starts no feed code and makes no request | `go test ./pkg/vulnfeed -run TestFromEnv` plus the main.go wiring read | pre-merge |
| O2 `import` mode fills the three tables and logs one line per feed | `TestIntegrationImportKEV`, `TestIntegrationImportEPSS`, `TestRun`, local smoke run | pre-merge |
| O3 Same revision writes nothing, new revision replaces rows, concurrent import gets `ErrBusy` | the two integration tests above | pre-merge |
| O4 `download` fetches only the fixed HTTPS URLs via `outbound`, caps enforced | `go test ./pkg/vulnfeed -run TestHTTPSOpener`, local download smoke run | pre-merge |
| O5 Tables are global and readable by `fides_app`, grants pinned | `TestVulnFeedGrantsIntegration` | pre-merge |
| O6 EPSS streams and fails on empty, over-cap or over 1% bad rows | `go test ./pkg/vulnfeed -run TestParseEPSS` | pre-merge |
| O7 Settings documented in docs, web, skill reference and Helm values | `bash scripts/check-docs-web-parity.sh` | pre-merge |

## Steps

1. `pkg/db/migrations/0035_vuln_feeds.sql` (new): create the migration and
   its grant test.
   - The SQL:
     - the three `CREATE TABLE IF NOT EXISTS` statements exactly as in the
       issue body (`vuln_feed_state`, `kev_entries`, `epss_scores`);
     - a header comment: global public data, no `org_id`, deliberately not
       in `schema-rls.sql`;
     - a `DO $$ … $$` block with
       `IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app') THEN GRANT SELECT, INSERT, UPDATE, DELETE ON vuln_feed_state, kev_entries, epss_scores TO fides_app; END IF;`,
       copying the guard at `pkg/db/migrations/0032_cra_cases.sql:124-126`.
   - New `pkg/db/vuln_feeds_integration_test.go`,
     `TestVulnFeedGrantsIntegration`:
     - skip without `FIDES_TEST_DB_DSN`, then `Migrate`, as
       `rls_coverage_test.go:113-129` does;
     - create `fides_app NOLOGIN` if absent, inside a guarded `DO` block,
       and never drop it (the database is shared);
     - find the migration with `fs.Glob(migrationsFS, "migrations/*_vuln_feeds.sql")`
       so a renumber does not break it, and re-execute its SQL (idempotent);
     - assert `has_table_privilege('fides_app', t, p)` for the four
       privileges on the three tables;
     - assert `relrowsecurity = false` and no `org_id` column for each.
   → verify by `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/db -run 'TestVulnFeedGrantsIntegration|TestEveryOrgScopedTable|TestMigrate' -v`
   Red: the same command before the SQL file exists fails, because the glob
   finds no migration.
   Deps: none
   Traps:
   - Do not touch `schema.sql`, `0001_init.sql` or any `schema-rls.sql`
     copy.
   - Next number is 0035 today (`ls pkg/db/migrations | tail -1` →
     `0034_attestation_evidence_commitments.sql`); the lead renumbers at
     merge.
   - The integration test name must contain `Integration`.
   - Run with `-p 1`; Postgres needs `-c fsync=off` locally.
   Skills: none

2. `pkg/vulnfeed/feed.go` (new): openers, caps and config.
   - Openers:
     - `type Opener func(ctx context.Context, name string) (io.ReadCloser, error)`;
     - `DirOpener(dir)` opens `filepath.Join(dir, filepath.Base(name))`;
     - `HTTPSOpener(c *http.Client, urls map[string]string)` builds a GET
       with `http.NewRequestWithContext`. An unknown name, a non-200 status
       or a non-`https` URL is an error. It returns the body wrapped in the
       capped reader.
   - Unexported `capReader{r io.Reader; left int64}`: `Read` returns
     `ErrTooLarge` once more than the cap has been read. Never use
     `io.LimitReader` (D6).
   - Constants and URLs: `KEVFile`, `EPSSFile`; `kevMax = 50 << 20`,
     `epssMax = 100 << 20`; `DefaultURLs`. The comment says
     `// verified 2026-12-23: KEV 200 application/json; EPSS 302 same-origin to epss_scores-YYYY-MM-DD.csv.gz`.
   - `FromEnv() (open Opener, interval time.Duration, ok bool)`:
     - reads the three vars;
     - `download` → `HTTPSOpener(outbound.NewHTTPSClient(2*time.Minute), DefaultURLs)`;
     - `import` with a dir → `DirOpener(dir)`;
     - anything else → `ok=false`;
     - interval: `time.ParseDuration`; on an error or `<= 0`, use `24h`.
   - `WarnVulnFeedConfig()` logs (D9):
     - an unknown mode;
     - `import` without a dir;
     - a bad interval;
     - and, when on, one line `vulnfeed: mode=<m> interval=<d>`.

     It logs nothing else: no URLs with credentials, no paths beyond the
     dir.
   - New `pkg/vulnfeed/feed_test.go`:
     - `TestDirOpener`: `../etc/passwd` opens `<dir>/passwd`, a fixture,
       not the real file;
     - `TestHTTPSOpener`, with a stub `RoundTripper`: it records the URL
       and returns 200 / 404 / an over-cap body. It checks the requested
       URL equals `DefaultURLs[name]` with no query, that non-200 is an
       error, an over-cap read returns `ErrTooLarge`, and an unknown name
       is an error;
     - `TestFromEnv` (table, with `t.Setenv`): unset, `off`, `bogus`, and
       `import` without a dir give `ok=false`; `import`+dir and `download`
       give `ok=true`; a bad or negative interval gives `24h`.
   → verify by `go test -count=1 ./pkg/vulnfeed -run 'TestDirOpener|TestHTTPSOpener|TestFromEnv' -v`
   Red: the same command before `feed.go` exists fails (no package, or the
   test does not compile).
   Deps: none
   Traps:
   - No `httptest` with `NewHTTPSClient` (it blocks loopback); no network
     in tests.
   - gosec G304 on `os.Open` of a joined path: `filepath.Base` is the
     guard. Add `// #nosec G304 -- name reduced to its base inside the operator's dir`
     only if gosec flags it.
   - gosec G107: the URL comes from the fixed map, never from input.
   Skills: none

3. `pkg/vulnfeed/kev.go`, `pkg/vulnfeed/epss.go` (new): the imports.
   - Split parsing from the database so the unit tests need no Postgres:
     - `parseKEV(r io.Reader) (catalog string, []kevEntry, error)` uses
       `json.NewDecoder` on a `capReader(kevMax)`;
     - `parseEPSS(r io.Reader, emit func(cve string, score, pct float64) error) (revision, date string, good, bad int, err error)`
       uses `gzip.NewReader` → `capReader(epssMax)` → `bufio`. It reads
       line 1 (the comment, D11) itself, then `csv.NewReader` with
       `ReuseRecord = true`; the header must be `cve,epss,percentile`. A
       row is bad when it does not have 3 fields, the CVE is empty or over
       32 characters, or the score or percentile does not parse or is
       outside [0,1].
   - `ImportKEV` and `ImportEPSS(ctx, db *sql.DB, open Opener) (string, int, error)`:
     1. Open and parse. For KEV, read the stored revision (`SELECT revision
        FROM vuln_feed_state WHERE feed=$1`); if it equals the new one,
        return it with `n=0`, no tx.
     2. `db.BeginTx`, then `SELECT pg_try_advisory_xact_lock(hashtext('fides-vulnfeed-<feed>'))`.
        If false → `ErrBusy`.
     3. Re-read the revision inside the tx (D8); equal → roll back and
        return.
     4. `DELETE FROM kev_entries` / `epss_scores`.
     5. `tx.Prepare(pq.CopyIn(table, cols...))`, one `Exec` per row, then
        a final `Exec()` and `Close`.
     6. Upsert `vuln_feed_state (feed, revision, imported_at, row_count)`
        with `ON CONFLICT (feed) DO UPDATE`.
     7. Commit.
   - EPSS streams: the revision is only known after line 1, so open the
     stream, parse line 1, check the stored revision, and only then begin
     the tx and copy rows as `emit` yields them. After the stream ends,
     enforce D7 before commit: `good == 0` or `bad*100 > good+bad` →
     roll back with an error.
   - KEV rules:
     - D7: zero entries → error;
     - dates `time.Parse("2006-01-02")`, empty or invalid → NULL;
     - `known_ransomware = (knownRansomwareCampaignUse == "Known")`;
     - vendor and product are truncated to 255 runes.
   - `var ErrBusy = errors.New("vulnfeed: another import holds the lock")`.
   - New fixtures:
     - `pkg/vulnfeed/testdata/known_exploited_vulnerabilities.json`, with
       3 entries, one ransomware `Known`, one with an empty `dueDate`;
     - the EPSS `.csv.gz` is written by a test helper with `gzip.Writer`
       into `t.TempDir()`, so no binary is committed.
   - New `pkg/vulnfeed/import_test.go`:
     - `TestParseKEV`;
     - `TestParseEPSSHeader`, for both the `+0000` and the `Z` forms;
     - `TestParseEPSSBadRows`: 1 bad in 100 passes, 2 bad in 100 fails;
     - `TestParseEPSSEmpty`;
     - `TestParseEPSSTooLarge`, with a small cap injected through an
       unexported var.
   - New `pkg/vulnfeed/import_integration_test.go`, with
     `TestIntegrationImportKEV` and `TestIntegrationImportEPSS`. Each skips
     without `FIDES_TEST_DB_DSN`, runs `db.Migrate`, then:
     - imports and checks the rows and `vuln_feed_state`;
     - re-imports the same revision: `n=0`, `imported_at` unchanged;
     - imports a new revision with different rows: old rows gone, new
       count;
     - in a second tx, holds `pg_advisory_xact_lock(hashtext('fides-vulnfeed-<feed>'))`
       and imports a third revision: `ErrBusy`, the table unchanged;
     - EPSS only: a file with 2% bad rows fails and leaves the previous
       rows.

     Each test cleans only its own tables (`DELETE FROM kev_entries` etc.)
     at start.
   → verify by `go test -count=1 ./pkg/vulnfeed -run 'TestParse' -v` and `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration -v`
   Red: the integration command before `kev.go` and `epss.go` exist fails
   (undefined `ImportKEV`).
   Deps: 1, 2
   Traps:
   - `pq.CopyIn` requires a tx and a final empty `Exec()`; skipping it
     loses the buffered rows.
   - A duplicate CVE in a file fails the `COPY` (primary key) and rolls
     back. That is acceptable and fails closed.
   - Never log row contents.
   - `hashtext` returns int4, which casts to the bigint key, fine.
   - The shared test DB: do not drop the tables.
   Skills: none

4. `pkg/vulnfeed/run.go` (new) and `cmd/server/main.go:215-258`: the
   runner and its wiring.
   - `type Importer struct { Name string; Fn func(context.Context, *sql.DB, Opener) (string, int, error) }`,
     plus `KEV = Importer{"kev", ImportKEV}` and
     `EPSS = Importer{"epss", ImportEPSS}`.
   - `Run(ctx, db, open, interval, importers...)` copies the loop shape of
     `RunCRAReminders` (`pkg/api/cra_reminders.go:20-33`): it runs every
     importer, then waits on a `time.Ticker` or `ctx.Done()`. Per importer:
     - on an error, log `vulnfeed: <name> import failed: <err>` (unless
       `ctx.Err()`);
     - for `n == 0`, log `vulnfeed: <name> revision <r> unchanged`;
     - otherwise log `vulnfeed: <name> revision <r>, <n> rows`.

     One failing feed does not stop the others.
   - Wiring in `cmd/server/main.go`:
     - add `vulnfeed.WarnVulnFeedConfig()` after `api.WarnAdmissionConfig()`
       (`:181`);
     - after the `FIDES_EVENTS_ENABLED` block closes (`:256`), before
       `<-ctx.Done()` (`:258`), add:
       `if open, every, ok := vulnfeed.FromEnv(); ok { go vulnfeed.Run(ctx, db, open, every, vulnfeed.KEV, vulnfeed.EPSS) }`.
     - The feed code is not gated by `FIDES_EVENTS_ENABLED`.
   - New `pkg/vulnfeed/run_test.go`, `TestRun`:
     - two fake importers, one failing; capture `log.SetOutput`;
     - cancel the ctx after the first pass (interval 1h);
     - assert both ran once, the success line and the failure line both
       appear, and `Run` returned.
   → verify by `go test -count=1 ./pkg/vulnfeed -run TestRun -v && go build ./cmd/server`
   Deps: 3
   Traps:
   - `cmd/server/main.go` may also be touched by other wave branches; keep
     the edit to the two insertion points.
   - Restore `log` output in the test with `t.Cleanup`.
   Skills: none

5. `.github/workflows/go-build.yml:219`: append `./pkg/vulnfeed/` to the
   `go test -p 1 … -run 'Integration|EndToEnd'` package list.
   → verify by `grep -n 'pkg/vulnfeed' .github/workflows/go-build.yml`
   Deps: 3
   Traps: The wave-1 branches may edit the same line; the lead resolves any
   conflict at merge.
   Skills: none

6. Docs and Helm.
   - `docs/setup.md:57-63` and `web/setup.md:57-63` (identical files):
     - add rows `FIDES_VULN_FEEDS` (`off`, default; `download`; `import`),
       `FIDES_VULN_FEEDS_DIR` and `FIDES_VULN_FEEDS_INTERVAL` (`24h`);
     - after `:67`, add the same `### Vulnerability feeds (optional)`
       subsection to both. It says:
       - only whole public files are fetched and no tenant data is sent;
       - download mode needs egress to `www.cisa.gov` and
         `epss.empiricalsecurity.com`;
       - the air-gapped steps:
         `curl -O <KEV url>`, `curl -L -o epss_scores-current.csv.gz <EPSS url>`,
         copy both into `FIDES_VULN_FEEDS_DIR`, set `FIDES_VULN_FEEDS=import`;
       - the tables are global and refreshed per interval;
       - a failed import keeps the previous data.
   - `.claude/skills/fides/reference/configuration.md:103-108`: add the
     three rows to the "Server — event engine & integrations" table, noting
     the feeds do not need `FIDES_EVENTS_ENABLED`.
   - `charts/fides/values.yaml:54-57`: add `FIDES_VULN_FEEDS: "off"` under
     `env:`.
   → verify by `bash scripts/check-docs-web-parity.sh && diff docs/setup.md web/setup.md && markdownlint-cli2 docs/setup.md web/setup.md .claude/skills/fides/reference/configuration.md`
   Deps: none
   Traps:
   - The `docs/` and `web/` copies must keep identical `##`/`###`
     headings.
   - The EPSS air-gapped curl needs `-L` for the 302 and `-o` to keep the
     `-current` name that `DirOpener` expects.
   Skills: none

7. Gates and a local smoke run (no edits).
   - `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`.
   - gosec, using the command in "Tests".
   - The integration packages
     `./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ ./pkg/vulnfeed/`
     with `-run 'Integration|EndToEnd'` against `postgres:15-alpine` on
     port 55477.
   - `bash scripts/check-docs-web-parity.sh`.
   - Smoke runs:
     - run `go run ./cmd/server` against that Postgres with
       `FIDES_VULN_FEEDS=import` and a dir holding the fixtures, and see
       one log line per feed;
     - once with `download`, and see the real KEV and EPSS revisions. This
       is the only network use: a manual run, never a test.
   → verify by every command exiting 0, plus the smoke log lines.
   Deps: 1-6
   Traps:
   - gosec needs `GOTOOLCHAIN=go1.26.0`.
   - The keyword DSN form only.
   - Remove the container afterwards.
   Skills: none

## Post-merge

1. None required: the feature is off by default. Enabling it on `sarc-aws`
   is the owner's call and goes through a separate change.

## Tests

- `go test -count=1 ./pkg/vulnfeed -v`: all unit tests pass, no network.
- `FIDES_TEST_DB_DSN='host=localhost port=55477 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ ./pkg/vulnfeed/ -run 'Integration|EndToEnd'`:
  every package `ok`.
- `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`:
  0 issues.
- `bash scripts/check-docs-web-parity.sh`: passes.

## Rollback

- Revert the PR. With `FIDES_VULN_FEEDS` unset, nothing runs, so leaving the
  feature off is already a rollback.
- The migration only adds three tables. Leaving them after a revert is
  harmless, because nothing reads them.
- To remove them:
  `DROP TABLE IF EXISTS kev_entries, epss_scores, vuln_feed_state;`
  `DELETE FROM schema_migrations WHERE version = '0035_vuln_feeds.sql';`
  The migrator keys on the full file name (`pkg/db/migrate.go:34-35`);
  use the final number if the lead renumbered it.

## Deviations

None yet.

## Evidence

## Review triage
