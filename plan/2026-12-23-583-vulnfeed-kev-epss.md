---
status: approved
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
| O7 Settings documented in docs, web, skill reference and Helm values | step 6 check: parity script plus `grep` content assertions on all four files | pre-merge |

## Steps

1. `pkg/db/migrations/0035_vuln_feeds.sql` (new): create the migration and
   its grant test.
   - The SQL:
     - these three tables, verbatim (the approved DDL from the issue body):

       ```sql
       CREATE TABLE IF NOT EXISTS vuln_feed_state (
           feed VARCHAR(32) PRIMARY KEY,           -- 'kev' | 'epss' | 'osv:<Ecosystem>'
           revision VARCHAR(128) NOT NULL,         -- KEV catalogVersion, EPSS score_date
           imported_at TIMESTAMPTZ NOT NULL DEFAULT now(),
           row_count INTEGER NOT NULL DEFAULT 0
       );
       CREATE TABLE IF NOT EXISTS kev_entries (
           cve_id VARCHAR(32) PRIMARY KEY,
           vendor VARCHAR(255) NOT NULL DEFAULT '',
           product VARCHAR(255) NOT NULL DEFAULT '',
           date_added DATE,
           due_date DATE,
           known_ransomware BOOLEAN NOT NULL DEFAULT false
       );
       CREATE TABLE IF NOT EXISTS epss_scores (
           cve_id VARCHAR(32) PRIMARY KEY,
           score NUMERIC(6,5) NOT NULL,
           percentile NUMERIC(6,5) NOT NULL,
           score_date DATE NOT NULL
       );
       ```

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
       so a renumber does not break it, and `t.Fatalf` unless there is
       exactly one match; then re-execute its SQL (idempotent);
     - assert `has_table_privilege('fides_app', t, p)` for the four
       privileges on the three tables;
     - assert `relrowsecurity = false` and no `org_id` column for each.
   → verify by `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/db -run 'TestVulnFeedGrantsIntegration|TestEveryOrgScopedTable|TestMigrate' -v`
   Red: with the test written and the DSN set, the same command before the
   SQL file exists fails with "want exactly 1 *_vuln_feeds.sql migration,
   got 0".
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
   - Constants and URLs: `KEVFile = "known_exploited_vulnerabilities.json"`,
     `EPSSFile = "epss_scores-current.csv.gz"`; `kevMax = 50 << 20`,
     `epssMax = 100 << 20` (unexported vars, so tests can shrink them);
     `DefaultURLs` maps them to exactly
     `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
     and `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`.
     The comment says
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
       and returns 200 / 404 / an over-cap body. It passes `DefaultURLs`
       and checks each request's method is `GET` and its URL equals the
       literal expected string written in the test (the two URLs above),
       not `DefaultURLs[name]`, so a wrong host or path in the map fails.
       It also checks that non-200 is an error, an over-cap read returns
       `ErrTooLarge`, and an unknown name is an error;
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
   - Parsing is split from the database, so the unit tests need no
     Postgres.
   - **KEV parse:** `parseKEV(r io.Reader) (catalog string, []kevEntry, error)`.
     - It wraps `r` in `capReader(kevMax)` and decodes one document with
       `json.NewDecoder`.
     - It then requires EOF: a second `dec.Decode(&json.RawMessage{})`
       must return `io.EOF`. Anything else is an error: trailing garbage,
       a second document, or `ErrTooLarge` from whitespace past the cap.
       A valid catalog followed by junk is rejected, not imported.
     - D7: zero entries is an error, and so is a revision that is empty or
       over 128 characters.
   - **EPSS stream:** two phases over one reader chain, so the revision is
     known before any write.
     - `openEPSS(r io.Reader) (*epssStream, error)` builds
       `gzip.NewReader(r)` → `capReader(epssMax)` → `bufio.Reader`. It
       reads line 1 only, `#model_version:<v>,score_date:<ts>` (D11), and
       stores `revision` (the whole `<ts>`, 1–128 characters) and `date`
       (`<ts>[:10]`, parsed as `2006-01-02`). A bad line 1 is an error. The
       reader is left at the CSV header.
     - `(*epssStream).rows(emit func(cve string, score, pct float64) error) (good, bad int, err error)`
       reads on from the same `bufio.Reader` with `csv.NewReader`
       (`ReuseRecord = true`, `FieldsPerRecord = -1`). The header must be
       exactly `cve,epss,percentile`. It owns the D7 threshold: when the
       stream ends it returns `ErrTooManyBadRows` if `good == 0` or
       `bad*100 > good+bad`.
     - `(*epssStream).Close()` closes the gzip reader. The importer closes
       the opener's `io.ReadCloser` with `defer`, and the stream with
       `defer` after a successful `openEPSS`.
   - **EPSS fatal versus bad rows** (F3):
     - Any error from `csv.Reader.Read` other than `io.EOF` is fatal and
       returned at once, never counted as a bad row. That covers a gzip
       checksum or header error, a truncated stream
       (`io.ErrUnexpectedEOF`), `ErrTooLarge` and a CSV quoting
       `*csv.ParseError`.
     - An error from `emit` (the `COPY` `Exec`) is fatal too.
     - A bad row is a record that was read without error but has a field
       count other than 3, an empty CVE or one over 32 characters, or a
       score or percentile that fails `strconv.ParseFloat` or fails
       `v >= 0 && v <= 1`. That form also rejects `NaN`, where `v < 0 || v > 1`
       is false.
   - **`ImportKEV` and `ImportEPSS(ctx, db *sql.DB, open Opener) (string, int, error)`:**
     1. Open the file. KEV: `parseKEV`. EPSS: `openEPSS`, which reads line 1
        only, so the revision is known before any write.
     2. Pre-check: `SELECT revision FROM vuln_feed_state WHERE feed=$1`. If
        it equals the new revision, return it with `n=0` and write nothing.
     3. Call the test hook `afterPrecheck` (an unexported
        `var afterPrecheck func()`, nil in production) if it is set.
     4. `db.BeginTx`, then `SELECT pg_try_advisory_xact_lock(hashtext('fides-vulnfeed-<feed>'))`.
        If false → `ErrBusy`.
     5. Re-read the revision inside the tx (D8). If it is equal, roll back
        and return `n=0`.
     6. `DELETE FROM kev_entries` / `epss_scores`.
     7. `tx.Prepare(pq.CopyIn(table, cols...))`, one `Exec` per row, then
        the final `Exec()` and `Close`. EPSS rows go straight from
        `rows(emit)` into the `COPY`, never into a slice. Any error from
        `rows`, fatal or `ErrTooManyBadRows`, rolls back.
     8. Upsert `vuln_feed_state (feed, revision, imported_at, row_count)`
        with `ON CONFLICT (feed) DO UPDATE SET revision, imported_at = now(), row_count`.
     9. Commit. Every error path rolls back through `defer tx.Rollback()`.
   - **KEV field rules:**
     - dates use `time.Parse("2006-01-02")`; empty or invalid → NULL;
     - `known_ransomware = (knownRansomwareCampaignUse == "Known")`;
     - vendor and product are truncated to 255 runes.
   - `var ErrBusy = errors.New("vulnfeed: another import holds the lock")`
     and `var ErrTooManyBadRows`.
   - New fixture `pkg/vulnfeed/testdata/known_exploited_vulnerabilities.json`:
     3 entries, one with ransomware `Known` and one with an empty `dueDate`.
     The EPSS `.csv.gz` inputs are built by a test helper with
     `gzip.Writer` in `t.TempDir()`; no binary is committed.
   - New `pkg/vulnfeed/import_test.go`:
     - `TestParseKEV`, plus:
       - with `kevMax` shrunk to the fixture's exact length it passes, and
         at length − 1 it fails with `ErrTooLarge`;
       - a valid catalog followed by `garbage`, and a valid catalog
         followed by whitespace past the cap, both fail;
     - `TestParseEPSSHeader`: both the `+0000` and the `Z` forms, and the
       reader is left at the header;
     - `TestParseEPSSBadRows`, through `rows`:
       - 1 bad in 100 passes, 2 bad in 100 gives `ErrTooManyBadRows`;
       - the bad cases are a wrong field count, `NaN`, `1.5`, `-0.1` and an
         empty CVE;
     - `TestParseEPSSFatal`, through `rows`, where each case returns a
       non-nil error that is not `ErrTooManyBadRows`, after 50 good rows
       were emitted:
       - a gzip stream cut short;
       - a corrupted gzip trailer (checksum);
       - `epssMax` shrunk so the cap hits mid-stream;
       - `emit` returning an error;
     - `TestParseEPSSEmpty`: header only → `ErrTooManyBadRows`.
   - New `pkg/vulnfeed/import_integration_test.go`, with
     `TestIntegrationImportKEV` and `TestIntegrationImportEPSS`. Each test
     skips without `FIDES_TEST_DB_DSN`, runs `db.Migrate`, and cleans only
     its own feed's rows at start. Then it:
     - imports and checks the rows and `vuln_feed_state`;
     - re-imports the same revision: `n=0`, `imported_at` unchanged;
     - imports a new revision with different rows: the old rows are gone
       and the count is new;
     - **recheck under lock (D8):** sets `afterPrecheck` to a function that
       clears itself, then runs a complete import of revision R. The outer
       import of the same R then passes its pre-check (it read the old
       revision), takes the lock, re-reads R, and returns `n=0`.
       `imported_at` must equal the inner commit's value. Without step 5
       the outer import would rewrite the rows and the timestamp, so the
       test fails;
     - in a second tx, holds `pg_advisory_xact_lock(hashtext('fides-vulnfeed-<feed>'))`
       and imports a third revision: `ErrBusy`, the table unchanged;
     - **a rejected import keeps everything:** with revision R1 imported,
       a failing R2 must leave the rows, `revision`, `row_count` and
       `imported_at` exactly as after R1. The failing R2 is, for KEV, a
       valid catalog plus trailing garbage. For EPSS there are two cases:
       one with 2% bad rows, and one with valid rows followed by a
       truncated gzip.
   → verify by `go test -count=1 ./pkg/vulnfeed -run 'TestParse' -v` and `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration -v`
   Red: write the tests and stub `ImportKEV` / `ImportEPSS` without step 5
   (no re-check under the lock). The recheck subtest then fails, because
   `imported_at` changes. Before the stubs, the command fails to compile.
   Deps: 1, 2
   Traps:
   - `pq.CopyIn` requires a tx and a final empty `Exec()`; skipping it
     loses the buffered rows.
   - A duplicate CVE in a file fails the `COPY` (primary key) and rolls
     back. That is acceptable and fails closed.
   - `gzip.Reader` reports a checksum error only when it reaches the end
     of the stream, so `rows` must read to `io.EOF`, never stop early on a
     row count.
   - Never log row contents.
   - `hashtext` returns int4, which casts to the bigint key, fine.
   - The shared test DB: do not drop the tables. Reset `afterPrecheck`
     with `t.Cleanup`.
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
   plus these content assertions, each of which must exit 0:
   - `for f in docs/setup.md web/setup.md .claude/skills/fides/reference/configuration.md; do for v in FIDES_VULN_FEEDS FIDES_VULN_FEEDS_DIR FIDES_VULN_FEEDS_INTERVAL; do grep -q "\`$v\`" "$f" || { echo "missing $v in $f"; exit 1; }; done; done`
   - `grep -qx '  FIDES_VULN_FEEDS: "off"' charts/fides/values.yaml`
   - `grep -q 'Vulnerability feeds (optional)' docs/setup.md`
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
   - Smoke runs. They need inputs that outlive any test, the server's own
     env (`DB_DSN`, `cmd/server/main.go:37`), and a non-superuser role,
     because RLS is on by default and the server refuses a superuser
     (`cmd/server/main.go:103`, `pkg/db/rls_enabled.go:23`). They connect
     as an application role, so they also exercise the grants.
     - Inputs, in a fresh directory outside any test:

       ```bash
       S=$(mktemp -d -p /tmp/claude-1000 vulnfeed-smoke.XXXX)
       mkdir -p "$S/feeds" "$S/evidence"
       cp pkg/vulnfeed/testdata/known_exploited_vulnerabilities.json "$S/feeds/"
       printf '#model_version:v2026.06.15,score_date:2026-12-23T12:00:20Z\ncve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2024-3094,0.85000,0.99000\n' \
         | gzip -c > "$S/feeds/epss_scores-current.csv.gz"
       ```

     - Application role on the step's Postgres (port 55477), using the
       documented recipe (`docs/UPGRADING.md:280-284`):

       ```bash
       docker exec -i <container> psql -U postgres -d fides <<'SQL'
       DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='fides_app') THEN
         CREATE ROLE fides_app NOLOGIN; END IF; END $$;
       ALTER ROLE fides_app LOGIN PASSWORD 'app' NOSUPERUSER NOBYPASSRLS;
       GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO fides_app;
       GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO fides_app;
       GRANT CREATE, USAGE ON SCHEMA public TO fides_app;
       GRANT postgres TO fides_app;
       SQL
       ```

     - Import mode: `DB_DSN='host=localhost port=55477 user=fides_app password=app dbname=fides sslmode=disable' PORT=18583 STORAGE_LOCAL_DIR="$S/evidence" FIDES_VULN_FEEDS=import FIDES_VULN_FEEDS_DIR="$S/feeds" go run ./cmd/server`.
       Expect `vulnfeed: kev revision …, 3 rows` and
       `vulnfeed: epss revision 2026-12-23T12:00:20Z, 2 rows`. Stop it with
       Ctrl-C.
     - Download mode: the same command with `FIDES_VULN_FEEDS=download` and
       no dir. Expect the real KEV `catalogVersion` and the EPSS
       `score_date`. This is the only network use: a manual run, never a
       test.
     - Remove `$S` afterwards.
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

- Step 3: the shared transaction (pre-check, `afterPrecheck` hook, advisory lock, re-check, `DELETE`, `COPY`, state upsert, commit) is one helper, `replaceFeed`, in `pkg/vulnfeed/feed.go`. `ImportKEV` and `ImportEPSS` call it instead of each repeating the sequence. The behaviour is the step 3 sequence unchanged, and no file outside `files:` was added.
- Step 3 red: rather than writing stubs, the finished code was run with the re-check under the lock (sequence step 5) removed. That is the same red the plan describes, and the code was restored before the green run.
- Step 4 check: `go build ./cmd/server` writes a `server` binary into the repo root, so the check used `go build -o /dev/null ./cmd/server`. The stray binary was deleted.
- Step 7 gosec: gosec flagged G202 on the `DELETE FROM` built with `pq.QuoteIdentifier(table)` in `replaceFeed`. The plan had only anticipated G304. Fixed with `// #nosec G202 -- table is a package constant (kev_entries or epss_scores), quoted`, the repo's existing nosec style.
- Step 7 smoke:
  - The feed tables were emptied before the import run, so the run started clean (scratch database only).
  - The plan's EPSS smoke fixture uses `score_date:2026-12-23T12:00:20Z`, which matched the live file's revision that day. The first download run therefore logged EPSS as `unchanged`.
  - `DELETE FROM vuln_feed_state WHERE feed='epss'` was run and download was run again, so the real EPSS file was imported.

- Diff review (codex-diff r1):
  - **EPSS reader:** the `csv.Reader` named in step 3 is replaced by a bounded line reader. `bufio.Reader.ReadSlice` with a `maxEPSSLine` (4096-byte) buffer returns an error on any longer line before it is split, so one malformed line cannot balloon memory. Rows are then split with `strings.SplitN(line, ",", 4)`.
    - EPSS has no quoting, so the split is exact, and a quoted field fails the CVE pattern and counts as a bad row.
    - A CSV quoting error is therefore no longer a fatal error. An over-long line is fatal instead.
  - **CVE format:** CVE ids are now checked against `^CVE-[0-9]{4}-[0-9]{4,19}$` in both feeds, instead of "non-empty and at most 32 characters".
    - KEV: one bad entry fails the whole catalog.
    - EPSS: a bad id counts as a bad row.
  - **Lock re-check:** under the lock, a stored revision that differs from both the pre-check value and the file's revision now returns `ErrBusy` ("feed changed to another revision during the import"), and nothing is written. Revisions are opaque strings, so the importer backs off rather than guess which is newer; the next tick reads the feed again.
  - **gosec offline:** `go run …gosec@v2.28.0` with `GOPROXY=off` fails on its deprecation lookup. For the no-network rerun, gosec v2.28.0 was built from the module cache with `go build -C <modcache>/github.com/securego/gosec/v2@v2.28.0 ./cmd/gosec` and run with the same flags.

- Merge: migration renumbered 0035 -> 0038 at merge time because another branch merged 0035 first; file renamed and references updated, no SQL change.

## Evidence

- 1 red: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/db -run TestVulnFeedGrantsIntegration` → `FAIL: vuln_feeds_integration_test.go:30: want exactly 1 *_vuln_feeds.sql migration, got 0`
- 1: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/db -run 'TestVulnFeedGrantsIntegration|TestEveryOrgScopedTable|TestMigrate' -v` → PASS TestMigrateIntegration, TestEveryOrgScopedTableHasAnRLSPolicyIntegration, TestVulnFeedGrantsIntegration; `ok fides/pkg/db`
- 1: pkg/db/migrations/0035_vuln_feeds.sql
- 2 red: `go test -count=1 ./pkg/vulnfeed -run 'TestDirOpener|TestHTTPSOpener|TestFromEnv'` → `undefined: DefaultURLs … FAIL fides/pkg/vulnfeed [build failed]`
- 2: `go test -count=1 ./pkg/vulnfeed -run 'TestDirOpener|TestHTTPSOpener|TestFromEnv' -v` → PASS all three; `ok fides/pkg/vulnfeed`
- 3 red: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration -v` with the re-check under the lock removed → `FAIL TestIntegrationImportKEV/recheck_under_lock: outer import: rev "2026.12.07" n 1 err <nil>, want n=0` and `FAIL TestIntegrationImportEPSS/recheck_under_lock: outer import: n 1 err <nil>, want n=0`
- 3: `go test -count=1 ./pkg/vulnfeed -run TestParse -v` → PASS TestParseKEV (cap, trailing_garbage, whitespace_past_cap, empty_and_bad_revision), TestParseEPSSHeader, TestParseEPSSBadRows, TestParseEPSSFatal (truncated, checksum, cap, emit), TestParseEPSSEmpty
- 3: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration -v` → PASS TestIntegrationImportKEV and TestIntegrationImportEPSS, each with recheck_under_lock, busy and rejected-import subtests; `ok fides/pkg/vulnfeed`
- 4: `go test -count=1 -race ./pkg/vulnfeed -run TestRun -v && go build -o /dev/null ./cmd/server` → PASS TestRun; build OK
- 5 red: `grep -n 'pkg/vulnfeed' .github/workflows/go-build.yml` → exit 1 (no match)
- 5: `grep -n 'pkg/vulnfeed' .github/workflows/go-build.yml` → `219: … ./cmd/mcp/ ./pkg/vulnfeed/ -run 'Integration|EndToEnd' -v`
- 6 red: step 6 content assertions → `missing FIDES_VULN_FEEDS in docs/setup.md`, exit 1
- 6: step 6 content assertions → `O7-OK`; `bash scripts/check-docs-web-parity.sh` → `docs/ and web/ document the same sections.`; `diff docs/setup.md web/setup.md` → no output; `markdownlint-cli2 docs/setup.md web/setup.md .claude/skills/fides/reference/configuration.md` → 0 errors
- 7: `go build ./... && go vet ./... && go test -p 1 -count=1 ./...` → exit 0, no failing package
- 7: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -quiet -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` → exit 0, 0 issues (after the G202 nosec, see Deviations)
- 7: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ ./pkg/vulnfeed/ -run 'Integration|EndToEnd'` → ok for all six packages
- 7: `fides-server` smoke, import mode, as `fides_app` → `vulnfeed: mode=import interval=24h0m0s`, `vulnfeed: kev revision 2026.12.05, 3 rows`, `vulnfeed: epss revision 2026-12-23T12:00:20Z, 2 rows`; RLS enforced
- 7: `fides-server` smoke, download mode (manual network run) → `vulnfeed: kev revision 2026.12.22, 1863 rows`; after resetting the EPSS state, `vulnfeed: epss revision 2026-12-23T12:00:20Z, 433425 rows` (about 2 s)
- O1: `go test -count=1 ./pkg/vulnfeed -run TestFromEnv -v` → PASS (unset, off, bogus and import with no dir give ok=false); cmd/server/main.go starts `vulnfeed.Run` only when `FromEnv` reports ok
- O2: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration -v` → PASS; the import-mode smoke logged one line per feed
- O3: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration -v` → PASS, including the recheck_under_lock and busy subtests
- O4: `go test -count=1 ./pkg/vulnfeed -run TestHTTPSOpener -v` → PASS; the download smoke fetched both live feeds through `outbound.NewHTTPSClient`
- O5: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/db -run TestVulnFeedGrantsIntegration -v` → PASS
- O6: `go test -count=1 ./pkg/vulnfeed -run TestParseEPSS -v` → PASS (header, bad rows, fatal, empty)
- O7: `bash scripts/check-docs-web-parity.sh` plus the step 6 content assertions → `O7-OK`

- codex-diff r1 red: `go test -race -count=1 ./pkg/vulnfeed -run TestParse` → FAIL. The three new no-CVE catalogs were accepted (F1). The four bad metadata lines were accepted (F3). The quoted header was accepted (F4). The error for a missing header echoed `CVE-2021-44228,0.94358,0.99957` (F5). The over-long metadata line and record passed (F2). `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 ./pkg/vulnfeed -run Integration` → FAIL: the KEV and EPSS different_revision_committed_between_the_reads subtests got `err <nil>, want ErrBusy` (F6); the KEV `entry without CVE` case was accepted (F1).
- codex-diff r1: `FIDES_TEST_DB_DSN=… go test -race -count=1 ./pkg/vulnfeed -v` (Postgres on `-p 127.0.0.1::5432`, port from `docker port`) → all PASS, including TestParseEPSSLongLines, the different_revision_committed_between_the_reads and rejected-import subtests (which now compare stored rows, F7), and TestRun; `ok fides/pkg/vulnfeed`
- codex-diff r1: `go build ./... && go vet ./... && go test -p 1 -count=1 ./...` → exit 0
- codex-diff r1: gosec v2.28.0 (offline build, see Deviations) `-quiet -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` → exit 0, 0 issues
- codex-diff r1: `FIDES_TEST_DB_DSN=… go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ ./pkg/vulnfeed/ -run 'Integration|EndToEnd'` → ok for all six packages

## Review triage

- codex r1: 7 findings
- codex r1 F1 [blocker] EPSS revision only known after the whole parse, threshold owner unclear => fixed (plan: step 3 splits `openEPSS` (line 1 only, revision before any write, reader left at the header) from `rows(emit)`, which owns the D7 threshold; gzip and opener close ownership stated)
- codex r1 F2 [blocker] KEV single `Decode` accepts trailing data past the cap => fixed (plan: step 3 requires a second `Decode` to return `io.EOF`; cap-exact and cap−1 tests, trailing garbage and whitespace tests, integration check that a rejected import keeps rows and revision)
- codex r1 F3 [blocker] EPSS fatal stream errors could count as bad rows => fixed (plan: step 3 defines every non-EOF `csv.Reader.Read` error and every `emit` error as fatal; bad-row checks use `v >= 0 && v <= 1` so `NaN` is bad; `TestParseEPSSFatal` plus an integration case with a truncated gzip after valid rows keeps the old state)
- codex r1 F4 Step 1 red needs exactly one glob match, and the D8 recheck is untested => fixed (plan: step 1 fails unless there is exactly one match; step 3 adds an `afterPrecheck` hook test where an inner import commits the same revision before the outer one takes the lock, and the step 3 red is that subtest failing without the recheck)
- codex r1 F5 DDL and URLs deferred to the issue; URL test is tautological => fixed (plan: step 1 holds the DDL verbatim, step 2 holds both literal URLs, and `TestHTTPSOpener` asserts GET and the literal URL strings, not `DefaultURLs[name]`)
- codex r1 F6 Smoke-run inputs vanish with `t.TempDir()` and the server env is wrong => fixed (plan: step 7 builds the inputs in a `mktemp` dir, makes `fides_app` with the `docs/UPGRADING.md:280-284` recipe, and runs with `DB_DSN`, `PORT` and `STORAGE_LOCAL_DIR` as that non-superuser role)
- codex r1 F7 O7 check does not assert the skill rows or the Helm value => fixed (plan: step 6 adds `grep` assertions for all three vars in the three docs, the Helm value line and the setup subsection; the Done when row points at them)
- codex-diff r1: 7 findings
- codex-diff r1 F1 [blocker] A KEV entry without a CVE could replace a valid catalog => fixed (pkg/vulnfeed/kev.go: every entry must match the CVE pattern or the catalog is rejected; unit cases plus an integration check that the old rows and state survive)
- codex-diff r1 F2 EPSS metadata line and records are split before any size bound => fixed (pkg/vulnfeed/epss.go: a bounded `ReadSlice` line reader with a 4096-byte limit, checked before any split; TestParseEPSSLongLines)
- codex-diff r1 F3 EPSS metadata does not require model_version and takes the last duplicate => fixed (pkg/vulnfeed/epss.go: model_version and score_date are each required exactly once, and a duplicate fails; four new header cases)
- codex-diff r1 F4 A joined header accepts a single quoted field => fixed (pkg/vulnfeed/epss.go: the header line must equal `cve,epss,percentile` exactly; quoted-header test)
- codex-diff r1 F5 The header error echoes a record into the logs => fixed (pkg/vulnfeed/epss.go: header and score_date errors no longer quote file content; test asserts the CVE is absent from the error)
- codex-diff r1 F6 A different revision committed between the reads is overwritten => fixed (pkg/vulnfeed/feed.go: the pre-check value is kept, and a third revision under the lock returns ErrBusy with no write; hook-driven integration subtests for both feeds)
- codex-diff r1 F7 The rollback tests compare state and count, not the rows => fixed (pkg/vulnfeed/import_integration_test.go: `rowsDigest` compares every stored row before and after the busy and rejected imports in both feed tests)
