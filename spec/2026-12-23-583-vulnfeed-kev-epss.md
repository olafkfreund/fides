---
status: approved
issue: 583
intent: intent/2026-12-23-583-vulnfeed-kev-epss.md
---

# Spec: Import CISA KEV and FIRST EPSS public feeds

## Design

### Decisions (owner-approved, Exposure roadmap Stage 2)

- **D1. Public bulk data only, one code path.** A new package
  `pkg/vulnfeed` reads whole public files, CISA KEV JSON and FIRST EPSS CSV,
  through one `Opener` interface. Download mode and air-gapped import mode
  differ only in the opener. Air-gapped import is the server's
  `FIDES_VULN_FEEDS=import` mode reading `FIDES_VULN_FEEDS_DIR`, **not** a
  `fides vulnfeed import` CLI command and not an API endpoint. The CLI talks
  to the API only (`cmd/cli/requests.go`) and cannot reach the database; an
  upload endpoint would be a new write surface the issue puts out of scope.
  The directory mode needs neither.
- **D2. Global tables, not RLS-scoped.** `vuln_feed_state`, `kev_entries`
  and `epss_scores` have no `org_id`: they hold public data that every
  tenant shares. They are not added to `schema-rls.sql`, so
  `TestEveryOrgScopedTableHasAnRLSPolicyIntegration`
  (`pkg/db/rls_coverage_test.go:113`) ignores them. The migration grants
  `fides_app` `SELECT, INSERT, UPDATE, DELETE` on all three, in the guarded
  `pg_roles` block (`pkg/db/migrations/0032_cra_cases.sql:120-126`). An
  integration test pins those grants and that RLS is off.
  - Only `pkg/vulnfeed` writes these tables. No API, CLI or MCP handler
    does. That is enforced by code, not by the database.
  - **Recorded limitation:** the importer runs inside `fides-server` as
    `fides_app`, the same role that serves requests. The documented installs
    give `fides_app` write rights on every table anyway: the Helm seed job's
    default privileges (`charts/fides/templates/sql-configmap.yaml:32-36`)
    and the manual recipe (`pkg/db/schema-rls.sql:18-22`). Write-only for
    the importer at the database level needs a separate importer role and
    connection. That is a follow-up, not this issue.
- **D3. Off by default.** `FIDES_VULN_FEEDS=off|download|import`, default
  `off`. `FIDES_VULN_FEEDS_DIR` is required in `import` mode.
  `FIDES_VULN_FEEDS_INTERVAL` is a Go duration, default `24h`. Download mode
  uses `outbound.NewHTTPSClient(2 * time.Minute)`
  (`internal/outbound/https.go:57`), which blocks loopback and private
  addresses. The opener takes an injected `*http.Client`; tests use a stub
  `RoundTripper` and never open a socket.
- **D4. Idempotent, durable revision, bounded memory.**
  `vuln_feed_state` stores each feed's revision: KEV `catalogVersion`, EPSS
  `score_date`. A matching revision returns with no writes. A new revision
  replaces the feed's rows in one transaction under a per-feed
  `pg_try_advisory_xact_lock`. The EPSS CSV is streamed (gzip reader → CSV
  reader → `pq.CopyIn`) and never held whole in memory.
- **D5. No matching, no OSV.** No matching job (#585) and no OSV (#584).

### Smaller decisions (smallest safe option, decided here)

- **D6. Caps fail, never truncate.** Body caps are KEV 50 MiB, EPSS 100 MiB
  decompressed. They come from a reader that returns an error once the
  cap is passed. A plain `io.LimitReader` would end a CSV early without an
  error, and the import would replace the table with a partial set. EPSS
  applies the cap to the decompressed stream, which also stops gzip bombs.
- **D7. Never wipe a feed with nothing.** A KEV file with zero entries,
  an EPSS file with zero good rows, a missing or over-long revision (over
  128 characters), or more than 1% bad EPSS rows fails the import and rolls
  back. The old rows stay.
- **D8. Re-check the revision under the lock.** Two replicas can both see
  the old revision. The one that gets the lock re-reads `vuln_feed_state`
  inside its transaction, so a revision another replica has just committed
  is not imported twice. The other replica gets `ErrBusy`, which the runner
  logs and retries at the next tick.
- **D9. Bad settings fall back safely.** An unknown `FIDES_VULN_FEEDS` value
  logs and runs nothing. So does `import` with no dir. An unparsable or
  non-positive interval logs and uses `24h`.
  `WarnVulnFeedConfig()` does the logging at startup, like
  `WarnLedgerConfig` (`pkg/api/attestation_chain.go:248`). It lives in
  `pkg/vulnfeed`, not `pkg/api`, to keep this change out of `pkg/api`.
- **D10. Redirects.** The outbound client follows redirects only on the
  first HTTPS origin (`internal/outbound/https.go:80-89`). Both URLs were
  checked on 2026-12-23:
  - The KEV URL answers 200, `application/json`.
  - The EPSS `epss_scores-current.csv.gz` URL answers 302 to a relative,
    same-origin `epss_scores-YYYY-MM-DD.csv.gz`, which answers 200 with a
    gzip body and no `Content-Encoding`.

  So the default client works for both.
- **D11. EPSS header format.** Line 1 is
  `#model_version:<v>,score_date:<timestamp>`, and the timestamp format has
  varied: the issue shows `2026-12-05T00:00:00+0000`, the live file on
  2026-12-23 had `2026-12-23T12:00:20Z`. The revision is the whole
  `score_date` value. `score_date` per row is its first 10 characters,
  parsed as `2006-01-02`. Line 2 must be `cve,epss,percentile`.

### Shape

- `pkg/db/migrations/0035_vuln_feeds.sql`: the three tables from the
  issue (`vuln_feed_state`, `kev_entries`, `epss_scores`) and the guarded
  grants. The lead renumbers at merge if another branch takes 0035.
- `pkg/vulnfeed/feed.go`:
  - `Opener`, `DirOpener` (opens `filepath.Join(dir, filepath.Base(name))`,
    so `../etc/passwd` reads only `passwd` inside the dir) and
    `HTTPSOpener(c, urls)` (GET, non-200 is an error, capped body);
  - `KEVFile`, `EPSSFile` and `DefaultURLs`, with the verification date in
    a comment;
  - `FromEnv() (Opener, time.Duration, bool)` and `WarnVulnFeedConfig()`.
- `pkg/vulnfeed/kev.go`: `ImportKEV(ctx, db, open) (revision, n, err)`.
- `pkg/vulnfeed/epss.go`: `ImportEPSS(ctx, db, open) (revision, n, err)`.
- `pkg/vulnfeed/run.go`: `Importer{Name, Fn}` and `Run(ctx, db, open,
  interval, importers...)`. It runs once at start, then on a ticker, and
  logs per feed. It is wired in `cmd/server/main.go` outside the
  `FIDES_EVENTS_ENABLED` block.

## Alternatives rejected

- **`fides vulnfeed import <file>` CLI.** The CLI has no database access.
  It would need a new upload endpoint, which means auth, size limits and
  swagger, for what a directory and a setting already do.
- **Separate importer role now.** It is the only DB-level enforcement of
  "writable only by the importer". But it needs a second DSN, Helm and seed
  changes, and rotation docs. The issue records it as a follow-up.
- **Narrower grants (no UPDATE on the data tables).** They are moot in
  practice: Helm's default privileges already grant SIUD on every table, so
  the narrower grant changes nothing on a real install. The test pins what
  the issue specifies.
- **`TRUNCATE` instead of `DELETE`.** It takes an `ACCESS EXCLUSIVE` lock
  that blocks readers for the whole import, and it needs a separate
  privilege. `DELETE` under MVCC lets readers see the old rows until commit.
- **Upsert per row and keep stale rows.** A CVE dropped from KEV must
  disappear; a full replace in one transaction is simpler and exact.
- **`httptest` server for `HTTPSOpener`.** `NewHTTPSClient` blocks
  loopback by design; a stub `RoundTripper` tests the same code without a
  socket.

## Risks

- **Feed URLs move.** EPSS moved from `epss.cyentia.com` in 2025. Download
  then fails with a logged error and the old data stays (D7). Fix: update
  `DefaultURLs`; air-gapped mode is unaffected.
- **Format drift.** A KEV schema change fails the parse; an EPSS header
  change fails the import. Both fail closed and keep old rows.
- **Import time.** EPSS has about 300k rows, so `DELETE` plus `COPY` takes
  seconds in one transaction. Readers are not blocked. The dead tuples are
  left to autovacuum.
- **Replicas.** The advisory lock makes one replica import; the others log
  `ErrBusy` once per tick. That is noise, not harm.
- **Role privileges.** On an install where the migration runs as a role
  that is not `fides_app` and default privileges are absent, the guarded
  grant gives `fides_app` access. Where `fides_app` does not exist, the
  block is skipped, as in `0032`.

## Verification

- O1: `TestFromEnv` (unset, `off` and unknown values give no opener) and a
  read of the `cmd/server/main.go` wiring: `go vulnfeed.Run` only when
  `FromEnv` reports enabled.
- O2: `TestIntegrationImportKEV` and `TestIntegrationImportEPSS` fill the
  tables from the `testdata/` fixtures through `DirOpener`. `TestRun` checks
  one log line per feed. A local smoke run of `fides-server` with `import`
  mode shows both lines.
- O3: The same integration tests re-import (`imported_at` unchanged), import
  a new revision (rows replaced), and hold the advisory lock in a second
  transaction (`ErrBusy`, no writes).
- O4: `TestHTTPSOpener` with a stub transport covers the URL map, non-200,
  and the cap error. A local smoke run with `download` against a scratch
  Postgres logs the real revisions. That run is manual and is not a test.
- O5: `TestVulnFeedGrantsIntegration` in `pkg/db` checks
  `has_table_privilege('fides_app', …)` for SELECT, INSERT, UPDATE and
  DELETE on all three tables, `relrowsecurity = false`, and no `org_id`
  column.
- O6: `TestImportEPSS*` unit tests for the header and comment parse, the
  bad-row threshold, an empty file and the cap error.
- O7: `bash scripts/check-docs-web-parity.sh` passes; review the
  `docs/setup.md` / `web/setup.md`, `configuration.md` and `values.yaml`
  diff.
