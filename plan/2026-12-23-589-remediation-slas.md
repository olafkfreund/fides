---
status: approved
issue: 589
spec: spec/2026-12-23-589-remediation-slas.md
tiers:
  1: "heavy — migration and a new tenant table with RLS"
  2: "heavy — admin-only write and tenant isolation"
  3: "heavy — cross-tenant dates and a breach report with no other oracle"
  4: "standard — CLI subcommand and flag with request tests"
  5: "standard — documentation in several files, checked by parity and lint"
  6: "light — gates only, no edits"
reviewers:
  - codex        # plan review: agent-team on and steps are heavy
  - codex-diff   # diff review: a provider other than the implementer (Claude)
files:
  - intent/2026-12-23-589-remediation-slas.md
  - spec/2026-12-23-589-remediation-slas.md
  - plan/2026-12-23-589-remediation-slas.md
  - pkg/db/migrations/0048_remediation_slas.sql
  - schema-rls.sql
  - pkg/db/schema-rls.sql
  - charts/fides/files/schema-rls.sql
  - pkg/db/migrate_test.go
  - pkg/db/rls_coverage_test.go
  - pkg/api/exposure.go
  - pkg/api/exposure_sla.go
  - pkg/api/exposure_test.go
  - pkg/api/exposure_integration_test.go
  - pkg/api/exposure_sla_integration_test.go
  - pkg/api/exposure_job_integration_test.go
  - pkg/api/server.go
  - pkg/api/swagger.go
  - pkg/api/swagger_test.go
  - pkg/api/openapi_drift_test.go
  - pkg/api/auth_middleware.go
  - pkg/api/auth_middleware_test.go
  - pkg/api/auth_routes_test.go
  - pkg/api/auth_routes_integration_test.go
  - cmd/cli/exposure.go
  - cmd/cli/exposure_test.go
  - cmd/cli/main.go
  - cmd/mcp/main.go
  - docs/exposure.md
  - web/exposure.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/features.md
  - web/features.md
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
dependencies: []
---

# Plan: Remediation SLAs on exposure episodes

Base: `fix/588-exposure-api` (PR #616). Rebase on `main` once it is merged.

## Summary of the approved decisions

- **D1:** no feature switch; no settings row means off. No UPGRADING entry.
- **D2:** table `remediation_slas`, one row per org, days `NULL` or 1 to 3650.
- **D3:** RLS in the three `schema-rls.sql` copies, `org_id` in every query,
  `SELECT, INSERT, UPDATE` to `fides_app`.
- **D4:** `GET /api/v1/exposure/slas` any role; `PUT` admin through
  `withMutationRole`; full replace, all four keys required, `null` clears,
  unknown key, `0` or out of range is 400; `updated_by` is `principalLabel`.
- **D5:** read-only keys are not allowed on the two new routes.
- **D6:** one clock per episode; no episode (`opened_at: null`) means no SLA.
- **D7:** only environments whose tier is now `production`.
- **D8:** `first_known` = `min(first_seen_at)`, same org and `package_name`,
  sharing any id; all statuses and sources; no VEX filter.
- **D9:** `sla` has `days`, `published_at` (display only, local
  `osv_advisories`), `first_known`, `clock_start`, `due_at`, `state`.
- **D10:** `clock_start` = later of `opened_at` and `first_known`;
  `due_at` = `clock_start` + 24 h × days.
- **D11:** days come from the item's `max_severity`; `UNKNOWN` or unset is
  `null`.
- **D12:** `open` or `breached` while open; `met` (`closed_at <= due_at`) or
  `missed` when closed.
- **D13:** `sla=breached` only; holds on the same entry as `environment`,
  `tier`, `running`; array not trimmed.
- **D14:** computed in SQL only; never stored.
- **D15:** CLI `slas`, `slas set` (all four flags, `0` = unset), `--sla`; no
  MCP change.
- **D16:** no enforcement, events or ledger entry.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 Days per severity, none by default | `TestExposureSLASettingsIntegration`, `TestMutationAuthorizationIntegration` | pre-merge |
| O2 Production entries show dates and state | `TestExposureSLAClockIntegration` | pre-merge |
| O3 Rebuild and late disclosure | `TestExposureSLAClockIntegration` | pre-merge |
| O4 Breached filter | `TestExposureSLAFilterIntegration` | pre-merge |
| O5 CLI reads, sets and filters | `TestExposureCommands` | pre-merge |
| O6 Guide with an example | `bash scripts/check-docs-web-parity.sh` and markdownlint | pre-merge |

## Test database (all integration commands)

```bash
docker run -d --rm --name fides-pg-589 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides \
  -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
port=$(docker port fides-pg-589 5432 | cut -d: -f2)
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=$port user=postgres password=pg dbname=fides sslmode=disable"
# when done: docker rm -f fides-pg-589
```

## Steps

1. **Settings table.**
   - New `pkg/db/migrations/0048_remediation_slas.sql`, idempotent:
     `CREATE TABLE IF NOT EXISTS remediation_slas` with `org_id UUID PRIMARY
     KEY REFERENCES organizations(id) ON DELETE CASCADE`; `critical_days`,
     `high_days`, `medium_days`, `low_days INTEGER CHECK (x BETWEEN 1 AND
     3650)`; `updated_at TIMESTAMPTZ NOT NULL DEFAULT now()`; `updated_by
     VARCHAR(255) NOT NULL DEFAULT ''`. Then `GRANT SELECT, INSERT, UPDATE` to
     `fides_app` inside the role guard used in
     `pkg/db/migrations/0043_exposure_state.sql`.
   - Add `'remediation_slas'` to `tenant_tables` after `'exposure_state'`
     (line 82) in `schema-rls.sql`, `pkg/db/schema-rls.sql` and
     `charts/fides/files/schema-rls.sql`.
   → verify by `go test -p 1 -count=1 ./pkg/db/`.
   Deps: none
   Traps: the three copies must be byte-identical
   (`pkg/db/migrate_test.go:31`). 0044 to 0046 may still be in flight; 0048
   must not depend on them. Never edit `schema.sql` or `0001_init.sql`.
   Skills: none

2. **Settings routes.**
   - New `pkg/api/exposure_sla.go`: `handleGetSLAs` and `handleSaveSLAs`. Org
     from `principalOrg` only. `GET` returns the four keys, all `null` on
     `sql.ErrNoRows`. `PUT` decodes into `map[string]*int` (body capped with
     `http.MaxBytesReader`), requires exactly the four keys, each `null` or
     1 to 3650, then one `INSERT … ON CONFLICT (org_id) DO UPDATE` setting
     `updated_at = now()` and `updated_by = principalLabel(p)`, clamped to 255
     characters. Use `s.q(r.Context())` so RLS scoping applies. Answer with the
     saved values.
   - `pkg/api/server.go:103-105`: register `GET /api/v1/exposure/slas` and
     `PUT /api/v1/exposure/slas` with `withMutationRole(auth.RoleAdmin, …)`.
   - `pkg/api/swagger.go:155-168`: add `/exposure/slas` with both methods.
   - `pkg/api/auth_routes_test.go:33`: add this row to `mutationRoutes`:

     ```go
     {"PUT /api/v1/exposure/slas", "", `{"critical_days":7,"high_days":30,"medium_days":90,"low_days":null}`, adminOnly, 200, "remediation_slas", false},
     ```

   - `TestExposureSLASettingsIntegration` in the new
     `pkg/api/exposure_sla_integration_test.go`, built on `newExposureAPI`
     (`pkg/api/exposure_integration_test.go:27`; its `do` is GET only).
   → verify by `go test -p 1 -count=1 ./pkg/api/ -run
   'SLASettings|Mutation|Route|Swagger'`.
   Deps: 1
   Traps: do not add the route to `documentedGap`
   (`pkg/api/openapi_drift_test.go:147-175`) or to `readOnlyServiceRoute`. A
   `null` must be told apart from an absent key.
   Skills: none

3. **SLA on exposure entries and the filter** (`pkg/api/exposure.go`).
   - Add `exposureSLA` (`days`, `published_at *time.Time`, `first_known`,
     `clock_start`, `due_at`, `state`) and `SLA *exposureSLA
     json:"sla"` on `exposureEntry` (line 21). No `omitempty`.
   - `exposureSQL` (line 123): add CTE `sla` (`remediation_slas WHERE org_id =
     $1`) and CTE `known` after `f`:

     ```sql
     known AS (SELECT k.package_name, k.vkey, min(v.first_seen_at) AS first_known,
         (SELECT min(o.published) FROM osv_advisories o WHERE o.id = ANY(k.ids)) AS published
       FROM (SELECT f.package_name, f.vkey, array_agg(DISTINCT n) AS ids
             FROM f CROSS JOIN LATERAL unnest(f.aliases || f.vuln_id::text) n
             WHERE EXISTS (SELECT 1 FROM sla)
             GROUP BY f.package_name, f.vkey) k
       JOIN vulnerability_findings v ON v.org_id = $1 AND v.package_name = k.package_name
         AND (v.vuln_id = ANY(k.ids) OR v.aliases && k.ids)
       GROUP BY k.package_name, k.vkey, k.ids)
     ```

   - In the inner `g` select, pick `days` from `grouped.rank` (generate the
     `CASE` from `severityLabels` and `severityRank`, as `severityCaseSQL`
     does) and rebuild `entries` with `jsonb_array_elements … WITH
     ORDINALITY`, keeping the order, adding key `sla` to each element. It is
     an object only when `days` and `first_known` are not null, `tier` is
     `production` and `opened_at` is not null; else JSON `null`.
     `due_at = GREATEST(opened_at, first_known) + make_interval(hours =>
     days * 24)`; `state` as D12. No entries stays `'[]'`.
   - Extend the entry predicate (line 174) with
     `AND ($9 = '' OR x->'sla'->>'state' = $9)` and add `$9 = ''` to the
     skip condition.
   - `exposureFilters` (line 181): add `sla`, only `breached`; return it as
     `$9`. Fix the `$2..$8` comments.
   - `pkg/api/swagger.go:59`: `sla` query parameter and the entry field.
   - In the test file: `TestExposureSLAClockIntegration` and
     `TestExposureSLAFilterIntegration` (see Tests).
   → verify by `go test -p 1 -count=1 ./pkg/api/ -run 'Exposure|Swagger'`.
   Deps: 1
   Traps: `GREATEST` ignores `NULL`, so without the `opened_at` check a
   snapshot-only entry gets a clock. `interval 'N days'` depends on the session
   time zone; use hours. `vulnerability_findings` and `remediation_slas` need
   `org_id = $1` (tests and default deployments run without RLS);
   `osv_advisories` is global by design. Do not add a column to the `ep`
   `UNION`: it would split entries that #588 merges. `p.query`
   (`pkg/api/pagination.go:130`) numbers cursor arguments from `len(args)`, so
   keep the `/* page keys */` marker. No package name or purl in logs.
   Skills: none

4. **CLI** (`cmd/cli/exposure.go:11-58`).
   - Add `sla` to the list flags.
   - `slas` sends `getRequest` to `/api/v1/exposure/slas`; `slas set` parses
     `--critical --high --medium --low` as integers, requires all four
     (`cmd.Visit`), maps `0` to `null` and sends `jsonRequest(…, "PUT", …)`
     (`cmd/cli/requests.go:64`). Negative values are sent and refused by the
     server. Any other word after `slas` is a usage error.
   - Update `exposureUsage` and the help line (`cmd/cli/main.go:203`).
   - Extend `TestExposureCommands` (`cmd/cli/exposure_test.go:10`): method,
     path and body for `slas` and `slas set`, `--sla breached`, and that a
     missing flag sends nothing.
   → verify by `go test -count=1 ./cmd/cli/ -run Exposure`.
   Deps: 2, 3
   Traps: the test server records path and query only; record method and body
   too.
   Skills: none

5. **Docs.**
   - `docs/exposure.md` and `web/exposure.md`: a "Remediation SLAs" section
     before "Limits": the two routes, the clock rules D6 to D12, one worked
     example (running since 180 days, disclosed 2 days ago, critical 7 days:
     due in 5 days), that `sla: null` is not "within SLA", that it needs the
     match job, the first-run and reopen limits from the spec's Risks, and the
     `sla` parameter row and CLI examples.
   - `docs/cli-reference.md:191` and `web/cli-reference.md:191`: the new
     commands.
   → verify by `bash scripts/check-docs-web-parity.sh && markdownlint-cli2
   docs/exposure.md web/exposure.md docs/cli-reference.md
   web/cli-reference.md`.
   Deps: 2, 3, 4
   Traps: `web/*.md` is served by the Go server; do not touch other files under
   `web/`.
   Skills: none

6. **Gates.** Run, with the test database:
   `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   the CI integration command (`.github/workflows/go-build.yml:220`) with
   `-timeout 30m`; `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run
   github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv
   -exclude-dir=portal -severity medium -confidence high ./...`.
   Remove the container.
   Deps: 1, 2, 3, 4, 5
   Traps: integration tests skip silently without the DSN.
   Skills: none

## Post-merge

1. After the next deploy, an admin who wants SLAs sets them with
   `fides exposure slas set`. Nothing else to do.

## Tests

In `pkg/api/exposure_sla_integration_test.go`, names containing `Integration`,
seeding `opened_at`, `closed_at` and `first_seen_at` relative to `now()`.

- `TestExposureSLASettingsIntegration`: no row gives four `null`; admin `PUT`
  then `GET`; replace clears with `null`; `0`, `-1`, `3651`, a missing key, an
  unknown key and a string are 400 and change nothing; non-admin `PUT` is 403;
  org B still reads `null`.
- `TestExposureSLAClockIntegration`, one row per case:

  | Case | Data | Expected |
  |---|---|---|
  | Late disclosure | opened 180 d, known 2 d, critical 7 | clock = first_known, `open`, due in 5 d |
  | Normal | opened 10 d, known 20 d, high 30 | clock = opened, `open` |
  | Breached | opened 10 d, known 10 d, critical 7 | `breached` |
  | Rebuild | same episode, artifact changed 3 d ago | clock unchanged |
  | Closed in time | closed 3 d after opening, critical 7 | `met` |
  | Closed late | closed 9 d after opening, critical 7 | `missed` |
  | Not production | tier `staging` | `sla` null |
  | No settings | org without a row | `sla` null everywhere |
  | Severity without days | `low_days` null, LOW finding | `sla` null |
  | No episode | production snapshot only | `sla` null |
  | Alias | CVE seen 20 d by one source, GHSA alias episode | first_known = 20 d |
  | Other org | org B saw it 300 d ago, B has other days | A's dates unchanged |
  | Published | advisory row with `published` | shown, clock unchanged |

- `TestExposureSLAFilterIntegration`: `sla=breached` returns only the breached
  item; with `environment` of a non-breached entry of that item it is empty;
  `running=false` gives nothing; `sla=open` and `sla=` are 400; `limit=1`
  paging with the filter walks every breached item once.

Red runs (record each in `## Evidence`):

- Step 1: add the migration without the `schema-rls.sql` entry;
  `go test ./pkg/db/ -run EveryOrgScopedTable` fails naming
  `remediation_slas`. Then add the entry.
- Step 2: add the route registration first;
  `go test ./pkg/api/ -run MutationRouteInventory` fails on the unclassified
  `PUT`. Write the settings test before the handlers; it fails.
- Step 3: write both tests before the SQL change (they compile after the types
  are added); they fail on `sla` null and on 200 with unfiltered results. Once
  green, remove one guard at a time and see the named case fail, then restore:
  `v.org_id = $1` (Other org), the `opened_at` check (No episode), the tier
  check (Not production), `GREATEST` replaced by `opened_at` (Late
  disclosure).
- Step 4: extend the test first; `go test ./cmd/cli/ -run Exposure` fails.

## Rollback

Revert the merge commit. The routes, field, filter and commands disappear.
Migration 0048 only adds a table and its grant; old code ignores it. Leave it
in place.

## Deviations

## Evidence

- 1 red: `go test ./pkg/db/ -run EveryOrgScopedTable` (migration only) -> FAIL, `remediation_slas` has no RLS policy
- 1: `go test -p 1 -count=1 ./pkg/db/` -> ok
- 2 red: `go test ./pkg/api/ -run MutationRouteInventory` (routes only) -> FAIL, "classify new route PUT /api/v1/exposure/slas"
- 2 red: `go test ./pkg/api/ -run SLASettings` (empty handlers) -> FAIL, "GET = 200", empty body
- 2: `go test -p 1 -count=1 ./pkg/api/ -run 'SLASettings|Mutation|Route|Swagger'` -> ok
- 3 red: `go test ./pkg/api/ -run 'SLAClock|SLAFilter'` (types only) -> FAIL, `sla` null in 9 cases; filter unapplied, `sla=open` and `sla=` 200
- 3: `go test -p 1 -count=1 ./pkg/api/ -run 'Exposure|Swagger'` -> ok
- 3 guards removed one at a time (`-run SLAClock`, then restored): `v.org_id = $1` -> FAIL otherorg; `opened_at` check -> FAIL snapshotonly; tier check -> FAIL staging; `GREATEST` -> `opened_at` -> FAIL late, alias, otherorg
- 4 red: `go test ./cmd/cli/ -run Exposure` -> FAIL, `--sla` is not a defined flag
- 4: `go test -count=1 ./cmd/cli/ -run Exposure` -> ok
- 5 red: none; documentation only, no failing check exists before the edit
- 5: `bash scripts/check-docs-web-parity.sh` -> same sections; `markdownlint-cli2` on the 4 changed files -> 0 errors
- 6: `go build ./...` -> ok; `go vet ./...` -> ok; `go test -p 1 -count=1 ./...` -> ok
- 6: CI integration command with `-timeout 30m` -> ok, 0 top-level skips
- 6: gosec v2.28.0 -> 0 issues; golangci-lint v2.12.2 -> 0 issues

## Review triage

- codex r1: not obtained (quota_exhausted)
- codex-diff r1: not obtained (quota_exhausted)
