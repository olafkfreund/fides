---
status: approved
issue: 579
spec: spec/2026-12-06-579-impact-running-state.md
coders:
  5: claude   # independent: swagger + UPGRADING need only the approved field list and pass their own check while steps 2-4 run
tiers:
  1: "standard — new integration test, no production code; the red run is its check"
  2: "heavy — rewrites a tenant-scoped query with no RLS backstop (artifacts.sha256 is global)"
  3: "heavy — same tenant-scoped join in the CRA report"
  4: "heavy — migration (index only, idempotent)"
  5: "light — swagger description and one UPGRADING note, two files"
reviewers:
  - codex        # plan review: agent-team default plan reviewer
  - codex-diff   # diff review: steps 1-4 are implemented by Claude, so a different provider reviews
files:
  - plan/2026-12-06-579-impact-running-state.md
  - pkg/api/impact.go
  - pkg/api/cra_incidents.go
  - pkg/db/migrations/0035_environment_snapshots_latest_idx.sql
  - pkg/api/impact_running_integration_test.go
  - pkg/api/swagger.go
  - docs/UPGRADING.md
dependencies: []
---

# Plan: impact and CRA reports show only what is running now

## Approved decisions (from the spec)

**Running now.** An artifact is running now in environment E when all three hold:

- it has a `snapshot_artifacts` row in E's **latest** snapshot, which is the newest `environment_snapshots` row for E by `created_at DESC NULLS LAST, id DESC`;
- `E.archived = false`;
- `E.org_id` is the caller's org.

The latest snapshot is chosen **before** artifact rows are joined, so an empty latest snapshot clears E.

**Shared query.** One shared constant, `latestSnapshotsSQL`, takes the org as `$1`. The name is fixed because #585 reuses it.

**`/impact` response, per environment:**

- `environment`, `type` and `runtime_digest` are unchanged.
- `since` becomes the **earliest** `started_at` of this **runtime digest** in E, across all of E's snapshots. That includes rows recorded before the artifact was registered: those store `artifact_sha256 = NULL` and keep `runtime_digest`.
- `snapshot_at` is **new**: E's latest snapshot time.

**Other `/impact` rules:**

- The `artifacts` join adds `a.org_id = av.org_id`, so a foreign artifact name is never shown.
- Each environment appears once per artifact; de-duplication happens in Go.
- An artifact with no running environment keeps `environments: []`.
- `deployed_artifact_count` keeps its meaning.

**CRA incident report.** It gets the same join. Its response shape is unchanged. Both inline VEX subqueries become `vexSuppressesArtifact`; the text is identical, so there is no semantic change.

**Index.** Migration `0035_environment_snapshots_latest_idx.sql` adds an index on `(environment_id, created_at DESC NULLS LAST, id DESC)`.

**Out of scope:**

- `stopped_at` stays unused.
- No staleness cut-off.
- VEX semantics (#587).
- CRA case impact links (`pkg/api/cra_cases.go:319`), which do not read snapshots.

**Existing tests.** `TestCVEImpactIndexWithVEX`, `TestImpactPurlVEXSuppression` and `TestCRAIncidentReport` already get `archived` from `schema.sql:176`. They need no change and must pass as they are.

## Steps

1. `pkg/api/impact_running_integration_test.go` (new): write `TestIntegrationImpactRunningState`, then run it against the unchanged code to record the red result. → verify by the red command under Tests. The expected failures are listed at the end of this step.
   Deps: none
   Traps:
   - The name must contain `Integration`, or CI (`-run 'Integration|EndToEnd'`) skips it.
   - Skip when `FIDES_TEST_DB_DSN` is unset.
   - Build the schema with `db.Migrate(context.Background(), pool)`, as `pkg/api/cra_cases_integration_test.go:59` does.
   - The database is shared across tests, so every `UPDATE` or `DELETE` filters on the seeded id. Each case cleans up its orgs with `t.Cleanup`.
   - `artifacts.sha256` is a global primary key (`VARCHAR(64)`), so each case uses fresh random shas: `strings.ReplaceAll(uuid.NewString(), "-", "")`.
   - `snapshot_artifacts.started_at` has **no default**, so always insert it.
   - A replacement image that is not registered is modelled the way ingest stores it: `artifact_sha256 = NULL`, with `runtime_digest` set (`pkg/api/ingest_handlers.go:520`). Do not invent extra `artifacts` rows.

   **Seeding.** Per case, copy the org/flow/trail/artifact inserts from `pkg/api/impact_integration_test.go:52-55`. Use `runtime_digest = "sha256:" + sha` for the vulnerable artifact, and `"sha256:other-" + <random>` for a replacement.

   **Vulnerability rows**, one per attestation, using an attestation insert copied from `:56`:

   ```sql
   INSERT INTO artifact_vulnerabilities (org_id, artifact_sha256, attestation_id, cve_id, severity, source)
   VALUES ($1,$2,$3,$4,'CRITICAL','trivy')
   ```

   **Helpers**, each with a fixed base time `t0 := time.Now().UTC().Truncate(time.Second)`:
   - `snap(env uuid.UUID, at time.Time, rows ...saRow) uuid.UUID`, where `saRow{sha *string; digest string}`.
     - It inserts `environment_snapshots (id, environment_id, created_at) VALUES ($1,$2,$3)` with `at`.
     - For each row it inserts `snapshot_artifacts (id, snapshot_id, artifact_sha256, service_name, runtime_digest, started_at) VALUES ($1,$2,$3,'app',$4,$5)` with `started_at = at`.
     - Times are passed as parameters, never as SQL text.
   - `getImpact(cve)`: decode `affected_artifacts[].{artifact_sha256, environments[].{environment, since, snapshot_at}}` and `deployed_artifact_count`. Time fields go into `time.Time`. `environments` goes into a `json.RawMessage` as well, so that `[]` can be told apart from `null`.
   - `getCRA()`: `GET /api/v1/reports/cra-incidents?hours=1`. Decode `reportable[].{cve, environments}`, keeping a raw copy of `environments`.
   - Call `s.handleImpact` and `s.handleCRAIncidents` directly with `httptest`. The principal is `auth.WithPrincipal(ctx, &auth.Principal{OrgID: org, Role: auth.RoleAdmin, Kind: "session"})`, as at `impact_integration_test.go:68`.

   **Cases.** Times are `t0` minus hours; "other" is an unregistered replacement row.

   | # | Seed | Impact expects | CRA expects |
   |---|---|---|---|
   | 1 | `prod`: −2h {sha}, −1h {other} | artifact present; `environments` raw = `[]`; `deployed_artifact_count` = 0 | CVE present; `environments` raw = `[]` |
   | 2 | `prod`: −4h {null sha, digest of sha}, −3h {sha}, −2h {other}, −1h {sha} | exactly 1 env `prod`; `since` == t0−4h; `snapshot_at` == t0−1h | `["prod"]` |
   | 3 | `prod`: −2h {sha}, −1h {} (no rows) | as case 1 | as case 1 |
   | 4 | `a`: −2h {sha}, −1h {sha}; `b`: −2h {sha}, −1h {other} | exactly env `a`, with `snapshot_at` == t0−1h | `["a"]` |
   | 5 | `prod`: −1h {sha}, then `UPDATE environments SET archived = true WHERE id = $1` | as case 1 | as case 1 |
   | 6 | 2 vulnerability rows for the same sha and CVE (2 attestations); `prod`: −1h {sha} | `prod` listed **once** | `["prod"]` |
   | 7 | org A owns sha and its vulnerability, with no env; org B's env `other` runs sha in its latest snapshot | `environments` = `[]`, and `other` never appears | `other` never appears |
   | 8 | org B owns artifact sha (name `foreign`); org A has a vulnerability row on that sha; org A's env runs it | the artifact is absent (`affected_artifact_count` = 0) and `foreign` never appears | not asserted (the CRA report shows no artifact names) |

   **Red-run expectations on the old code:**
   - Case 1 fails: the stale env is listed.
   - Case 2 fails: duplicate env, and `since` is wrong.
   - Case 3 fails: the stale env is listed.
   - Case 4 fails: env `b` is listed.
   - Case 5 fails: the archived env is listed.
   - Case 6 fails on impact only, with a duplicate.
   - Case 8 fails: the foreign name is shown.
   - Case 7 passes.

   Record the failing lines in `## Evidence` as `1 red:`.

2. `pkg/api/impact.go`: add the constant and rewrite the impact query. → verify by `go build ./... && go vet ./pkg/api/`; then in the step-1 test, every impact assertion in cases 1-8 passes.
   Deps: 1
   Traps:
   - The org filter for environments lives only in the CTE (`e.org_id = $1`). The outer query must not add a second `environments` join without the org.
   - Move the tenant-scoping comment (`impact.go:133-137`) to the constant.

   Changes:
   - After `vexSuppressesArtifact` (ends at `impact.go:105`), add:

     ```go
     // latestSnapshotsSQL selects each live (non-archived) environment's newest
     // snapshot for the org in $1. "Running now" = present in this snapshot (#579).
     // The org filter is the tenant scope for environments: artifacts.sha256 is a
     // global key and there is no RLS backstop on this path.
     const latestSnapshotsSQL = `SELECT DISTINCT ON (es.environment_id) es.environment_id, es.id AS snapshot_id, es.created_at AS snapshot_at
      FROM environment_snapshots es
      JOIN environments e ON e.id = es.environment_id
      WHERE e.org_id = $1 AND NOT e.archived
      ORDER BY es.environment_id, es.created_at DESC NULLS LAST, es.id DESC`
     ```

   - Replace the query string at `:127-141` with:

     ```sql
     WITH latest AS (` + latestSnapshotsSQL + `)
     SELECT av.artifact_sha256, a.name, av.severity,
            e.name, e.type, sa.runtime_digest, l.snapshot_at,
            (SELECT min(sa2.started_at) FROM snapshot_artifacts sa2
               JOIN environment_snapshots es2 ON es2.id = sa2.snapshot_id
              WHERE es2.environment_id = l.environment_id
                AND sa2.runtime_digest = sa.runtime_digest) AS first_seen
     FROM artifact_vulnerabilities av
     JOIN artifacts a ON a.sha256 = av.artifact_sha256 AND a.org_id = av.org_id
     LEFT JOIN (latest l
                JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
                JOIN environments e ON e.id = l.environment_id)
            ON sa.artifact_sha256 = av.artifact_sha256
     WHERE av.org_id = $1 AND av.cve_id = $2
       AND NOT EXISTS (` + vexSuppressesArtifact + `)
     ORDER BY a.name, e.name NULLS LAST
     ```

     The arguments stay `orgID, cve`.
   - `env` struct (`:148`): add `SnapshotAt any \`json:"snapshot_at"\``.
   - `artifact` struct (`:154`): add the unexported `seen map[string]bool`, and set `seen: map[string]bool{}` where it is created (`:172`).
   - Scan (`:167`): `&sha, &name, &sev, &envName, &envType, &digest, &snapshotAt, &since`.
   - Append guard (`:176`): `if envName != nil && !a.seen[*envName] { a.seen[*envName] = true; a.Environments = append(..., env{..., Since: since, SnapshotAt: snapshotAt}) }`.

3. `pkg/api/cra_incidents.go`: apply the same join and use the shared VEX constant twice. → verify by the step-1 test (every CRA assertion passes) and `go test -p 1 ./pkg/api/ -run TestCRAIncidentReport -v`.
   Deps: 2
   Traps:
   - The args are `orgID, hours`. The CTE's `$1` is the org; `$2` stays hours. Do not renumber.
   - `vexSuppressesArtifact` assumes alias `av`.
   - Do not add an `artifacts` join: the CRA query has none.

   Changes:
   - Query string at `:60-75` becomes:

     ```sql
     WITH latest AS (` + latestSnapshotsSQL + `)
     SELECT av.cve_id, av.artifact_sha256, av.severity, av.created_at, e.name
     FROM artifact_vulnerabilities av
     LEFT JOIN (latest l
                JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
                JOIN environments e ON e.id = l.environment_id)
            ON sa.artifact_sha256 = av.artifact_sha256
     WHERE av.org_id = $1
       AND av.created_at > now() - make_interval(hours => $2)
       AND NOT EXISTS (` + vexSuppressesArtifact + `)
     ORDER BY av.cve_id
     ```

   - The suppressed-count query at `:138-148` keeps its `SELECT ... WHERE` and replaces the inline body with `AND EXISTS (` + vexSuppressesArtifact + `)`.
   - The aggregation code is unchanged.

4. `pkg/db/migrations/0035_environment_snapshots_latest_idx.sql` (new):

   ```sql
   -- Latest-snapshot lookups (#579) order by (environment_id, created_at DESC NULLS LAST, id DESC).
   CREATE INDEX IF NOT EXISTS idx_environment_snapshots_latest
       ON environment_snapshots (environment_id, created_at DESC NULLS LAST, id DESC);
   ```

   → verify by `go test -p 1 ./pkg/db/` passing, and by this query against the test database after `db.Migrate`, which must print the definition with `DESC NULLS LAST`:

   ```bash
   psql "$FIDES_TEST_DB_DSN" -tAc "SELECT pg_get_indexdef('idx_environment_snapshots_latest'::regclass)"
   ```

   Deps: none
   Traps:
   - Do not edit `schema.sql` or `0001_init.sql`.
   - No RLS or grant change: it is an index.
   - If `main` has taken 0035 by rebase time, renumber and record a Deviation.

5. `pkg/api/swagger.go:59-75` and `docs/UPGRADING.md`. → verify by `go test ./pkg/api/ -run 'TestEveryRouteIsDocumented|TestEveryDocumentedPathIsRegistered|Swagger'` and `bash scripts/check-docs-web-parity.sh` passing. Also read both texts by eye: the tests check neither the field descriptions nor `UPGRADING.md`, which has no `web/` twin.
   Deps: none
   Traps: swagger paths are relative to `/api/v1`. Do not add or rename paths.

   Changes:
   - `/impact` summary: `Artifacts affected by a CVE and the environments running them now (latest snapshot; archived excluded; VEX not_affected suppressed)`.
   - Replace the `200` response's `"description": "Success"` with a sentence naming the per-environment fields: `environment`, `type`, `runtime_digest`, `since` (first seen in this environment), and `snapshot_at` (the environment's latest report).
   - `docs/UPGRADING.md`: add a new top entry in the existing heading style. Impact (`fides impact`, `GET /api/v1/impact`) and the CRA incident report now list only environments whose latest snapshot contains the artifact, and archived environments are excluded. Results may shrink, and that is the fix. `since` is the first sighting in that environment; `snapshot_at` is new.

6. Run every gate and record the evidence. → verify by the Tests section: every command passes.
   Deps: 1-5
   Traps: always use `-p 1`. Remove the Postgres container afterwards.

## Post-merge

1. After the CI deploy to sarc-aws, and **only with the owner's OK**: run `fides impact --cve <a CVE the owner names>` read-only and compare it with the pre-merge output. Expect fewer environments, each with `snapshot_at`.

## Tests

```bash
docker run -d --name fides-pg-test -e POSTGRES_PASSWORD=test -e POSTGRES_DB=fides -p 55432:5432 postgres:15-alpine
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=55432 user=postgres password=test dbname=fides sslmode=disable"
# red (step 1, before steps 2-3): cases 1-6 and 8 fail; 7 passes
go test -p 1 ./pkg/api/ -run TestIntegrationImpactRunningState -v
# existing tests, unchanged
go test -p 1 ./pkg/api/ -run 'TestCVEImpactIndexWithVEX|TestImpactPurlVEXSuppression|TestCRAIncidentReport' -v
# green (step 6)
go build ./... && go vet ./... && go test -p 1 ./...
go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v
gosec -severity medium -confidence high ./...
bash scripts/check-docs-web-parity.sh
docker rm -f fides-pg-test
```

## Rollback

- Revert the merge commit.
- The index is harmless to leave. If it must go: `DROP INDEX IF EXISTS idx_environment_snapshots_latest;`.
- No data is written or changed.

## Deviations

- Step 2 (after the Codex diff review r1, F2): the impact query reads `artifact_vulnerabilities` through `SELECT DISTINCT ON (artifact_sha256) ... ORDER BY artifact_sha256, created_at DESC NULLS LAST, id DESC`. Duplicate scans used to repeat the `first_seen` lookup for every row before Go dropped them. The artifact's `severity` is now its latest scan's; before, it came from an arbitrary row. The Go de-duplication stays as a guard.
- Step 4 (same finding): migration 0035 also creates `idx_snapshot_artifacts_runtime_digest` on `snapshot_artifacts (runtime_digest)`. `first_seen` matches on the runtime digest, which no existing index covers.
- Measured with `EXPLAIN (ANALYZE, BUFFERS)` on a fixture of 5 environments × 2,000 snapshots × 20 artifacts, with 5 duplicate scans:
  - 520.5 ms with the `first_seen` subplan running 25 times (before);
  - 157.7 ms with the index only;
  - 37.3 ms with the index and de-duplication, the subplan running 5 times.

## Evidence

- 1: pkg/api/impact_running_integration_test.go
- 1 red: `go test -p 1 ./pkg/api/ -run TestIntegrationImpactRunningState -v` (before steps 2-3) → FAIL: cases 1,2,3,4,5,6,8 fail (stale env listed; `[prod prod]`; `[a a b]`; archived listed; foreign name `foreign` shown); case 7 PASS
- 2: `go test -p 1 ./pkg/api/ -run TestIntegrationImpactRunningState -v` → PASS, all 8 subtests
- 2 red: `go test -p 1 ./pkg/api/ -run TestIntegrationImpactRunningState -v` (old impact query) → FAIL on impact assertions of cases 1-6 and 8
- 3: `go test -p 1 ./pkg/api/ -run 'TestIntegrationImpactRunningState|TestCRAIncidentReport|TestCVEImpactIndexWithVEX|TestImpactPurlVEXSuppression' -v` → PASS (existing three unchanged)
- 3 red: `go test -p 1 ./pkg/api/ -run TestIntegrationImpactRunningState -v` (old CRA query) → FAIL `cra environments = ["prod"], want []` (cases 1,3,5) and `["b","a"], want ["a"]` (case 4)
- 4: `go test -p 1 ./pkg/db/` → ok; `pg_get_indexdef('idx_environment_snapshots_latest'::regclass)` → `CREATE INDEX ... USING btree (environment_id, created_at DESC NULLS LAST, id DESC)`
- 4 red: `grep -rn "ON environment_snapshots" schema.sql pkg/db/migrations/` (before 0035) → no index on environment_snapshots
- 5: `go test ./pkg/api/ -run 'TestEveryRouteIsDocumented|TestEveryDocumentedPathIsRegistered|Swagger'` → PASS; `bash scripts/check-docs-web-parity.sh` → "docs/ and web/ document the same sections."
- 6: `go build ./... && go vet ./... && go test -p 1 ./...` → all ok; `gosec -exclude-dir=.devenv -severity medium -confidence high ./...` → Issues 0 (exit 1: local Go 1.27.4 export data v5 is unreadable by gosec's importer, identical on base ff278bf; see the next line for the passing run); `bash scripts/check-docs-web-parity.sh` → ok
- 6: `GOTOOLCHAIN=go1.26.0 go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` (the CI-pinned version and the go.mod toolchain) → rc=0, Files 165, Issues 0, no type errors
- 6: after the deviations: `go build ./... && go vet ./... && go test -p 1 ./...` → all ok; `go test -p 1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd'` → all 5 ok (api 91.4s); fresh-database `pg_indexes` shows both `idx_environment_snapshots_latest` and `idx_snapshot_artifacts_runtime_digest`
- 6: `go test -p 1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v` → all 5 packages ok (api 92.9s; Postgres 15 with fsync=off — the first run with fsync on hit the default 10m timeout in pkg/api while every test was still progressing)

## Review triage

- codex r1: 7 findings
- codex r1 F1 impact joins artifacts on the global sha only, so a mismatched-owner vulnerability row can show a foreign artifact name => fixed (spec amended: `a.org_id = av.org_id`; case 8)
- codex r1 F2 `since` keyed on artifact_sha256 misses unregistered sightings (null sha, same runtime_digest) => fixed (spec amended: first_seen matches `runtime_digest` in the environment; case 2 extended)
- codex r1 F3 fixtures insert an unregistered "other" sha as a FK, interpolate the interval, and archive without an id filter => fixed (null-sha replacement rows, parameterised times, `WHERE id = $1`)
- codex r1 F4 step 5 (add 0027 to three test setups) rests on a false premise: schema.sql:176 already has archived => fixed (step removed; existing tests run unchanged)
- codex r1 F5 timestamp and empty-list assertions too weak => fixed (exact `since`/`snapshot_at` values; raw `[]` and deployed count checked)
- codex r1 F6 index `created_at DESC` does not match the query's `DESC NULLS LAST` => fixed (spec and step 4 use NULLS LAST; checked with `pg_get_indexdef`)
- codex r1 F7 wrong line refs and SQL not self-contained in the plan => fixed (lines corrected; full SQL in steps 2-3)
- codex-diff r1: 2 findings
- codex-diff r1 F1 [blocker] the local gosec run exited 1 on SSA type errors, so it is not a passing scan => fixed (the cause is local Go 1.27.4 export data v5; the pinned gosec v2.28.0 under GOTOOLCHAIN=go1.26.0 passes with rc=0 and Issues 0; see Evidence step 6)
- codex-diff r1 F2 the first_seen lookup repeats per duplicate scan row and has no runtime_digest index => fixed (Deviations: DISTINCT ON per artifact + idx_snapshot_artifacts_runtime_digest; 520 ms → 37 ms)
