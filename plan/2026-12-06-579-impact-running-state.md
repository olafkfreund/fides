---
status: draft
issue: 579
spec: spec/2026-12-06-579-impact-running-state.md
coders:
  6: claude   # independent: swagger + UPGRADING need only the approved field list, and pass their own check (drift test + parity) while steps 2-4 run
tiers:
  1: "standard — new integration test, no production code; the red run is its check"
  2: "heavy — rewrites a tenant-scoped query with no RLS backstop (artifacts.sha256 is global)"
  3: "heavy — same tenant-scoped join in the CRA report"
  4: "heavy — migration (index only, idempotent)"
  5: "light — adds one migration file name to three existing test setups"
  6: "light — swagger description and one UPGRADING note, two files"
reviewers:
  - codex        # plan review: agent-team default plan reviewer
  - codex-diff   # diff review: steps 1-5 are implemented by Claude, so a different provider reviews
files:
  - plan/2026-12-06-579-impact-running-state.md
  - pkg/api/impact.go
  - pkg/api/cra_incidents.go
  - pkg/db/migrations/0035_environment_snapshots_latest_idx.sql
  - pkg/api/impact_running_integration_test.go
  - pkg/api/impact_integration_test.go         # setup only: add 0027 to the migration list (step 5)
  - pkg/api/cra_incidents_integration_test.go  # setup only: add 0027 to the migration list (step 5)
  - pkg/api/swagger.go
  - docs/UPGRADING.md
dependencies: []
---

# Plan: impact and CRA reports show only what is running now

## Approved decisions (from the spec)

- **Running now** in environment E means the artifact has a `snapshot_artifacts` row in E's **latest** snapshot, which is the newest `environment_snapshots` row for E by `created_at DESC NULLS LAST, id DESC`, and `E.archived = false`, and `E.org_id` is the caller's org.
- The latest snapshot is chosen **before** artifact rows are joined, so an empty latest snapshot clears E.
- One shared constant, `latestSnapshotsSQL`, takes the org as `$1`. The name is fixed because #585 reuses it.
- `/impact` per environment:
  - `environment`, `type` and `runtime_digest` are unchanged;
  - `since` becomes the **earliest** `started_at` of this digest in E, across all of E's snapshots;
  - `snapshot_at` is **new**: E's latest snapshot time.
- Each environment appears once per artifact; de-duplication happens in Go. An artifact with no running environment keeps `environments: []`. `deployed_artifact_count` keeps its meaning.
- The CRA incident report gets the same join. Its response shape is unchanged. Both inline VEX subqueries become `vexSuppressesArtifact`; the text is identical, so there is no semantic change.
- Index migration `0035_environment_snapshots_latest_idx.sql` on `(environment_id, created_at DESC, id DESC)`.
- Out of scope:
  - `stopped_at` stays unused: it is neither written nor dropped;
  - no staleness cut-off;
  - VEX semantics (#587);
  - CRA case impact links (`cra_cases.go:318`), which do not read snapshots.

**One correction to the spec, for the owner's sign-off.** The spec says existing impact and CRA tests "pass unchanged". Three of them build their schema from `schema.sql` plus a hand-picked migration list, `0012` and `0018`:
- `TestCVEImpactIndexWithVEX` (`pkg/api/impact_integration_test.go:40`);
- `TestImpactPurlVEXSuppression` (`:139`);
- `TestCRAIncidentReport` (`pkg/api/cra_incidents_integration_test.go:39`).

That list lacks `0027_environment_archived.sql`, so the new `e.archived` filter fails with `column e.archived does not exist` on a fresh database. Step 5 adds `0027` to those three lists. **Their assertions stay unchanged.**

## Steps

1. `pkg/api/impact_running_integration_test.go` (new): write `TestIntegrationImpactRunningState`, then run it against the unchanged code to record the red result. → verify by the red command under Tests. At least cases 1, 3, 5 and 6 fail; case 7 passes.
   Deps: none
   Traps:
   - The name must contain `Integration`, or CI (`-run 'Integration|EndToEnd'`) skips it.
   - Skip when `FIDES_TEST_DB_DSN` is unset.
   - Build the schema with `db.Migrate(context.Background(), pool)`, as `pkg/api/cra_cases_integration_test.go:59` does, so every migration including 0027 is present. Do not use the `schema.sql` plus list pattern.
   - `artifacts.sha256` is a global primary key (`VARCHAR(64)`), so each subtest uses its own random sha. Use `strings.ReplaceAll(uuid.NewString(), "-", "")` (32 hex characters).
   - `snapshot_artifacts.started_at` has **no default**, so always insert it explicitly.

   Design:
   - One `t.Run` per case. Each case creates its own org, flow, trail and artifact, with the inserts copied from `impact_integration_test.go:52-56`, and registers `t.Cleanup(DELETE FROM organizations WHERE id=$1)`.
   - Vulnerability rows are inserted directly:
     ```sql
     INSERT INTO artifact_vulnerabilities (org_id, artifact_sha256, attestation_id, cve_id, severity, source)
     VALUES ($1,$2,$3,$4,'CRITICAL','trivy')
     ```
     Each row needs its own attestation row, because of the `UNIQUE (artifact_sha256, cve_id, attestation_id)` constraint.
   - Snapshot helper: `snap(env uuid.UUID, ago string, shas ...string) uuid.UUID`.
     - It inserts `environment_snapshots (id, environment_id, created_at)` with `created_at = now() - $ago::interval`.
     - For each sha it inserts `snapshot_artifacts (id, snapshot_id, artifact_sha256, service_name, runtime_digest, started_at)` with `started_at` = the same timestamp.
     - Older snapshots use larger intervals, such as `'3 hours'`, `'2 hours'`, `'1 hour'`.
   - Call both handlers directly with `httptest`, as the existing tests do. The principal context is `auth.WithPrincipal(ctx, &auth.Principal{OrgID: org, Role: auth.RoleAdmin, Kind: "session"})`.
     - `s.handleImpact` on `/api/v1/impact?cve=<cve>` → `affected_artifacts[].environments[].{environment,since,snapshot_at}`.
     - `s.handleCRAIncidents` on `/api/v1/reports/cra-incidents?hours=1` → `reportable[].environments` (a `[]string`).

   | # | Case | Seed | Impact expects | CRA expects |
   |---|---|---|---|---|
   | 1 | present → absent | env `prod`: snap 2h with the sha, snap 1h with another sha | sha listed, `environments` = [] | `environments` = [] |
   | 2 | present → absent → present | snaps at 3h (sha), 2h (other), 1h (sha) | exactly 1 env; `since` equals the 3h timestamp (compare in UTC to the second) | [`prod`] |
   | 3 | empty latest | snap 2h (sha), then snap 1h with no artifacts | [] | [] |
   | 4 | two envs | `a`: 2h (sha), 1h (sha); `b`: 2h (sha), 1h (other) | only `a` | [`a`] |
   | 5 | archived | snap 1h (sha); `UPDATE environments SET archived = true` | [] | [] |
   | 6 | duplicate scans | 2 vuln rows for the same sha and CVE, 2 attestations; snap 1h (sha) | env listed **once** | [`prod`] |
   | 7 | foreign tenant | org B's env `other` runs the same sha in its latest snapshot; org A has no environment | `other` never appears | `other` never appears |

   - Cases 1, 3, 4 and 7 also assert that `snapshot_at` is present on every listed environment (case 2 and case 4's env `a`).
   - Red run expectation on the old code:
     - 1 and 3 fail, because the old snapshot still matches;
     - 5 fails, because archived is ignored;
     - 6 fails on impact, because the environment is listed twice;
     - 2 and 4 also fail (duplicates, dropped env B);
     - 7 passes.

2. `pkg/api/impact.go`: add the constant and rewrite the impact query. → verify by `go build ./... && go vet ./pkg/api/`, then the step-1 test: all impact assertions pass.
   Deps: 1
   Traps:
   - The org filter now lives in the CTE (`e.org_id = $1`). The outer query must **not** add a second `environments` join without the org.
   - Keep the comment that explains why tenant scoping matters (`impact.go:133-137`), moved to the CTE constant.
   - `sa.started_at` is no longer selected.

   Changes:
   - After `vexSuppressesArtifact` (`impact.go:107`), add `latestSnapshotsSQL` exactly as in the spec.
   - Replace the query at `:126-141` with the spec's query. The select list is `av.artifact_sha256, a.name, av.severity, e.name, e.type, sa.runtime_digest, l.snapshot_at, first_seen`.
   - The `env` struct (`:148`) gets `SnapshotAt any \`json:"snapshot_at"\``. `Since` is now filled from `first_seen`.
   - The `artifact` struct (`:154`) gets an unexported `seen map[string]bool`, initialised where the struct is created (`:172`).
   - In the loop (`:175`), append only when `envName != nil && !a.seen[*envName]`, then mark it as seen.
   - Scan adds one variable, `snapshotAt any`.

3. `pkg/api/cra_incidents.go:59-75` and `:141-148`: apply the same join, and use the shared VEX constant in both queries. → verify by the step-1 test: all CRA assertions pass, and `go test ./pkg/api/ -run TestCRAIncidentReport` passes after step 5.
   Deps: 2
   Traps:
   - `$2` is `hours`, so the CTE's `$1` is still the org. Do not renumber.
   - `vexSuppressesArtifact` assumes the alias `av`, and both queries use `av`.

   Changes:
   - Prefix the first query with `WITH latest AS (` + latestSnapshotsSQL + `)`.
   - Replace the three `LEFT JOIN`s (`:61-63`) with:
     ```sql
     LEFT JOIN (latest l JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id JOIN environments e ON e.id = l.environment_id) ON sa.artifact_sha256 = av.artifact_sha256
     ```
   - Replace the inline `NOT EXISTS (...)` body with `NOT EXISTS (` + vexSuppressesArtifact + `)`, and the inline `EXISTS (...)` body at `:141-148` with `EXISTS (` + vexSuppressesArtifact + `)`.
   - The aggregation code is unchanged.

4. `pkg/db/migrations/0035_environment_snapshots_latest_idx.sql` (new): add the index from the spec. → verify by `go test -p 1 ./pkg/db/` (migration tests) and `ls pkg/db/migrations | tail -2` shows 0034 then 0035.
   Deps: none (it runs before step 7's gates)
   Traps:
   - Use `CREATE INDEX IF NOT EXISTS`.
   - Do not edit `schema.sql` or `0001_init.sql`.
   - No RLS or grant change: it is an index, not a table.
   - If `main` has taken 0035 by the time this branch is rebased, renumber to the next free number and record a Deviation.

5. Existing test setups: `pkg/api/impact_integration_test.go:40`, `:139` and `pkg/api/cra_incidents_integration_test.go:39`. Add `"0027_environment_archived.sql"` to each migration list. → verify by
   ```bash
   go test -p 1 ./pkg/api/ -run 'TestCVEImpactIndexWithVEX|TestImpactPurlVEXSuppression|TestCRAIncidentReport' -v
   ```
   all three pass, with no assertion changed (`git diff` on these files shows only the list lines).
   Deps: 2
   Traps:
   - 0027 is a single `ADD COLUMN IF NOT EXISTS`, so it is safe on top of `schema.sql`.
   - These tests have no `Integration` in their names, so CI does not run them; only the local `go test -p 1 ./...` with the DSN does.

6. `pkg/api/swagger.go:59-75` and `docs/UPGRADING.md`. → verify by `go test ./pkg/api/ -run 'TestEveryRouteIsDocumented|TestEveryDocumentedPathIsRegistered|Swagger'` and `bash scripts/check-docs-web-parity.sh`.
   Deps: none
   Traps:
   - Swagger paths are relative to `/api/v1`. Do not add or rename paths.
   - `docs/UPGRADING.md` has no `web/` copy, so parity does not apply to it. Still run the parity script.

   Changes:
   - `/impact` summary: `Artifacts affected by a CVE and the environments running them now (latest snapshot; archived excluded; VEX not_affected suppressed)`.
   - Replace the `200` response's bare `"description": "Success"` with a description that names the per-environment fields: `environment`, `type`, `runtime_digest`, `since` (first seen in this environment) and `snapshot_at` (the environment's latest report). Do not add a full schema object.
   - `docs/UPGRADING.md`: add a new entry at the top for this release. It says that impact (`fides impact`, `GET /api/v1/impact`) and the CRA incident report now list only environments whose latest snapshot contains the artifact; archived environments are excluded; results may shrink, and that is the fix; `since` is now the first sighting in that environment; and `snapshot_at` is new. Copy the heading style of the existing top entry.

7. Run every gate and record the evidence. → verify by the Tests section: every command passes.
   Deps: 1-6
   Traps: always use `-p 1`. Remove the Postgres container afterwards.

## Post-merge

1. After the CI deploy to sarc-aws, and **only with the owner's OK**: run `fides impact --cve <a CVE the owner names>` read-only, and compare the result with the pre-merge output. Expect fewer environments, each with `snapshot_at`.

## Tests

```bash
docker run -d --name fides-pg-test -e POSTGRES_PASSWORD=test -e POSTGRES_DB=fides -p 55432:5432 postgres:15-alpine
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=55432 user=postgres password=test dbname=fides sslmode=disable"
# red (step 1, before steps 2-3): expect FAIL on cases 1,3,5,6 (and 2,4); 7 passes
go test -p 1 ./pkg/api/ -run TestIntegrationImpactRunningState -v
# green (step 7)
go build ./... && go vet ./... && go test -p 1 ./...
go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v
gosec -severity medium -confidence high ./...
bash scripts/check-docs-web-parity.sh
docker rm -f fides-pg-test
```

## Rollback

- Revert the merge commit. Handlers return to the old query.
- The index migration is harmless to leave. If it must go: `DROP INDEX IF EXISTS idx_environment_snapshots_latest;`.
- No data was written or changed.

## Deviations

None yet.

## Evidence

None yet.

## Review triage

None yet.
