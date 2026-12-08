---
status: approved
issue: 579
intent: intent/2026-12-06-579-impact-running-state.md
---

# Spec: impact and CRA reports show only what is running now

## Design

### Definition

An artifact is **running now** in environment E when both are true:

- it has a `snapshot_artifacts` row in E's **latest** snapshot, meaning the newest `environment_snapshots` row for E ordered by `created_at DESC NULLS LAST, id DESC`;
- `E.archived = false` and `E.org_id` is the caller's org.

This is the ordering environment inventory already uses (`pkg/api/environment_handlers.go:240-245`), so all readers agree. `stopped_at` is not read anywhere after this change.

### One shared SQL constant (`pkg/api/impact.go`)

Add the constant next to `vexSuppressesArtifact`, with the org in `$1`. Exposure Stage 2 (#585) reuses it, so the name is fixed:

```go
// latestSnapshotsSQL selects each live (non-archived) environment's newest
// snapshot for the org in $1. "Running now" = present in this snapshot (#579).
const latestSnapshotsSQL = `SELECT DISTINCT ON (es.environment_id) es.environment_id, es.id AS snapshot_id, es.created_at AS snapshot_at
	FROM environment_snapshots es
	JOIN environments e ON e.id = es.environment_id
	WHERE e.org_id = $1 AND NOT e.archived
	ORDER BY es.environment_id, es.created_at DESC NULLS LAST, es.id DESC`
```

The latest snapshot is chosen **before** any artifact rows are joined. A latest snapshot with zero artifacts therefore clears the environment. The archived filter sits inside the CTE, so an archived environment's history cannot leak through an older snapshot.

### Impact (`GET /api/v1/impact`, `pkg/api/impact.go:126-141`)

Replace the three `LEFT JOIN`s on `snapshot_artifacts`, `environment_snapshots` and `environments` with:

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

Response, per environment:

| Field | Before | After |
|---|---|---|
| `environment`, `type`, `runtime_digest` | unchanged | unchanged |
| `since` | `started_at` of an arbitrary matching row | **earliest** `started_at` of this runtime digest in this environment, across all its snapshots, including rows recorded before the artifact was registered (shadow or allowlisted rows store `artifact_sha256 = NULL` but keep `runtime_digest`, `pkg/api/ingest_handlers.go:520,546`) |
| `snapshot_at` | — | **new**: when the environment last reported |

- **De-duplicate in Go.** `artifact_vulnerabilities` can hold several rows for one (artifact, CVE), one per scan attestation, and each joins again. A per-artifact set keyed on environment name keeps the first row only.
- An artifact with no running environment keeps `environments: []`.
- `deployed_artifact_count` keeps its meaning: artifacts with at least one running environment.
- **Artifact ownership.** The `artifacts` join adds `a.org_id = av.org_id`, as CRA case links already do (`pkg/api/cra_cases.go:321`). `artifacts.sha256` is a global key, so without it a vulnerability row could show another org's artifact name. For a correctly owned row, nothing changes.
- `since` keeps its name and its "first seen" meaning. Re-deploying the same digest after a gap reports the original first sighting. That is acceptable: Exposure Stage 3 defines episodes properly.

### CRA incident report (`GET /api/v1/reports/cra-incidents`, `pkg/api/cra_incidents.go:59-75`)

- Apply the same `WITH latest AS (...)` and `LEFT JOIN (latest l JOIN snapshot_artifacts sa ... JOIN environments e ...)` change. `$1` is already the org.
- Replace both inline VEX subqueries (lines 67-74 and 141-148) with `vexSuppressesArtifact`. Both already use the alias `av` and the text is identical, so **semantics do not change**.
- The aggregation code is unchanged. It already de-duplicates environments with a set.
- The response shape is unchanged.

### Index (`pkg/db/migrations/0035_environment_snapshots_latest_idx.sql`)

`environment_snapshots` has no index on `environment_id` today. Add:

```sql
-- Latest-snapshot lookups (#579) order by (environment_id, created_at DESC NULLS LAST, id DESC).
CREATE INDEX IF NOT EXISTS idx_environment_snapshots_latest
    ON environment_snapshots (environment_id, created_at DESC NULLS LAST, id DESC);
```

It is idempotent, needs no RLS or grant change (it is an index on an existing table), and `schema.sql`/`0001` are not edited. The number is 0035 if still free when implementation starts.

### Swagger and docs

- `pkg/api/swagger.go`: describe the `/impact` response, including `since` (first seen) and `snapshot_at`. The summary changes "running environments" to "environments running it now (latest snapshot)".
- `docs/UPGRADING.md` (there is no `web/` copy): a short note. Impact and CRA reports now list only environments whose latest snapshot contains the artifact; archived environments are excluded. Results may shrink, and that is the fix.

### Out of scope

- Writing or dropping `stopped_at` (open question 1: leave it).
- A staleness cut-off (open question 2: count it, show `snapshot_at`).
- VEX semantics (#587).
- CRA case impact links (`pkg/api/cra_cases.go:318`). They link every vulnerable artifact by CVE without reading snapshots, so this bug does not affect them.

## Alternatives rejected

- **Write `stopped_at` on snapshot ingest**, closing the previous snapshot's rows. This changes the write path, which the intent excludes. It also needs a backfill over every historical snapshot, and a missed close silently re-creates the bug. Reading the latest snapshot needs no new state.
- **Pick the latest snapshot that contains the artifact** (`MAX(created_at)` per environment over matching rows). It is wrong: an artifact removed in a later snapshot would still count as running. The snapshot must be chosen before filtering on the artifact.
- **A SQL view for "running now".** A view needs a migration per change, and it cannot take the org parameter. A Go constant used as a CTE is reused the same way and stays in code review.
- **`DISTINCT` in SQL instead of de-duplicating in Go.** `since` and `snapshot_at` differ in no way per environment, but severity rows do, and the impact handler already groups in Go. A set there is one line.

## Risks

- **Results shrink on sarc-aws** after deploy. That is the fix, but someone comparing before and after may read it as data loss. The UPGRADING note says so.
- **Query cost.** The `DISTINCT ON` scans the org's snapshots. The new index makes it an index scan per environment. The `first_seen` subquery runs once per joined row and uses `idx_snapshot_artifacts_sha256`.
- **Tenant scoping.** The org filter moves from the `environments` join into the CTE. Test case 7 checks that another org's environment running the same digest is never listed.
- **Clock skew.** If a reporter's clock goes backwards, `created_at` order may not be report order. `created_at` comes from the server clock at ingest (`time.Now()`, `pkg/api/ingest_handlers.go:470`), not from the reporter, so this only follows the Fides server time.

## Verification

New file `pkg/api/impact_running_integration_test.go`, test `TestIntegrationImpactRunningState` (the name contains `Integration`, so CI runs it). Snapshots are seeded with explicit, increasing `created_at` values. Each case is checked through both `GET /api/v1/impact` and `GET /api/v1/reports/cra-incidents`:

| # | Case | Expected |
|---|---|---|
| 1 | present, then absent | no environments |
| 2 | unregistered sighting (null sha, same runtime digest), then present, absent, present | 1 environment; `since` = the unregistered sighting's `started_at`; `snapshot_at` = the latest snapshot's time |
| 3 | latest snapshot is empty | no environments |
| 4 | env A still runs it, env B dropped it | only A |
| 5 | latest snapshot has it, environment archived | no environments |
| 6 | two `artifact_vulnerabilities` rows for one artifact and CVE | environment listed once |
| 7 | another org's environment runs the same digest | never listed |
| 8 | a vulnerability row whose artifact is owned by another org | not listed by impact (no foreign artifact name) |

- **Red first:** run the test against the unchanged code. Cases 1, 3, 5 and 6 must fail. Record the output as the plan's red evidence.
- Existing impact and CRA tests pass unchanged.
- Gates: `go build ./...`, `go vet ./...`, `go test -p 1 ./...`, the Postgres integration run, gosec, `scripts/check-docs-web-parity.sh` and the OpenAPI drift tests.
- After merge and deploy, with the owner's OK only: compare `fides impact --cve <a known CVE>` on sarc-aws before and after, read-only.
