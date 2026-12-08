---
status: approved
issue: 579
author: olafkfreund
---

# Intent: impact and CRA reports show only what is running now

## Problem

`fides impact --cve` (`GET /api/v1/impact`) and the CRA incident report (`GET /api/v1/reports/cra-incidents`) list the environments where a vulnerable artifact is running. Both reports are wrong in three ways:

- **Past snapshots count as running.** Every environment snapshot inserts new `snapshot_artifacts` rows (`pkg/api/ingest_handlers.go:530,556,575`), and nothing ever writes `stopped_at`. Both reports filter `sa.stopped_at IS NULL` (`pkg/api/impact.go:131`, `pkg/api/cra_incidents.go:62`), so this matches every snapshot the environment has ever reported. An artifact that ran once reads as running there forever, after it was replaced or removed.
- **Archived environments count.** A decommissioned environment (migration 0027) still shows as running.
- **Duplicates.** The same environment appears once per historical snapshot. Nothing removes the repeats.

This matters because these answers feed decisions with consequences:

- A CRA early-warning assessment ("is the exploited CVE in our running product?").
- A ServiceNow incident.
- The upcoming Exposure work (#580), which builds on the same join.

Over-reporting trains people to distrust the answer. It also hides the one fact that matters during an incident: whether the fix has actually replaced the vulnerable digest.

The existing tests insert one snapshot per environment, so they cannot see the problem (`pkg/api/impact_integration_test.go:59-69`). Other readers already use the latest snapshot correctly, for example environment inventory (`pkg/api/environment_handlers.go:241`) and logical environments (`pkg/api/logical_env.go`).

## Proposed outcome

- **Running now** means two things: the artifact is in the environment's **latest** snapshot, and the environment is not archived. Both reports agree on this.
- An environment whose latest snapshot no longer contains the artifact disappears from the result. An empty latest snapshot clears the environment.
- Each environment appears at most once per artifact.
- A vulnerable artifact that is not running anywhere still appears, with an empty environment list, so "vulnerable but not deployed" stays visible.
- Each environment shows when its latest snapshot was taken, so a stale reporter is visible rather than silently trusted.
- The three copies of the VEX suppression SQL become one. Suppression semantics stay unchanged in this task; they change in Exposure Stage 3.

## Affected users and systems

- Users of `fides impact`, the CRA incidents report, and the CRA case "impact" link (`pkg/api/cra_cases.go:316`).
- The MCP and portal callers of those endpoints.
- Files: `pkg/api/impact.go`, `pkg/api/cra_incidents.go`, their integration tests, and possibly one index migration.
- The live instance on sarc-aws: after deploy, results become smaller and correct.

## Constraints

- No change to the snapshot write path, the stored data, or the API field names. Adding a field is allowed.
- Tenant scoping stays at least as strict: the org filter on environments, with no RLS backstop.
- VEX behaviour is unchanged.
- The query must stay fast on large snapshot histories. An index on `environment_snapshots(environment_id, created_at DESC, id DESC)` may be needed.
- Usual gates: build, vet, `go test -p 1 ./...`, Postgres integration, gosec, docs parity.
- No sarc-aws access without the owner's OK.

## Open questions

1. Should `stopped_at` be left unused, or dropped later? Lean: leave it. Dropping a column is a separate, breaking change, and Exposure Stage 3 may derive first-seen and last-seen differently.
2. Should a stale latest snapshot (for example, older than N days) still count as running? Lean: yes, but show `snapshot_at` so the reader judges it. A staleness cut-off is a policy decision for Exposure.
