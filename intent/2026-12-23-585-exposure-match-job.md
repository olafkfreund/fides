---
status: approved
issue: 585
author: olafkfreund
---

# Intent: Know which vulnerable packages are running right now

## Problem

Fides holds the three inputs and does not join them.

- SBOM components per artifact (`sbom_components`,
  `pkg/db/migrations/0012_sbom_components.sql:5`).
- OSV advisories, a version matcher and the KEV list, all local
  (`pkg/db/migrations/0040_osv_advisories.sql`,
  `pkg/vulnfeed/purl.go:33`, `pkg/vulnfeed/match.go:110`,
  `pkg/db/migrations/0038_vuln_feeds.sql`).
- What each environment runs now (`latestSnapshotsSQL`,
  `pkg/api/impact.go:112`).

`vulnerability_findings` (migration 0041) is written only when a scan is
uploaded (`pkg/api/findings.go:110`). An advisory published after the build
is never matched, and nothing records when an exposure started or ended.

## Outcome

- A per-tenant job matches SBOM components against the local OSV data and
  writes findings with `source = 'osv'`.
- `exposure_state` holds one row per exposure episode: environment,
  service, vulnerability, package.
- Events fire only on changes: `exposure.opened`, `exposure.kev_listed`,
  `exposure.closed`.
- The job is off until an operator turns it on.

## Affected

- The server: one migration (0043), one background job, one new switch.
- Operators who turn it on: a new load on the database, and new event types
  at webhooks with no event filter and at the SIEM forwarders.
- Later issues that read this data: #588, #592, #593, #595.

## Constraints

- Tenant tables stay under RLS; one tenant's run never reads or writes
  another's rows.
- Several server replicas may run the job.
- No purl or package name is sent to any external lookup service. Matching
  is local.
- A `closed` event is a claim that the exposure is gone. It must not be
  made when Fides cannot tell.
- No new dependency. No API, CLI, MCP or portal surface (#588, #590).

## Out of scope

VEX semantics (#587), the API (#588), ledger attestations (#592), CRA
triage (#593), sinks (#595), matching at snapshot ingest.

## Open questions

None. Choices the issue leaves open are decided in the spec.
