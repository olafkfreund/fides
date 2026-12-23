---
status: approved
issue: 585
intent: intent/2026-12-23-585-exposure-match-job.md
---

# Spec: Per-org exposure match job

## Design

### Decisions

- **D1 Switch.** The job starts only when `FIDES_EXPOSURE_MATCH_ENABLED=true`
  (new, default off) **and** the feed runner is on (`vulnfeed.FromEnv` ok,
  `cmd/server/main.go:268`). The issue gates on the feeds alone. An operator
  who turned on KEV/EPSS import (#583) did not ask for tenant matching and new
  events, so it needs its own switch. `FIDES_EXPOSURE_MATCH_INTERVAL`
  defaults to `1h`; an unparsable or non-positive value logs and uses `1h`.
  The job does not depend on `FIDES_EVENTS_ENABLED`: events queue in the
  outbox either way.
- **D2 Migration `0043_exposure_state.sql`.** `exposure_state` and its two
  indexes as written in the issue. `vuln_match_orgs` copies the
  `cra_reminder_orgs` pattern (`0033_cra_reminders.sql:11-63`): forced RLS,
  unscoped read of UUIDs, scoped insert, register trigger, backfill.
  Difference from the issue: the trigger and backfill cover
  `sbom_components` **and** `vulnerability_findings`. An org with only
  scanner findings (Grype, Trivy) would otherwise never be visited and would
  look unexposed. `exposure_state` joins the three `schema-rls.sql` copies.
  Grants: SELECT, INSERT, UPDATE.
- **D3 Runner.** Same shape as `RunCRAReminders`
  (`pkg/api/cra_reminders.go:20-66`): list orgs under an empty scope, then one
  `db.WithOrgScope` transaction per org; errors are joined, one failing org
  does not stop the others. It runs once at start, then on the ticker.
- **D4 Replicas.** First statement of the tenant transaction:
  `pg_try_advisory_xact_lock(hashtext('fides-exposure-' || org))`. Not
  obtained means return nil.
- **D5 Feed findings.**
  - Load the distinct components first (lib/pq cannot query while rows are
    open), then look up advisories once per (ecosystem, name).
  - Join `osv_advisories` on **id and ecosystem**. The primary key is
    `(id, ecosystem)`; the issue's query joins on id only.
  - Merge all `osv_affected` rows of one advisory before one
    `vulnfeed.Match` call, so one upsert cannot overwrite another's fix.
  - Upsert with the #582 key; `installed_version` is the SBOM version;
    `fixed_version` is clamped with `clampBytes`; `attestation_id` stays
    NULL.
  - Withdraw, then resolve. Both touch only rows with `source = 'osv' AND
    attestation_id IS NULL`, so a scan attestation whose type is named `osv`
    is never resolved by the job. Withdrawn means every ecosystem row of
    that advisory id is withdrawn.
  - Count components that `Coordinates` rejects and log the count with the
    org UUID. Never log a purl or a package name.
- **D6 Current exposure.** One row per (environment, service, vuln_id,
  package_name), from all open package findings (`package_purl <> ''`) on
  artifacts in the latest snapshot. Several digests or sources collapse:
  `artifact_sha256` is the latest started one, `kev` is true if any is.
- **D7 Do not close what cannot be judged.** An open episode that is not in
  the current set stays open, untouched and silent, while the latest snapshot
  of its environment runs an artifact under that service that is
  **unevaluated**: no digest, or no `sbom_components` row with a purl and no
  `vulnerability_findings` row for this org. It closes when the service is
  gone, or everything it runs has been evaluated. Without this, a rebuild
  whose SBOM is not uploaded yet would report "closed" and restart the SLA
  clock.
- **D8 Transitions.** New: insert, `exposure.opened`, plus
  `exposure.kev_listed` when `kev`. Still open: update digest and snapshot;
  `kev` false to true fires `exposure.kev_listed` once; `kev` is never set
  back to false. Gone (and D7 does not hold): set `closed_at`,
  `exposure.closed`. State and events commit in one transaction.
- **D9 Payload.** `events.Exposure` exactly as in the issue. `tier` is
  `production`, `staging`, `dev` or `""` when unset.
- **D10 VEX seam.** One function, `exposureVEXFilter()`, supplies an extra
  predicate for the current-set query. With #587's `vexSuppressesFinding` on
  the branch it returns `AND NOT EXISTS (...)` with no switch: this job is
  new, and that predicate only suppresses through the winning statement.
  Without it, it returns `""` with a `// #587:` comment.
- **D11 No external traffic.** Matching reads only local tables. The payload
  carries the package name, as the issue designs it, to sinks that the
  tenant or operator configured. Those are not lookup services.

### Docs

`docs/setup.md` and `web/setup.md` (two variables), `docs/features.md` and
`web/features.md` (the three events), `docs/UPGRADING.md` top section,
`.claude/skills/fides/reference/configuration.md`.

## Alternatives rejected

- **Match at snapshot ingest.** Adds latency and a second writer. The issue
  keeps the ticker only.
- **Key episodes on the digest.** Every rebuild would reset the SLA clock.
- **Merge GHSA and CVE into one canonical id.** A CVE assigned later would
  close and reopen the episode. #588 can group by alias when it reads.
- **A silent baseline on first run.** More state and a second code path; the
  switch is opt-in and UPGRADING describes the burst.
- **Gate on the feeds switch alone** (issue text). See D1.

## Risks

- **R1 Two rows for one vulnerability.** A scanner reports the CVE and OSV
  reports the GHSA: two episodes and two events. Accepted; #588 groups.
- **R2 Coverage.** PyPI, Maven, RubyGems, NuGet and Packagist ranges are not
  evaluated (#584). An advisory edit that turns an affected match into
  unsupported resolves the finding and can close the episode.
- **R3 First run burst.** Every current exposure emits `opened`. Webhooks
  with no event filter and SIEM forwarders receive them.
- **R4 Empty snapshot.** A reporter that sends an empty snapshot closes that
  environment's episodes, the same "running now" rule as #579.
- **R5 Held episodes.** A service whose new artifact never gets an SBOM or
  findings stays open. This errs toward reporting.
- **R6 Scanner-only rebuild.** A new digest with an SBOM but not yet scanned
  can close a scanner-only episode (for example a `deb` package) and reopen
  it when the scan arrives.
- **R7 One transaction per org.** A very large tenant holds one long
  transaction. Marked with a `shortcut:` comment.

## Verification

Integration tests on Postgres for every transition, tenant isolation under a
non-superuser RLS role, the advisory lock, and the D5 and D7 guards
(`plan/`, Tests). `TestEveryOrgScopedTableHasAnRLSPolicyIntegration` passes.
