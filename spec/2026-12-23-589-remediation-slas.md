---
status: approved
issue: 589
intent: intent/2026-12-23-589-remediation-slas.md
---

# Spec: Remediation SLAs on exposure episodes

## Design

A settings table (migration 0048), two routes for it, and an `sla` object that
`exposureSQL` (`pkg/api/exposure.go:123`) computes for each exposure entry.
Nothing derived is stored.

### Decisions

- **D1. No feature switch.** The feature is off until an org has a settings
  row. The only change for others is `"sla": null` on each exposure entry, so
  there is no `docs/UPGRADING.md` entry.
- **D2. Table `remediation_slas`,** one row per org: `critical_days`,
  `high_days`, `medium_days`, `low_days` (nullable), `updated_at`,
  `updated_by`. Each day count is `CHECK (… BETWEEN 1 AND 3650)`. The upper
  bound goes beyond the issue (`> 0`): a huge value would overflow the date
  and turn the whole exposure list into a 500.
- **D3. Isolation.** The table joins `tenant_tables` in the three
  `schema-rls.sql` copies, and every query also filters `org_id`. `fides_app`
  gets `SELECT, INSERT, UPDATE`.
- **D4. Routes.** `GET /api/v1/exposure/slas`: any role, four keys, all `null`
  with no row. `PUT`: admin only through `withMutationRole(auth.RoleAdmin, …)`,
  the route convention, not `requireAdmin`, whose 403 text speaks of service
  accounts. `PUT` replaces all four: each key must be present, `null` clears
  it, an integer from 1 to 3650 sets it; anything else, including an unknown
  key or `0`, is a 400 and changes nothing. A partial or misspelt body must
  not silently clear SLAs (goes beyond the issue). `updated_by` is
  `principalLabel(p)` (`pkg/api/reserved_types.go:55`).
- **D5. Read-only keys** get 403 on the two new routes: they are not MCP
  destinations (`readOnlyServiceRoute`, `pkg/api/auth_middleware.go:217`).
  They still see `sla` in `GET /api/v1/exposure`.
- **D6. Clock unit** is the episode: (environment, service, vulnerability,
  package). The job keeps the row and `opened_at` across a rebuild
  (`pkg/api/exposure_job.go:367-372`). An entry with no episode (snapshot only,
  `opened_at: null`) has `sla: null`.
- **D7. Production only:** the environment's tier now is `production`
  (values are `production`, `staging`, `dev`).
- **D8. `first_known`** is `min(first_seen_at)` over the org's findings with
  the same `package_name` whose `vuln_id` or `aliases` share an id with the
  item. All statuses and sources count, and VEX does not apply: knowing is not
  undone by resolving. Other orgs never count.
- **D9. Dates shown.** `opened_at` (first in production, already on the
  entry), and in `sla`: `published_at`, `first_known`, `clock_start`,
  `due_at`. `published_at` is the earliest `osv_advisories.published` for
  those ids, or `null`; it is read from the local table, is shown only and
  never moves the clock (goes beyond the issue's example).
- **D10. Clock.** `clock_start` is the later of `opened_at` and `first_known`.
  `due_at = clock_start + 24 h × days`, independent of the session time zone.
- **D11. Severity** is the item's `max_severity`, so the strictest source
  sets the days. `UNKNOWN`, or a severity with no days, has `sla: null`. A
  severity or settings change moves `due_at`.
- **D12. State.** Open episode: `breached` if `now() > due_at`, else `open`.
  Closed: `met` if `closed_at <= due_at`, else `missed`.
- **D13. Filter `sla=breached`** is the only accepted value (else 400). It
  must hold on the same exposure entry as `environment`, `tier` and `running`.
  The `exposures` array is not trimmed, as in #588.
- **D14. One rule, in SQL.** The state is computed only in `exposureSQL`, so
  the field and the filter cannot disagree. `due_at` is never stored.
- **D15. CLI.** `fides exposure slas`; `fides exposure slas set` requires all
  four flags, `0` meaning unset; `fides exposure --sla breached`. MCP gets no
  new tool or parameter; `get_exposure` output carries `sla`.
- **D16. No enforcement, event or ledger entry.** The audit of a change is
  `updated_at` and `updated_by`.

## Alternatives rejected

- Store `due_at` on the episode: stale after a settings or severity change.
- Compute in Go after the page query: the filter must run before paging, so
  the rule would exist twice.
- Clock from the advisory's publication date: breaches on the day Fides first
  learns of an old CVE.
- Clock across closed and reopened episodes: a fixed then reintroduced
  vulnerability would be breached at once, and the issue fixes the episode as
  the unit.
- Seeded default days: the owner decided SLAs are opt-in.
- Environment switch: the settings row already is one.

## Risks

- Episodes exist only with `FIDES_EXPOSURE_MATCH_ENABLED`. With it off every
  `sla` is `null`; the guide must say that `null` is not "within SLA".
- `opened_at` is the job's first sight, so the first run starts older
  exposures then, not at the real deployment.
- An environment marked `production` later keeps its episodes' older
  `opened_at`, which can breach at once. It errs on the strict side.
- A service absent from one snapshot closes its episode; the next one starts a
  new clock.
- Scanners that name a package differently make separate items and clocks;
  findings without a purl open no episode and have no SLA.
- One vulnerability under two ids can hold two episodes, so two entries with
  their own `opened_at`.
- One more aggregate over findings per list request. It is skipped for orgs
  with no settings row.

## Verification

- O1: route tests for `GET` and `PUT`, role matrix, 400 cases, no-row nulls.
- O2: `TestExposureSLAClockIntegration` covers the issue's case table and
  asserts each date.
- O3: its rebuild and late-disclosure cases.
- O4: `TestExposureSLAFilterIntegration`.
- O5: `TestExposureCommands` request assertions.
- O6: `scripts/check-docs-web-parity.sh` and markdownlint.
