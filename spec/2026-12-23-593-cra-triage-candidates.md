---
status: approved
issue: 593
intent: intent/2026-12-23-593-cra-triage-candidates.md
---

# Spec: CRA triage candidates

## Design

A new table `cra_candidates`, filled by the #585 exposure job inside its
per-tenant transaction, and decided by an admin through three routes.
Confirming uses the same code as creating a CRA case by hand.

### Decisions

- **D1 Switch.** Candidates are created only when
  `FIDES_CRA_CANDIDATES_ENABLED=true` (new, default off). They also need
  `FIDES_EXPOSURE_MATCH_ENABLED=true`, because the #585 job creates them; the
  server logs a warning when the first is set without the second. The routes
  and CLI are always present, so switching off does not strand an open
  candidate.
- **D2 Migration `0045_cra_candidates.sql`.** The issue's table, with two
  safer changes. `case_id` uses a composite foreign key `(org_id, case_id)`
  to `cra_cases(org_id, id)` with `ON DELETE SET NULL (case_id)`, so a
  candidate cannot point at another tenant's case. `decided_by` is nullable
  `JSONB`, the same actor record as `cra_cases.created_by`; a
  `VARCHAR(255)` can truncate or reject an actor with a long email. RLS is
  enabled and forced in the migration (CRA tables are always protected,
  `0032_cra_cases.sql:107-127`) and the table is added to the three
  `schema-rls.sql` copies. Grants: SELECT, INSERT, UPDATE.
- **D3 State-based creation, not transition-based.** Each run looks at every
  open exposure in a `production` environment whose CVE is in `kev_entries`.
  The issue hooks the `opened` and `kev_listed` transitions. That misses an
  exposure already open when the switch is turned on, and one whose
  environment is re-tiered to `production` later. The upsert is idempotent,
  so checking state costs one query and misses nothing.
- **D4 CVE id.** `vuln_id` of a candidate is the matching
  `kev_entries.cve_id`: the exposure's `vuln_id`, or an alias on a finding of
  the same tenant, artifact and `vuln_id`. Two CVE matches give two
  candidates. GHSA and CVE rows for one CVE give one.
- **D5 One candidate per tenant and CVE, ever.** `exposures` holds
  `{exposure_id, environment, service, artifact_sha256}`. A new entry is one
  with a new `(exposure_id, artifact_sha256)`. A dismissed or confirmed
  candidate is never re-opened; new entries are still appended.
- **D6 Events.** `cra.candidate.opened` on insert. An append to a candidate
  that is not `open` fires `cra.candidate.new_exposure`, so a dismissal does
  not silence a later build or environment. An append to an open candidate is
  silent. Payload: `{candidate_id, vuln_id, exposures}` with the entries
  added by that run. Enqueued in the job's transaction.
- **D7 Notification.** Webhooks and SIEM receive the events as they are.
  Slack gets a message for both types with the CVE, the candidate id and the
  number of exposures; without it the Slack sink drops unknown types. No
  ServiceNow (#595).
- **D8 No automatic clock.** The job writes only `cra_candidates` and the
  outbox. The only new path into `cra_cases` is the confirm route.
- **D9 Confirm.** Admin only. Body `{awareness_at, title}`, both required;
  `awareness_at` has no default and must not be in the future. The candidate
  row is locked `FOR UPDATE`; any status but `open` gives 409. The case is
  `kind = 'vulnerability'`, `cve = vuln_id`. It and the candidate change in
  one transaction. Response 201: the case detail with its deadlines, plus
  `candidate_id` and `unlinked_artifacts`.
- **D10 Links never block a case.** Artifacts that no longer resolve to a
  tenant trail are skipped and listed in `unlinked_artifacts`. `addLinks`
  would otherwise fail the whole confirm with 404.
- **D11 Shared case code.** The body of `createCRACase` after the request is
  read becomes `(c *craTx) openCase`. This replaces the issue's
  `insertCRACase(ctx, tx, orgID, in)`: `craTx` already carries those values,
  plus the clock and actor. Validation moves with it.
- **D12 Who is a human.** Admin role, session or API key, as `craRoute` does
  today. The CLI the issue asks for authenticates with a key, and no job or
  MCP tool calls confirm. `decided_by` records `kind`.
- **D13 Dismiss.** Admin only, `{reason}` trimmed, 1 to 2000 characters;
  409 unless `open`.
- **D14 List.** Any role, `?status=open|dismissed|confirmed` optional, paged
  with `newListPage` on `(detected_at, id)`.
- **D15 Exposure closes.** The candidate stays as it is. Whether the
  manufacturer became aware does not end with the deployment.

### Docs

`docs/features.md` and `web/features.md` (section 23 and event delivery),
`docs/cli-reference.md` and `web/cli-reference.md`, `docs/setup.md` and
`web/setup.md`, `docs/UPGRADING.md` top section,
`.claude/skills/fides/reference/configuration.md`.

## Alternatives rejected

- **A draft status on `cra_cases`.** `awareness_at` is NOT NULL and every
  reader (deadlines, reminders, reports) would need a filter. One miss starts
  a clock.
- **Hook only the transitions** (issue text). See D3.
- **Treat an unset tier as production.** The issue says production. Unset
  tiers are documented instead.
- **Session-only confirm.** Breaks the CLI the issue asks for.

## Risks

- **R1 Unset tiers.** An environment with no tier never produces a candidate.
  Documented in UPGRADING.
- **R2 VEX.** An exposure suppressed by the tenant's own VEX statement is not
  open (#585), so it gives no candidate.
- **R3 Wrong dismissal.** It cannot be undone here. The operator creates a
  case with `fides cra create`.
- **R4 First run.** Turning the switch on creates candidates for all current
  KEV exposures in production, one event each.
- **R5 Growth.** A long-lived candidate gains one entry per rebuilt artifact.
- **R6 Machine confirm.** An admin API key could confirm from a script (D12).
  The actor record shows it.
- **R7 Confirmed cases** do not gain links for later artifacts
  automatically; the event tells the operator to add them.

## Verification

Integration tests on Postgres: no case or deadline row after detection,
tenant isolation under a non-superuser role, the upsert rules, confirm and
dismiss status codes, the deadlines computed from the given awareness time,
and the existing CRA case tests unmodified (`plan/`, Tests).
