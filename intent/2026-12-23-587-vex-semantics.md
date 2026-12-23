---
status: approved
issue: 587
author: olafkfreund
---

# Intent: Correct VEX semantics and OpenVEX import

## Problem

VEX decides what Fides hides from the impact query and the CRA report, and it
hides the wrong things:

- A `not_affected` statement suppresses for ever, even after a later
  `affected` statement.
- `fixed` is accepted on write and ignored on read.
- A purl given as `product` hides the whole image, although the statement is
  about one package in it.
- Matching uses the CVE id only, so a statement about `CVE-X` does not hide a
  finding `GHSA-Y` that has `CVE-X` as an alias.

There is also no way to load an OpenVEX document; statements are typed one at
a time.

## Proposed outcome

- The latest applicable statement decides, and the most specific one wins.
  `not_affected` and `fixed` hide; `affected` and `under_investigation` show.
- A package statement hides that package only, when Fides knows which package
  a finding belongs to.
- Aliases are honoured on normalized findings.
- An administrator can import an OpenVEX document with the API or
  `fides vex import --file vex.json`.
- The new read rules are behind a switch that is off by default. While it is
  off, the reports say how many results would change.

VEX stays a factual statement. Accepting a risk is issue #591.

## Affected users and systems

- Users of `GET /api/v1/impact`, `GET /api/v1/cra/incidents` and the impact
  links of CRA cases.
- Anyone who records VEX statements (`POST /api/v1/vex`, `fides vex`).
- The `vex_statements` table: two new columns, and purl products move to the
  new `subcomponent` column.
- #588 and the #585 exposure state, which read the same predicate.

## Constraints

- Builds on #582 (`vulnerability_findings`) and #579 (one VEX SQL constant in
  `pkg/api/impact.go`).
- `vex_statements` is under forced RLS, so the data move needs the pattern of
  `0033_cra_reminders.sql`.
- Migration number 0042.
- No tenant purl or package name leaves the server.
- Feature switches default off.

## Open questions

None block the work. The owner pre-approved the recommended choices; the spec
records each one (D1-D11). Two deserve a look at review:

- The issue asks that an OpenVEX product without a digest become an org-wide
  row. That can widen one vendor statement to every artifact of the tenant.
  The spec skips such statements with a warning instead (D8, lead decision).
- The issue's rule for legacy rows would still hide a whole image for one
  package statement. The spec adds a veto that shows more, never less (D5).
