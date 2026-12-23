---
status: approved
issue: 589
author: olafkfreund
---

# Intent: Report whether running vulnerabilities are fixed in time

## Problem

Fides says which vulnerable software runs where, not whether it is overdue.

- `GET /api/v1/exposure` (`pkg/api/exposure.go:220`) lists findings with their
  episodes and no deadline.
- An episode (`pkg/db/migrations/0043_exposure_state.sql`) records when a
  vulnerability started running in a service. Nothing says how long it may
  stay.
- A naive deadline is wrong twice: counted per build it restarts on every
  rebuild, and counted from deployment it is already breached on the day a CVE
  is disclosed.

## Proposed outcome

- **O1.** An admin sets days to fix per severity for the org. An org that set
  nothing has no SLA.
- **O2.** Each production exposure shows when it started running, when the
  vulnerability was published and first known to Fides, when the clock started,
  when it is due and whether it is open, breached, met or missed.
- **O3.** A rebuild that still carries the vulnerability does not restart the
  clock, and a late disclosure starts it on the day Fides learned of it.
- **O4.** The exposure list can be narrowed to breached exposures.
- **O5.** The `fides` CLI reads and sets the days and filters breached ones.
- **O6.** A guide explains the clock rules with an example.

## Affected

API and CLI users, `get_exposure` MCP clients (one more field), and the later
portal page (#590) and deploy gate (#594). Base: `fix/588-exposure-api`
(PR #616).

## Constraints

- Reported only. Nothing is blocked, notified or enforced here (#594).
- Opt-in: no default days are seeded.
- One clock per (environment, service, vulnerability, package).
- Scoped to the caller's org. No package name or purl leaves the server.
- Additive: existing fields and filters keep their meaning.
- No new dependency.

## Out of scope

Portal page (#590), gate (#594), risk acceptance (#591), breach events (#595).

## Open questions

None. The spec records where it goes beyond the issue text (D2, D4, D9, D13);
approving the spec accepts them.
