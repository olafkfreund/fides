---
status: approved
issue: 591
author: olafkfreund
---

# Intent: Accept a known vulnerability for a limited time

## Problem

A team can say a vulnerability does not affect a product (VEX, #587). It cannot
say "it affects us and we accept that until a date". So an accepted risk looks
the same as an unhandled one. The exposure list (#588) has an `accepted` field
that is always `false`. Teams that already record ignores in Snyk's `.snyk` file
have to enter them again by hand, or not at all.

`control_exceptions` (`pkg/db/migrations/0023_control_exceptions.sql`) already
holds time-boxed waivers with an expiry, an approver and a revoke action, but it
can only name a control.

## Proposed outcome

- **O1.** An admin can accept a vulnerability until a date, with an approver,
  optionally limited to one package, one environment, or both.
- **O2.** The exposure list marks a finding `accepted` only while such an
  acceptance covers it, and can be filtered to what still needs action.
- **O3.** A vulnerability acceptance never waives a control in the change gate.
- **O4.** A `.snyk` file can be imported; an ignore without a future expiry is
  refused and reported.
- **O5.** The CLI, the MCP exposure read, the portal and the docs show the same
  thing.

## Affected users and systems

- Admins, who accept risks. Everyone who reads the exposure list.
- `control_exceptions`, the change gate, the audit pack, `GET /api/v1/exposure`,
  `fides` CLI, `fides-mcp`, the portal Exceptions page.
- Later: #594 (deploy gate) will read `accepted`.

## Constraints

- Risk acceptance is not VEX. Findings stay listed; they are only marked.
- Reuse `control_exceptions`. Expiry stays required.
- Tenant isolation: `environments` has no RLS backstop on these joins.
- No tenant package name or purl goes to any external service.
- Migration number 0049. No code dependency on #589.

## Open questions

None. The direction is the owner's; the design choices are D1-D12 in the spec.
