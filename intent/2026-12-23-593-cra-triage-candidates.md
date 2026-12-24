---
status: approved
issue: 593
author: olafkfreund
---

# Intent: CRA triage candidates, with no legal clock until a human confirms

## Problem

Under Article 14 of the Cyber Resilience Act, the 24-hour early warning runs
from the manufacturer's awareness of an actively exploited vulnerability in
its product.

- #585 will say that a KEV-listed package runs in an environment. Nobody is
  asked to judge whether that is awareness.
- The only CRA record is `cra_cases`
  (`pkg/db/migrations/0032_cra_cases.sql`). `awareness_at` is NOT NULL, and
  `createCRACase` (`pkg/api/cra_cases.go:246-285`) computes the deadlines at
  once (`pkg/api/cra_deadlines.go:69-102`). Creating a case automatically
  would start the legal clock on a feed match.

A feed match is not awareness, and it does not prove the product is affected.

## Outcome

- A KEV-listed vulnerability exposed in a `production` environment produces
  one triage candidate per tenant and vulnerability, and an event that
  notifies people.
- A candidate has no deadline. No CRA case exists until an admin confirms it
  and states the awareness time, which may be earlier than the detection.
- An admin can dismiss a candidate with a reason.
- API and CLI to list, dismiss and confirm.

## Affected

- The server: one migration (0045), a hook in the #585 job, three routes,
  two event types, a Slack message, a new switch (default off).
- Operators and compliance admins who turn it on.
- #595 (sinks) depends on the event.

## Constraints

- A candidate never creates a CRA case or a deadline by itself.
- Depends on #585 (exposure state, approved, being implemented) and #586
  (`environments.tier`).
- Tenant tables stay under RLS.
- No purl or package name is sent to any external service. No new network
  call and no new dependency.
- Existing CRA case behaviour does not change.

## Out of scope

Portal pages, MCP tools, ServiceNow and other new sinks (#595), filing with
ENISA, re-opening a dismissed candidate, linking later artifacts to an
already confirmed case.

## Open questions

None. Choices the issue leaves open are decided in the spec.
