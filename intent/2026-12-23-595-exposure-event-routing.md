---
status: approved
issue: 595
author: olafkfreund
---

# Intent: Tell people about exposure events

## Problem

Issue #585 records when a vulnerability starts or stops running and writes
`exposure.*` events to the outbox. #593 will add `cra.candidate.opened`. The
dispatcher hands every event to every sink (`pkg/events/dispatcher.go:85-100`),
but two sinks ignore these types:

- Slack returns an empty message for any type it does not know
  (`pkg/slack/slack.go:113-114`).
- ServiceNow ITOM handles only snapshot non-compliance and CRA deadlines
  (`pkg/servicenow/sink.go:48-51`).

So an actively exploited vulnerability in production reaches nobody unless they
run their own webhook or SIEM.

## Outcome

- Slack posts one short line for `exposure.opened`, `exposure.kev_listed`,
  `exposure.closed` and `cra.candidate.opened`.
- ServiceNow gets an `em_event` for `exposure.kev_listed` and
  `cra.candidate.opened` only.
- The event types, their payloads and the sinks that receive them are
  documented.

## Affected

Tenants with Slack or ServiceNow configured, on a server with both
`FIDES_EVENTS_ENABLED=true` and `FIDES_EXPOSURE_MATCH_ENABLED=true` (the #585
switch, default off).

## Constraints

- No new sink, no new dependency, no migration.
- Package names and purls are not sent to Slack or ServiceNow (owner rule).
- Existing sink tests pass unmodified.
- No sink-side deduplication: events are emitted on transitions only.

## Open questions

None that block. The choices are recorded as decisions in the spec.
