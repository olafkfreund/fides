---
status: approved
issue: 595
intent: intent/2026-12-23-595-exposure-event-routing.md
---

# Spec: Route exposure events to Slack and ServiceNow

## Design

Two existing sinks gain cases. Webhooks, Splunk and OTLP already forward every
type and need no code.

| Event | Slack | ServiceNow | Webhooks, SIEM |
|---|---|---|---|
| `exposure.opened` | yes | no | yes |
| `exposure.kev_listed` | yes | yes | yes |
| `exposure.closed` | yes | no | yes |
| `cra.candidate.opened` | yes | yes | yes |

### Decisions

- **D1 All four types now.** #593 is not implemented. Its event type and
  payload are fixed in the #593 issue, so this task declares
  `events.CRACandidateOpened`, `events.CRACandidate` and
  `events.CRACandidateExposure` in `pkg/events/events.go`, and #593 reuses
  them. Nothing emits the event until #593.
- **D2 No package names to Slack or ServiceNow.** The issue's
  `exposure.opened` text has `(<package>)`, and the owner rule forbids sending
  package names or purls to an external service. Both sinks leave it out, and
  ServiceNow `additional_info` is built without the `package` field. Webhook
  and SIEM payloads are unchanged: they are the destinations #585 D11
  approved.
- **D3 No new switch.** The events exist only with
  `FIDES_EXPOSURE_MATCH_ENABLED=true` (default off), and delivery needs
  `FIDES_EVENTS_ENABLED=true` plus the tenant's own Slack or ServiceNow
  configuration. A second switch would only hide events the operator turned
  on.
- **D4 Slack text.** One line per event:
  - `:warning: <vuln> now running in <environment>/<service>`
  - `:rotating_light: Actively exploited: <vuln> in <environment>/<service>. Fix now`
  - `:white_check_mark: <vuln> no longer running in <environment>/<service>`
  - `:scales: CRA triage needed: <vuln> (KEV) in production. Confirm or dismiss within 24h of awareness`

  An unreadable payload gives a "details unreadable" line, like the existing
  cases.
- **D5 Escaping.** The issue says to escape "the same way the existing messages
  do", but they do not escape at all. Service and environment names come from
  snapshot reporters, so the new cases replace `&`, `<` and `>` with Slack's
  entities and turn line breaks into spaces. That blocks `<!channel>` and
  disguised links. Existing messages are not changed.
- **D6 No link yet.** The issue asks for "one line plus a link", but its
  message table has none, the Slack sink has no base URL, and the portal page
  is #590. A link today would give a 404. #590 can add it.
- **D7 ServiceNow path.** Reuse the CRA deadline path: the same
  `Client.SendEvents` call creating an `em_event`
  (`pkg/servicenow/sink.go:100-123`). It sends for both CRA states, so it can
  be reused without a new table mapping.

  | Field | `exposure.kev_listed` | `cra.candidate.opened` |
  |---|---|---|
  | `source` | `Fides-Compliance` | `Fides-Compliance` |
  | `event_class` | `ActivelyExploitedExposure` | `CRATriageCandidate` |
  | `node` | environment name | candidate id |
  | `resource` | service | empty |
  | `metric_name` | vuln id | vuln id |
  | `severity` | `2` | `2` |
  | `description` | the Slack sentence, no emoji code | same |
  | `additional_info` | exposure JSON without `package` | candidate JSON |
  | `message_key` | type, exposure id, vuln id | type, candidate id, vuln id |

  Severity `2` (Major) matches an overdue CRA deadline. `1` could open
  incidents automatically in a customer's instance.
- **D8 `opened` and `closed` stay out of ServiceNow**, to avoid noise.
- **D9 Docs.** A "Notifications" section in `docs/exposure.md` and
  `web/exposure.md` (created if #588 has not created them), one line in the
  outbound delivery section of `docs/features.md` and `web/features.md`, and a
  top section in `docs/UPGRADING.md`. No doc lists webhook `event_types`
  today, so there is no list to extend.
- **D10 The delivery-once test lives in `pkg/servicenow`**, not `pkg/events`.
  In `pkg/events` with a counting fake sink it would pass before the change.
  With the real ITOM sink behind the real dispatcher it fails first, and CI
  already runs that package's integration tests.

## Alternatives rejected

- **Leave `cra.candidate.opened` to #593.** Smaller, but the #593 issue says
  it blocks #595, so notification was meant to be done here.
- **Send the package name to Slack.** Breaks the owner rule (D2).
- **Sink-side deduplication.** Transitions already emit once, and the
  dispatcher tracks deliveries per sink.
- **A digest message for bursts.** New state and a new scheduler for a first
  run that happens once.

## Risks

- **R1 First run burst.** Each current exposure is one Slack message. Slack
  rate-limits incoming webhooks, and a delivery that fails 8 times is
  dead-lettered. Accepted and described in UPGRADING.
- **R2 ServiceNow alerts stay open.** `closed` is not sent (D8), so an
  operator closes the alert by hand.
- **R3 Look-alike lines.** Two packages with one vulnerability in one service
  give two identical messages, because the package name is left out.
- **R4 Delivery is at least once.** A lost acknowledgement can repeat a Slack
  post. ServiceNow dedupes on `message_key`.
- **R5 Payload drift.** If #593 changes its payload, it must change
  `events.CRACandidate` and the sink tests with it.

## Verification

Table tests for both sinks, including that no output contains the package name
and that `<!channel>` is escaped. One Postgres integration test proves a single
ServiceNow send across repeated dispatch. Each fails before the change.
Existing sink tests pass unmodified.
