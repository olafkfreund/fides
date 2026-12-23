# Fides Exposure

## Notifications

Exposure events go through the outbox dispatcher. They exist only with
`FIDES_EXPOSURE_MATCH_ENABLED=true`, and are delivered only with
`FIDES_EVENTS_ENABLED=true`. Slack and ServiceNow also need the tenant's own
configuration. `cra.candidate.opened` is emitted from #593 on.

| Event | Slack | ServiceNow | Webhooks, SIEM |
|---|---|---|---|
| `exposure.opened` | yes | no | yes |
| `exposure.kev_listed` | yes | yes | yes |
| `exposure.closed` | yes | no | yes |
| `cra.candidate.opened` | yes | yes | yes |

Webhook and SIEM payloads carry the package name. Slack and ServiceNow do not.

ServiceNow receives one `em_event` with severity `2`. Fides does not close it
when the exposure ends, so close the alert by hand.

The three `exposure.*` events share one payload: `exposure_id`,
`environment_id`, `environment`, `tier`, `service`, `vuln_id`, `package`,
`artifact_sha256`, `kev`, `at`, `opened_at` and, once closed, `closed_at`.

The `cra.candidate.opened` payload is `candidate_id`, `vuln_id` and
`exposures`, a list of `exposure_id`, `environment`, `service` and
`artifact_sha256`.
