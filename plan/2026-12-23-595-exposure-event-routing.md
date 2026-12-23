---
status: approved
issue: 595
spec: spec/2026-12-23-595-exposure-event-routing.md
tiers:
  1: "standard — shared event types; the build and later tests check them"
  2: "heavy — security: tenant-controlled text and data sent to an external service"
  3: "heavy — security: decides which tenant data leaves for ServiceNow"
  4: "light — documentation only, checked by the parity script and markdownlint"
  5: "light — gates only, no edits"
reviewers:
  - codex        # plan review: agent-team on and two steps are heavy
  - codex-diff   # diff review: a provider other than the implementer (Claude)
files:
  - plan/2026-12-23-595-exposure-event-routing.md
  - pkg/events/events.go
  - pkg/events/events_integration_test.go
  - pkg/slack/slack.go
  - pkg/slack/slack_test.go
  - pkg/servicenow/sink.go
  - pkg/servicenow/sink_test.go
  - pkg/servicenow/sink_integration_test.go
  - pkg/webhooks/webhook_test.go
  - docs/exposure.md
  - web/exposure.md
  - docs/features.md
  - web/features.md
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
  - portal/src/app/(portal)/help/page.tsx
dependencies: []
---

# Plan: Route exposure events to Slack and ServiceNow

## Summary of the approved decisions

- **D1:** all four types, `cra.candidate.opened` included. Its constant and
  payload are declared here and #593 reuses them.
- **D2:** no package name or purl to Slack or ServiceNow, in text,
  `additional_info` or `message_key`. Webhook and SIEM payloads unchanged.
- **D3:** no new switch; #585's `FIDES_EXPOSURE_MATCH_ENABLED` (default off)
  gates the events. No migration.
- **D4:** the four one-line Slack texts; unreadable payload gives a
  "details unreadable" line.
- **D5:** escape `&`, `<`, `>` and line breaks in the new Slack cases only.
- **D6:** no link until #590.
- **D7:** ServiceNow reuses the CRA `SendEvents` path; severity `2`; fields as
  in the spec table.
- **D8:** `opened` and `closed` are not sent to ServiceNow.
- **D9:** `exposure.md` (both copies), `features.md` (both), `UPGRADING.md`.
- **D10:** the delivery-once test is in `pkg/servicenow`.

## Precondition

The code of #585 must be on this branch (the lead rebases). Check:
`grep -n "type Exposure struct" pkg/events/events.go`. If it prints nothing,
stop. Line numbers below are from before that rebase; `events.go` shifts.

## Test database (integration commands)

```bash
docker run -d --rm --name fides-595 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides \
  -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
PORT=$(docker port fides-595 5432 | cut -d: -f2)
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=$PORT user=postgres password=pg dbname=fides sslmode=disable"
# when done: docker rm -f fides-595
```

## Steps

1. **Candidate types.** `pkg/events/events.go`, after the `Exposure` struct
   that #585 adds (const block today at `:31-42`): constant
   `CRACandidateOpened = "cra.candidate.opened"`; struct `CRACandidate`
   (`CandidateID uuid.UUID` `candidate_id`, `VulnID string` `vuln_id`,
   `Exposures []CRACandidateExposure` `exposures`); struct
   `CRACandidateExposure` (`ExposureID uuid.UUID` `exposure_id`,
   `Environment string` `environment`, `Service string` `service`,
   `ArtifactSHA256 string` `artifact_sha256`).
   → verify by `go build ./... && go test ./pkg/events/ -count=1`
   Deps: none
   Traps: if #593 already declared these, use its declarations and change
   nothing here. No package field.
2. **Slack.** First add to `pkg/slack/slack_test.go` (beside
   `TestFormatMessage`, `:80`) `TestFormatMessageExposure`: one row per type
   with the exact D4 text; a payload whose `package` is a marker string that
   must not appear; a service of `<!channel>\nx` that must come out as
   `&lt;!channel&gt; x`; an unreadable payload; an unrelated type that stays
   `""`. Record the red run. Then in `pkg/slack/slack.go`, add the cases to
   `formatMessage` (`:71-116`, beside the CRA case `:73`) and one
   `strings.NewReplacer` for D5, applied to vuln id, environment and service.
   → verify by `go test ./pkg/slack/ -count=1 -v`
   Deps: 1
   Traps: `Deliver` (`:39-69`) needs no change. Do not alter existing
   messages. Replace `&` in the same replacer pass, never in a second one.
3. **ServiceNow.** First write the tests and record the red run:
   - `pkg/servicenow/sink_test.go`, `TestITOMSinkExposureRouting`: an
     `httptest` server and `testClient` as in `TestITOMSinkSendsEmEvents`
     (`:37-58`). For `kev_listed` and the candidate, assert one record with
     every D7 field and that the request body does not contain the package
     marker. For `opened` and `closed`, assert no request, with a loader that
     would fail if asked. All in one test, so it fails before the change.
   - `pkg/servicenow/sink_integration_test.go`,
     `TestIntegrationExposureEventDeliveredOnce`: `db.Migrate` and a fresh
     organization as `openTestDB`
     (`pkg/events/events_integration_test.go:20-45`); enqueue
     `exposure.kev_listed` with a unique environment name; a real dispatcher
     with a real `ITOMSink` pointed at the `httptest` server; call
     `DispatchBatch` until it returns 0, then once more; assert exactly one
     request body contains the unique name and the event is `delivered`.

   Then in `pkg/servicenow/sink.go`: extend the type filter (`:48-51`) so
   `exposure.kev_listed` and `cra.candidate.opened` pass and everything else
   returns nil before the config lookup; dispatch after the `enabled` check
   (`:60-62`) to one new method modelled on `sendCRADeadline` (`:100-123`)
   that decodes into `events.Exposure` or `events.CRACandidate` and returns
   decode errors. For the exposure, build `additional_info` from a map or a
   local struct that has no package field. `message_key` is
   `messageKey(ev.Type, id.String(), vulnID)` with the exposure or candidate
   id.
   → verify by `go test -p 1 ./pkg/servicenow/ -count=1 -v` with the test
   database
   Deps: 1
   Traps: do not change `events.Exposure` tags (webhook payload contract).
   The database is shared: other tests leave pending events, so filter the
   fake server's requests by the unique name. Never log the payload. Do not
   touch `cmdb.go` or `grc.go`.
4. **Docs.** `docs/exposure.md` and `web/exposure.md`: a `## Notifications`
   section with the spec's routing table and the payload fields of
   `events.Exposure` and `events.CRACandidate`, saying that webhook and SIEM
   payloads carry the package name and Slack and ServiceNow do not. If the
   files do not exist, create them with `# Fides Exposure` and that section.
   In `docs/features.md` and `web/features.md`, under
   `### Outbound event delivery` (`:230` and `:227`), name
   `cra.candidate.opened` (emitted from #593 on) and link `exposure.md`. Top
   section in `docs/UPGRADING.md`: with matching on, Slack and ServiceNow now
   receive these events; first run burst and rate limits (R1); ServiceNow
   alerts are not auto-closed (R2).
   → verify by `bash scripts/check-docs-web-parity.sh` and
   `markdownlint-cli2` on the edited files
   Deps: 2, 3
   Traps: both copies keep the same headings. There is no
   `web/UPGRADING.md`. Do not edit other `web/` files; they are build output.
5. **Gates.**
   `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ ./pkg/vulnfeed/ -run 'Integration|EndToEnd' -v`
   with the test database;
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   the parity script. Remove the container.
   Deps: 4
   Traps: always `-p 1`.

## Post-merge

No migration and no new variable. Nothing is sent until an operator has set
`FIDES_EVENTS_ENABLED=true` and `FIDES_EXPOSURE_MATCH_ENABLED=true`. When #593
lands, check that it uses `events.CRACandidate`.

## Tests

| Test | Red before the change |
|---|---|
| `TestFormatMessageExposure` | each type row gets `""` |
| `TestITOMSinkExposureRouting` | no request for `kev_listed` or candidate |
| `TestIntegrationExposureEventDeliveredOnce` | zero requests |

Prove red by running each new test with step 1 and the test file in place and
the sink source unchanged; it must compile and fail on an assertion. Paste the
failing lines into Evidence, then the passing run. Existing tests in
`pkg/slack` and `pkg/servicenow` stay unmodified.

## Rollback

Revert the PR. There is no schema or data change. Events already handled by a
sink stay `delivered`; nothing is re-sent. To stop messages without a revert,
disable the tenant's Slack or ServiceNow config, or unset
`FIDES_EXPOSURE_MATCH_ENABLED`.

## Deviations

- `portal/src/app/(portal)/help/page.tsx` and the skill's `configuration.md`
  are in `files:` but no step names them: added the help entry for
  `exposure.md` (it is unreachable in the portal otherwise) and extended the
  `FIDES_EXPOSURE_MATCH_ENABLED` row. The portal was not built.
- The throwaway Postgres was named `fides-595-w` and reached via `localhost`.

## Evidence

- precondition: `grep -n "type Exposure struct" pkg/events/events.go` -> line 55
- 1 red: `grep -c CRACandidate pkg/events/events.go` -> 0
- 1: `go build ./... && go test ./pkg/events/ -count=1` -> ok
- 2 red: `go test ./pkg/slack/ -run TestFormatMessageExposure -count=1` -> FAIL, `got ""` for every exposure and candidate row
- 2: `go test ./pkg/slack/ -count=1 -v` -> all PASS
- 3 red: `go test -p 1 ./pkg/servicenow/ -run 'ExposureRouting|ExposureEventDeliveredOnce' -count=1` -> FAIL, `sends = 0, status = "delivered"`; `exposure.kev_listed: want one record, got ""`; same for `cra.candidate.opened`
- 3: `go test -p 1 ./pkg/servicenow/ -count=1 -v` (with DSN) -> all PASS
- 4 red: `ls docs/exposure.md web/exposure.md` -> both missing
- 4: `bash scripts/check-docs-web-parity.sh` -> same sections; `markdownlint-cli2` on the 6 changed .md files -> 0 errors
- 5: `go build ./...`, `go vet ./...`, `go test -p 1 -count=1 ./...` -> exit 0
- 5: CI integration command with DSN, `-timeout 30m` -> ok for all 6 packages, 0 skips
- 5: gosec v2.28.0 -> 0 issues; golangci-lint v2.12.2 -> 0 issues

## Review triage

- codex r1: not obtained (quota_exhausted)
- codex-diff r1: not obtained (quota_exhausted)
