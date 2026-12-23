---
status: draft
issue: 574
spec: spec/2026-12-23-574-gate-verdict-status.md
tiers:
  1: "heavy — security: the new status decides merges under branch protection; red is the new sink test"
  2: "heavy — concurrency (per-trail advisory lock across the provider call) and the merge verdict; red is the new integration test"
  3: "standard — one enqueue after an existing insert, with an integration regression test"
  4: "light — one wiring line and an env switch in main.go, checked by go build and go vet"
  5: "light — documentation only, checked by markdownlint and the docs/web parity script"
  6: "light — gates only, no edits"
reviewers:
  - codex        # plan review (agent-team on)
  - codex-diff   # diff review (agent-team on)
files:
  - intent/2026-12-23-574-gate-verdict-status.md
  - spec/2026-12-23-574-gate-verdict-status.md
  - plan/2026-12-23-574-gate-verdict-status.md
  - pkg/gitstatus/sink.go
  - pkg/gitstatus/gitstatus_test.go
  - pkg/api/change_gate.go
  - pkg/api/gate_status_integration_test.go   # new
  - pkg/api/approvals.go
  - cmd/server/main.go
  - docs/UPGRADING.md
  - docs/features.md
  - web/features.md
dependencies: []
---

# Plan: Publish the gate verdict as a commit status

## Summary of the approved decisions

Today the git-status sink posts one status, `fides/compliance`, whose state
is the `compliant` flag of the single attestation that triggered the
`compliance.evaluated` event (`pkg/gitstatus/sink.go:55-58`, `:100-106`). A
passing attestation after a failing one turns the status green. The real
verdict is the change gate, `computeChangeGate`
(`pkg/api/change_gate.go:15-218`), which nothing publishes.

Decisions (spec D1–D4):

- **D1:** add a parallel status, context `fides/gate`, from
  `computeChangeGate`. `success` only when its `approved` is true (`:183`);
  the provider's failure state otherwise. Description:
  `Fides: change gate approved`, or `Fides gate on hold:` and a space, plus the non-empty
  parts of `<n> failed control(s)`, `<n> control(s) missing evidence`,
  `no human approval`, joined by a comma and a space. **No pending state**: the gate has no
  incomplete state (missing evidence and a missing approval are both "hold",
  `:184-196`), and a third state would widen `Verdict` and four provider
  clients. `fides/compliance` is untouched.
- **D2:** the sink recomputes the gate at delivery time, never from the
  payload. Triggers: every `compliance.evaluated` with a `trail_id` (already
  enqueued) and a **new** `approval.recorded` event from
  `handleRecordApproval`, because an approval does not always yield an event
  today (the SoD attestation is skipped when incomplete, `pkg/api/sod.go:160-170`,
  or unchanged, `:177-193`). Idempotent: a status is keyed by commit and
  context, and a retry recomputes.
  - **Per-trail serialisation:** compute and post run inside
    `db.WithOrgScope` under
    `pg_advisory_xact_lock(hashtextextended('gate-status:' || $1::text, 0))`,
    so two replicas cannot post an older verdict last.
- **D3:** on by default; `FIDES_GITSTATUS_GATE=false` turns it off. No
  per-tenant switch (would need a migration). Retiring `fides/compliance` is a
  later issue (Post-merge 2) and `docs/UPGRADING.md` tells users to move
  branch protection to `fides/gate`.
- **D4:** the gate status uses the same `PostStatus`
  (`pkg/gitstatus/clients.go:18-31`), so every supported provider gets it.
  Tests: GitHub and GitLab via `httptest`, no network.
- **No** migration, **no** CLI or portal change, **no** change to the
  dispatcher.
- **Shortcut (documented):** waiver and control edits do not republish; the
  status catches up on the next attestation or approval on the trail.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 `fides/gate` is posted next to an unchanged `fides/compliance`; success only when the gate approves | `TestSinkPostsGateStatus` (GitHub and GitLab fakes) | pre-merge |
| O2 a failing `fides/gate` names failed controls, missing evidence and a missing human approval | `TestGateDescription` and `TestIntegrationPublishGate` verdict subtest | pre-merge |
| O3 an attestation or a recorded approval republishes `fides/gate` | `TestSinkGateOnApprovalEvent` and `TestIntegrationApprovalEnqueuesGateEvent` | pre-merge |
| O4 concurrent deliveries for one trail cannot post an older verdict last | `TestIntegrationPublishGate` serialisation subtest | pre-merge |
| O5 `fides/gate` can be switched off; `fides/compliance` keeps working | `TestSinkWithoutGatePostsComplianceOnly` and the reviewed `main.go` line | pre-merge |
| O6 UPGRADING tells users to move branch protection to `fides/gate` | `docs/UPGRADING.md` top section, markdownlint clean | pre-merge |
| O7 a real commit on a connected repo shows `fides/gate` matching the trail's change gate | Post-merge 1, owner's OK | post-merge |

## Steps

1. **Sink.** `pkg/gitstatus/sink.go`:
   - `:14-15`: add `ApprovalEventType = "approval.recorded"` beside
     `EventType`.
   - After `:35`: add
     `GateResult{Approved bool; Failed, Missing, HumanApprovers int}` and
     `type GatePublisher func(ctx context.Context, orgID, trailID uuid.UUID, publish func(GateResult) error) error`.
   - `:37-42`: add an exported field `Gate GatePublisher` to `Sink` (nil = off,
     behaviour exactly as today). `NewSink` keeps its signature.
   - `:62-107` `Deliver`: accept `EventType` and `ApprovalEventType`, return
     nil for others. Keep the payload parse, trail-git, repo and provider
     resolution (`:66-98`) shared. For `EventType`, post `fides/compliance`
     exactly as `:100-106` does, returning its error. Then, if `s.Gate != nil`,
     call `s.Gate(ctx, ev.OrgID, trailID, func(g GateResult) error { return PostStatus(… Verdict{Compliant: g.Approved, Context: "fides/gate", Description: gateDescription(g), TargetURL: <same as :104>}) })`
     and return its error. For `ApprovalEventType`, only the gate post (no-op
     when `s.Gate` is nil).
   - After `:123`: `gateDescription(GateResult) string` per D1.
   - `pkg/gitstatus/gitstatus_test.go` (after `:216`), tests first:
     - `TestSinkPostsGateStatus`: table over GitHub and GitLab `httptest`
       servers recording each request's context, state and description
       (`TestPostGitHubStatus` `:54-86` and `TestPostGitLabStatus` `:88-117`
       show the body fields). A `compliance.evaluated` event with
       `compliant: true` and a fake `Gate` returning
       `{Approved: false, Failed: 1, HumanApprovers: 0}` posts two statuses:
       `fides/compliance` success, then `fides/gate` `failure` (GitHub) /
       `failed` (GitLab) with description
       `Fides gate on hold: 1 failed control(s), no human approval`. With
       `Approved: true`, `fides/gate` is `success`,
       `Fides: change gate approved`.
     - `TestSinkGateOnApprovalEvent`: `approval.recorded` posts only
       `fides/gate`.
     - `TestSinkWithoutGatePostsComplianceOnly`: nil `Gate`, one post.
     - `TestSinkGateErrorFails`: a `Gate` returning an error makes `Deliver`
       return it, and no `fides/gate` request is made (fail closed).
     - `TestGateDescription`: approved; each part alone; all three.
   → verify by `go test -count=1 ./pkg/gitstatus/ -run 'TestSink|TestGateDescription' -v`.
   Red: the same command before the sink change fails to build
   (`s.Gate`, `GateResult`, `ApprovalEventType` undefined).
   Deps: none
   Traps:
   - Reuse `fakeLoader` (`gitstatus_test.go:161-172`). Point
     `ProviderConfig.APIBase` at the `httptest` server URL; the repo host must
     match `ProviderConfig.Host`.
   - Do not change `descriptionFor` (`:118-123`) or the `fides/compliance`
     verdict: D1 says unchanged.
   - Keep `pkg/gitstatus` free of `pkg/api` imports (cycle:
     `pkg/api/attest_fetch.go:92` imports `gitstatus`).
   Skills: none

2. **Gate publisher.** `pkg/api/change_gate.go`, append after `:218`:
   `func (s *Server) PublishGate(ctx context.Context, orgID, trailID uuid.UUID, publish func(gitstatus.GateResult) error) error`.
   Body: `db.WithOrgScope(ctx, s.DB, orgID.String(), func(tx *sql.Tx) error { … })`
   that runs
   `SELECT pg_advisory_xact_lock(hashtextextended('gate-status:' || $1::text, 0))`
   with `trailID.String()`, then
   `computeChangeGate(db.WithQuerier(ctx, tx), orgID, trailID)`, maps
   `approved` (bool), `len(failed)`, `len(missing_evidence)` and
   `approvals.human_approvers` to `GateResult`, and returns `publish(result)`.
   A failed type assertion is an error, not a zero value (fail closed).
   New `pkg/api/gate_status_integration_test.go`,
   `TestIntegrationPublishGate`, with subtests:
   - **verdict:** on `f.own["trail"]`, insert a control requiring type `sast`
     and a non-compliant `sast` attestation; `PublishGate` hands `publish`
     `{Approved: false, Failed: 1, Missing: 0, HumanApprovers: 0}`. Then
     insert a compliant attestation set and a `session` approval
     (`trail_approvals`); `Approved: true`.
   - **serialisation:** call `PublishGate` in goroutine A with a `publish`
     that signals "entered" and blocks on a channel. Once A has entered,
     commit a non-compliant attestation for a required type, then start
     goroutine B. Assert B's `publish` has not run after 500 ms; release A;
     assert B's `publish` then runs and receives `Approved: false`.
   → verify by
   `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$' -v -timeout 30m`.
   Red: before `PublishGate` exists the test fails to build; with
   `PublishGate` but without the lock line, the serialisation subtest fails
   (B publishes while A is blocked). Record both.
   Deps: 1 (`gitstatus.GateResult`)
   Traps:
   - Reuse `newRouteAuthFixture(t)` (`pkg/api/auth_routes_integration_test.go:64`);
     it exposes `f.pool`, `f.server`, `f.own` (`:54-62`) and sets
     `FIDES_RLS_ENABLED=false`. Name the test `TestIntegration…` so CI's
     `-run 'Integration|EndToEnd'` (`.github/workflows/go-build.yml:219`)
     selects it.
   - Insert attestations with plain SQL (`mustExec`), not through the API,
     so no SoD side effects; `computeChangeGate` only reads `attestations`,
     `controls`, `control_exceptions` and `trail_approvals` (`:19-130`).
   - Do not call `handleChangeGate` or `emitSegregationOfDutiesAttestation`
     from `PublishGate`: the publisher must not write (`:240-245`).
   - Lock key convention as `pkg/api/attestation_chain.go:72`, with a
     distinct prefix (`gate-status:`), so it never contends with the chain
     lock.
   - Under RLS one transaction holds one connection; `computeChangeGate`
     already closes each result set before the next query (`:46-51`), keep
     using the passed querier only.
   Skills: none

3. **Approval event.** `pkg/api/approvals.go:183-190`: after the insert
   succeeds, when `os.Getenv("FIDES_EVENTS_ENABLED") == "true"`, call
   `events.Enqueue(r.Context(), s.q(r.Context()), p.OrgID, gitstatus.ApprovalEventType, map[string]any{"trail_id": trailID.String(), "role": role})`;
   on error, `internalError(w, err)` and return (the approval retry is
   idempotent through `ON CONFLICT`, `:186`). Add the `fides/pkg/events` and
   `fides/pkg/gitstatus` imports.
   In `pkg/api/gate_status_integration_test.go` add
   `TestIntegrationApprovalEnqueuesGateEvent`: after the fixture,
   `t.Setenv("FIDES_EVENTS_ENABLED", "true")`, `POST /api/v1/trails/<own trail>/approvals`
   with `{"reason":"gate test"}` and a Writer session
   (`f.sessions[auth.RoleWriter]`) via `serveMutation(…, 201, "")`, then
   `SELECT count(*) FROM integration_events WHERE event_type = 'approval.recorded' AND payload->>'trail_id' = $1`
   is 1, and the payload has no `approved_by` key.
   → verify by the step 2 command with `-run '^TestIntegrationApprovalEnqueuesGateEvent$'`.
   Red: before the enqueue the count is 0.
   Deps: 1
   Traps:
   - The fixture sets `FIDES_EVENTS_ENABLED=false` (`auth_routes_integration_test.go:110`);
     set it to `true` **after** `newRouteAuthFixture` returns.
   - Payload carries no identity: webhook subscribers with empty
     `event_types` receive it (`pkg/webhooks/loader.go:43`).
   - Do not reuse `compliance.evaluated`: Slack (`pkg/slack/slack.go:97`)
     and the GRC sink (`pkg/servicenow/grc.go:110`) act on it.
   - The delegated-approvals subtest (`auth_routes_integration_test.go:461`)
     runs with events disabled, so it is unaffected; run it to confirm.
   Skills: none

4. **Wiring.** `cmd/server/main.go:219-230`: build the git-status sink into a
   variable before the `sinks` slice, set `gs.Gate = server.PublishGate`
   unless `os.Getenv("FIDES_GITSTATUS_GATE") == "false"`, and put `gs` in the
   slice where `:222` is. Comment the why in one line.
   → verify by `go build ./... && go vet ./...`.
   Deps: 1, 2
   Traps:
   - `server` is the `*api.Server` built at `:168` (`:205` uses
     `server.Sessions`).
   - The sink name `git-commit-status` (`sink.go:53`) must not change: the
     dispatcher freezes sink names per event (`docs/UPGRADING.md:80-86`).
   Skills: none

5. **Docs.**
   - `docs/UPGRADING.md`, new top section above `## Admission webhook`
     (`:10`), `## Gate verdict commit status`: Fides now also posts
     `fides/gate` (the change-gate verdict: controls, evidence, waivers, a
     human approval); `fides/compliance` is unchanged and will be retired in
     a later release; move branch protection / merge rules to require
     `fides/gate`, after one commit shows it; `FIDES_GITSTATUS_GATE=false`
     turns it off; waiver and control edits refresh it on the next
     attestation or approval.
   - `docs/features.md:390-392` and `web/features.md:378-380` (Git providers
     bullet): name both contexts and the switch.
   - `docs/features.md:225-233` and the `### Outbound event delivery`
     section of `web/features.md` (`:222`): one sentence that recording an
     approval enqueues `approval.recorded` (trail id and role only).
   → verify by
   `npx --no-install markdownlint-cli2 docs/UPGRADING.md docs/features.md web/features.md`
   (0 issues) and `scripts/check-docs-web-parity.sh` (exit 0).
   Deps: none
   Traps: `docs/UPGRADING.md` has no `web/` twin; `features.md` has one, keep
   both in step.
   Skills: none

6. **Gates** (manager). `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   gosec
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   integration on `postgres:15-alpine -c fsync=off` at port 55474,
   `go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd'`;
   markdownlint on all changed `.md` files.
   → verify by every command exiting 0.
   Deps: 1–5
   Traps: keyword DSN form only; remove the container afterwards.
   Skills: none

## Post-merge

1. After the CI deploy to `sarc-aws`, only with the owner's OK: push a commit
   to a repository connected through `tenant_git_providers`, let a trail
   attest it, and confirm the commit shows `fides/gate` whose state matches
   `GET /api/v1/trails/{id}/change-gate` (`approved`). Record an approval and
   confirm the status refreshes.
2. Open the follow-up issue: retire `fides/compliance` after users have moved
   branch protection (default-off switch for the old context first, then
   removal), and enqueue a refresh on waiver and control edits.

## Tests

- `go test -count=1 ./pkg/gitstatus/ -v`: all pass, including the five new
  tests.
- Integration (step 2 command) with
  `-run '^(TestIntegrationPublishGate|TestIntegrationApprovalEnqueuesGateEvent|TestMutationCredentialsIntegration)$'`
  or the full CI pattern: all pass.
- Step 6 gates: all exit 0.

## Rollback

- Immediate, no deploy of code: set `FIDES_GITSTATUS_GATE=false` and restart;
  `fides/gate` stops being posted (statuses already on commits stay).
- Full: revert the merge commit. No migration, no data to undo. Pending
  `approval.recorded` events left in the outbox are ignored by the reverted
  sink (unknown type, no-op) and delivered to catch-all webhooks only.
- Tell users who switched branch protection to `fides/gate` to switch back to
  `fides/compliance` before a full revert, or their merges block.

## Deviations

None yet.

## Evidence

## Review triage
