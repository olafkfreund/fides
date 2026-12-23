---
status: approved
issue: 574
spec: spec/2026-12-23-574-gate-verdict-status.md
tiers:
  1: "heavy — security: the new status decides merges under branch protection; red is the new sink tests"
  2: "heavy — security and concurrency: per-commit verdict across trails under an advisory lock held across the provider call; red is the new integration subtests"
  3: "heavy — outbox atomicity: trail.changed must commit with every attestation and approval, fail closed; red is the new integration tests"
  4: "light — one wiring line and an env switch in main.go, checked by go build and go vet"
  5: "light — documentation only, checked by markdownlint and the docs/web parity script"
  6: "light — gates only, no edits"
reviewers:
  - codex        # plan review (agent-team on)
  - codex-diff   # diff review (agent-team on)
files:
  - pkg/api/server.go  # trail create enqueues trail.changed (codex-diff r1 F1; added under the owner pre-approval)
  - pkg/gitstatus/gitstatus.go  # ParseRepo error, StatusKey, case-insensitive host (codex-diff r1 F2, F3, F5)
  - pkg/api/snapshot_rls_integration_test.go  # outbox counts gain trail.changed (Deviation 6; added under the owner pre-approval)
  - intent/2026-12-23-574-gate-verdict-status.md
  - spec/2026-12-23-574-gate-verdict-status.md
  - plan/2026-12-23-574-gate-verdict-status.md
  - pkg/gitstatus/sink.go
  - pkg/gitstatus/gitstatus_test.go
  - pkg/api/change_gate.go
  - pkg/api/attestation_chain.go
  - pkg/api/approvals.go
  - pkg/api/gate_status_integration_test.go   # new
  - cmd/server/main.go
  - docs/UPGRADING.md
  - docs/features.md
  - web/features.md
dependencies: []
---

# Plan: Publish the gate verdict as a commit status

Revision r2, after codex plan review r1 (7 findings, triage at the end).

## Summary of the approved decisions

Today the git-status sink posts one status, `fides/compliance`, whose state
is the `compliant` flag of the single attestation that triggered a
`compliance.evaluated` event (`pkg/gitstatus/sink.go:55-58`, `:100-106`).
Several attestation producers never emit that event. The real verdict is the
change gate, `computeChangeGate` (`pkg/api/change_gate.go:15-218`), which
nothing publishes.

Decisions (spec D1–D5):

- **D1:** a parallel status, context `fides/gate`, `success` only when every
  counted trail (D5) is approved by `computeChangeGate` (`:183`); the
  provider's failure state otherwise. **No pending state** (the gate has
  none; a hold is a failure). `fides/compliance` is untouched: same event,
  payload, description and delivery.
- **D2:** a new event, `trail.changed`
  (`{"trail_id": …, "cause": "attestation" | "approval"}`, no identity), is
  the only trigger for `fides/gate`:
  - enqueued in `insertAttestation`, the shared writer, in the row's
    transaction, for every producer (including the `ingestOrg=nil` ones:
    branch protection, CRA filings, flags); enqueue failure rolls the
    attestation back;
  - enqueued in `handleRecordApproval` in one `db.BeginTx` transaction with
    the approval upsert, committed before the SoD refresh;
  - separate event, so separate delivery rows and retries from
    `compliance.evaluated`: a gate failure never re-posts `fides/compliance`;
  - the sink recomputes at delivery time, never from the payload.
- **D3:** on by default; `FIDES_GITSTATUS_GATE=false` stops the posts. No
  per-tenant switch. Retiring `fides/compliance` is a later issue.
- **D4:** same `PostStatus` (`pkg/gitstatus/clients.go:18-31`), so every
  supported provider; tests with GitHub and GitLab `httptest` fakes.
- **D5:** the verdict is per **commit**: in the org, trails with the same
  `git_commit` (case-insensitive) and the same parsed repository host and
  path; the newest per flow (`created_at DESC, id DESC`); `success` only when
  all are approved. A re-run supersedes its own flow's earlier run; every
  flow that recorded the commit must pass.
- **Concurrency:** `PublishGate` holds
  `pg_advisory_xact_lock(hashtextextended('gate-status:' || lower(<commit>), 0))`
  from before it reads the counted trails until `publish` returns.
- **No** migration, CLI, portal or dispatcher change.
- **Shortcut (documented):** waiver and control edits do not republish; the
  status catches up on the next attestation or approval.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 `fides/gate` is posted next to an unchanged `fides/compliance`; success only when the gate approves | `TestSinkGateStatus` and `TestSinkComplianceUnchanged` (GitHub and GitLab fakes) | pre-merge |
| O2 a failing `fides/gate` names failed controls, missing evidence and a missing human approval | `TestGateDescription` and the `verdict` subtest of `TestIntegrationPublishGate` | pre-merge |
| O3 an attestation or a recorded approval republishes `fides/gate` | `TestIntegrationAttestationEnqueuesTrailChanged` and `TestIntegrationApprovalEnqueuesTrailChanged` | pre-merge |
| O4 concurrent deliveries cannot post an older verdict last | the `serialised` and `commit` subtests of `TestIntegrationPublishGate` | pre-merge |
| O5 `fides/gate` can be switched off; `fides/compliance` keeps working | `TestSinkWithoutGate` and the reviewed `main.go` line | pre-merge |
| O6 UPGRADING tells users to move branch protection to `fides/gate` | `docs/UPGRADING.md` top section, markdownlint clean | pre-merge |
| O7 a real commit on a connected repo shows `fides/gate` matching the trail's change gate | Post-merge 1, owner's OK | post-merge |

## Steps

1. **Sink.** `pkg/gitstatus/sink.go`:
   - `:14-15`: add `TrailChangedEventType = "trail.changed"` beside
     `EventType`.
   - After `:35`: `GateResult{Approved bool; Trails, Held, Failed, Missing, NoApproval int}`
     and
     `type GatePublisher func(ctx context.Context, orgID, trailID uuid.UUID, publish func(GateResult) error) error`.
   - `:37-42`: exported field `Gate GatePublisher` on `Sink` (nil = off).
     `NewSink` keeps its signature.
   - `:62-107` `Deliver`: `EventType` → today's path, byte for byte in
     effect (`:100-106`). `TrailChangedEventType` → return nil when
     `s.Gate` is nil; else the same payload parse and trail/repo/provider
     resolution (`:66-98`, shared), then
     `s.Gate(ctx, ev.OrgID, trailID, func(g GateResult) error { return PostStatus(… Verdict{Compliant: g.Approved, Context: "fides/gate", Description: gateDescription(g), TargetURL: <as :104>}) })`,
     returning its error. Other types → nil.
   - After `:123`: `gateDescription(GateResult) string`:
     `Fides: change gate approved`; else `Fides gate on hold`, plus
     `(<Held> of <Trails> trails)` after a space when `Trails > 1`, then a
     colon, a space and the non-empty parts `<n> failed control(s)`,
     `<n> control(s) missing evidence`, `<n> trail(s) without human approval`,
     separated by a comma and a space.
   - `pkg/gitstatus/gitstatus_test.go` (after `:216`), tests first:
     - `TestSinkGateStatus`: table over GitHub and GitLab `httptest`
       servers recording each request's context, state and description
       (body fields as in `TestPostGitHubStatus` `:54-86` and
       `TestPostGitLabStatus` `:88-117`). A `trail.changed` event with a
       fake `Gate` returning
       `{Approved: false, Trails: 1, Held: 1, Failed: 1, NoApproval: 1}`
       makes exactly one request: `fides/gate`, `failure` (GitHub) /
       `failed` (GitLab), description
       `Fides gate on hold: 1 failed control(s), 1 trail(s) without human approval`.
       With `{Approved: true, Trails: 1}`: `success`,
       `Fides: change gate approved`.
     - `TestSinkComplianceUnchanged`: with a `Gate` set, a
       `compliance.evaluated` event makes exactly one request,
       `fides/compliance`, state from the payload, and never calls `Gate`.
     - `TestSinkWithoutGate`: nil `Gate`: `trail.changed` makes no request;
       `compliance.evaluated` still makes its one request.
     - `TestSinkGateErrorFails`: a `Gate` error is returned by `Deliver`
       and no request is made (fail closed).
     - `TestGateDescription`: approved; each part alone; all three; the
       multi-trail prefix; length ≤ 140 for large counts.
   → verify by `go test -count=1 ./pkg/gitstatus/ -run 'TestSink|TestGateDescription' -v`.
   Red: before the change the command fails to build (`Gate`,
   `GateResult`, `TrailChangedEventType` undefined).
   Deps: none
   Traps:
   - Reuse `fakeLoader` (`gitstatus_test.go:161-172`); `APIBase` is the
     `httptest` URL and the repo host must equal `ProviderConfig.Host`.
   - Do not touch `descriptionFor` (`:118-123`) or the `fides/compliance`
     verdict.
   - No `pkg/api` import in `pkg/gitstatus` (cycle:
     `pkg/api/attest_fetch.go:92`).
   Skills: none

2. **Gate publisher.** `pkg/api/change_gate.go`, append after `:218`:
   `func (s *Server) PublishGate(ctx context.Context, orgID, trailID uuid.UUID, publish func(gitstatus.GateResult) error) error`:
   - `db.WithOrgScope(ctx, s.DB, orgID.String(), func(tx *sql.Tx) error { … })`;
     inside, `q := db.WithQuerier(ctx, tx)`.
   - Read `COALESCE(git_repository,''), COALESCE(git_commit,'')` of
     `trailID`; no row or empty commit → return nil (nothing to gate);
     `gitstatus.ParseRepo` error → return it.
   - `SELECT pg_advisory_xact_lock(hashtextextended('gate-status:' || lower($1), 0))`
     with the commit.
   - `SELECT t.id, t.flow_id, COALESCE(t.git_repository,'') FROM trails t JOIN flows f ON f.id = t.flow_id WHERE f.org_id = $1 AND lower(t.git_commit) = lower($2) ORDER BY t.flow_id, t.created_at DESC, t.id DESC`;
     read every row, check `rows.Err()`, close; then keep the first trail per
     flow whose repository parses to the same host and path (case-insensitive
     host).
   - For each kept trail: `computeChangeGate(q, orgID, id)`; sum into
     `GateResult` (`Trails`++, `Held`++ when not `approved`,
     `Failed += len(failed)`, `Missing += len(missing_evidence)`,
     `NoApproval`++ when `approvals.human_approvers == 0`). A failed type
     assertion returns an error (fail closed). `Approved = Held == 0 && Trails > 0`.
   - `return publish(result)`.
   New `pkg/api/gate_status_integration_test.go`, `TestIntegrationPublishGate`,
   helper `publishOnce(t, f, trail) gitstatus.GateResult`. Setup: archive the
   fixture control (`UPDATE controls SET archived = true WHERE org_id = $1`,
   `f.own["org"]`) and insert one control requiring types `sast` and `unit`.
   Each subtest uses fresh trails with its own 40-hex commit
   (`fmt.Sprintf("%040x", n)`) on repository
   `https://github.com/acme/app.git`. Subtests, each runnable alone:
   - **verdict:** trail R: non-compliant `sast`, no `unit`, no approval →
     `{Approved: false, Trails: 1, Held: 1, Failed: 1, Missing: 1, NoApproval: 1}`.
     Trail G (own commit): compliant `sast` and `unit` and a `session`
     approval → `{Approved: true, Trails: 1}`.
   - **serialised:** trail G2 green as above. Goroutine A runs
     `PublishGate` whose `publish` records its result, signals `entered`
     and blocks on `release`. Assert A got `Approved: true`. Insert a
     non-compliant `unit` attestation on G2 (committed, plain SQL). Start
     goroutine B. Poll
     `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`
     until 1 (timeout 10 s, fail otherwise), and assert B's `publish` has
     not run. Close `release`; B's `publish` runs and gets
     `Approved: false`.
   - **commit:** flows F1 and F2 (new, `f.own["org"]`), trail T1 in F1
     green, trail T2 in F2 failing, same commit and repository (T2 with the
     scp form `git@github.com:acme/app.git` to prove parsing) →
     `{Approved: false, Trails: 2, Held: 1}`, from either trail. Then a
     newer trail T3 in F2, same commit, green → `{Approved: true, Trails: 2}`.
     A trail with the same commit on another repository is not counted.
   → verify by
   `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$' -v -timeout 30m`,
   and check the output has `--- PASS` for each of the three subtests (not
   `SKIP`).
   Red: before `PublishGate` exists the file fails to build. Then, with the
   lock line removed, run
   `-run '^TestIntegrationPublishGate$/^serialised$'` alone: it fails (the
   `pg_locks` poll times out because B never waits, or B publishes `true`).
   Record both.
   Deps: 1
   Traps:
   - Reuse `newRouteAuthFixture(t)` (`pkg/api/auth_routes_integration_test.go:64`):
     `f.pool`, `f.server`, `f.own` (`:54-62`), `FIDES_RLS_ENABLED=false`. It
     seeds a control requiring type `fixture` (`:177`): archive it, or every
     trail reads as missing evidence. Name tests `TestIntegration…` so CI's
     `-run 'Integration|EndToEnd'` (`.github/workflows/go-build.yml:219`)
     selects them.
   - The gate uses `bool_and(is_compliant)` per type (`change_gate.go:19-20`):
     one failing attestation of a type fails it for good on that trail. Green
     trails get only compliant attestations; never "fix" a red trail by
     adding a passing one.
   - Insert attestations and approvals with plain SQL (`mustExec`), so no SoD
     side effects and no events are needed here.
   - `PublishGate` must not call `handleChangeGate` or
     `emitSegregationOfDutiesAttestation` (`:240-245`): it is read-only.
   - Lock prefix `gate-status:` is distinct from `attestation-chain:`
     (`pkg/api/attestation_chain.go:72`).
   - One transaction is one connection: close each result set before the
     next query, as `computeChangeGate` does (`:46-51`).
   Skills: none

3. **`trail.changed` producers.**
   - `pkg/api/attestation_chain.go:120-130` (`insertAttestation`, after the
     existing `compliance.evaluated` block, which stays as is): when
     `os.Getenv("FIDES_EVENTS_ENABLED") == "true"`, resolve the org
     (`*ingestOrg` when non-nil, else
     `SELECT f.org_id FROM trails t JOIN flows f ON f.id = t.flow_id WHERE t.id = $1`
     on `tx`) and call
     `events.Enqueue(ctx, tx, org, gitstatus.TrailChangedEventType, map[string]any{"trail_id": att.TrailID.String(), "cause": "attestation"})`;
     return any error (rolls the attestation back).
   - `pkg/api/approvals.go:183-190` (`handleRecordApproval`): open
     `tx, err := db.BeginTx(r.Context(), s.DB, nil)`, `defer tx.Rollback()`,
     run the existing upsert on `tx`, then, when events are enabled,
     `events.Enqueue(r.Context(), tx, p.OrgID, gitstatus.TrailChangedEventType, map[string]any{"trail_id": trailID.String(), "cause": "approval"})`,
     then `tx.Commit()`; any error → `internalError(w, err)` and return.
     Only after the commit, the SoD refresh (`:196-201`) as today.
   - In `pkg/api/gate_status_integration_test.go`:
     - `TestIntegrationAttestationEnqueuesTrailChanged`: after the fixture,
       `t.Setenv("FIDES_EVENTS_ENABLED", "true")`. On a green trail (setup as
       step 2), `publishOnce` → `Approved: true`. Call
       `f.server.appendAttestation(ctx, &models.Attestation{… TypeName: "unit", Name: "branch-protection", IsCompliant: false}, nil, attestationEvidence{})`
       (the branch-protection shape, `ingestOrg=nil`). Assert exactly one
       `integration_events` row with `event_type = 'trail.changed'`,
       `org_id = f.own["org"]`, `payload->>'trail_id'` = the trail, and no
       new `compliance.evaluated` row. `publishOnce` → `Approved: false`.
     - `TestIntegrationApprovalEnqueuesTrailChanged`: events enabled;
       `POST /api/v1/trails/<trail>/approvals` with `{"reason":"gate test"}`
       and `f.sessions[auth.RoleWriter]` via `serveMutation(…, 201, "")` →
       one `trail.changed` row for the trail with `cause = approval` and no
       `approved_by` key. Then add
       `ALTER TABLE integration_events ADD CONSTRAINT fixture_fail_trail_changed CHECK (event_type <> 'trail.changed')`,
       POST an approval on a second trail → 500, and
       `SELECT count(*) FROM trail_approvals WHERE trail_id = $1` is 0.
   → verify by the step 2 command with
   `-run '^TestIntegration(Attestation|Approval)EnqueuesTrailChanged$'`.
   Red: before the change, the attestation test finds 0 `trail.changed`
   rows and the approval test finds 0 rows, and with the constraint the
   approval still commits (count 1).
   Deps: 1, 2
   Traps:
   - The fixture sets `FIDES_EVENTS_ENABLED=false`
     (`auth_routes_integration_test.go:110`); set `true` after it returns.
   - `db.BeginTx` (`pkg/db/scope.go:37-47`) uses the pinned `*sql.Conn` under
     RLS; `s.q` is not a transaction (`pkg/api/server.go:370-375`). Use the
     `tx` for the upsert, the enqueue and nothing else; the SoD refresh calls
     `appendAttestation`, which opens its own transaction on the same pinned
     connection, so it must run after `Commit`.
   - The forced-failure constraint pattern is the one at
     `pkg/api/recording_idempotency_integration_test.go:118-120`.
   - Event-counting tests that must stay green:
     `recording_idempotency_integration_test.go:116`, `:125` (artifact
     events, unaffected), `:231` (filters by type), `rls_e2e_test.go:316-329`
     (revoked outbox insert: attestation ingest must still fail).
   - Do not reuse `compliance.evaluated` (Slack `pkg/slack/slack.go:97`, GRC
     `pkg/servicenow/grc.go:110`). Payload carries no identity (catch-all
     webhooks, `pkg/webhooks/loader.go:43`).
   Skills: none

4. **Wiring.** `cmd/server/main.go:219-230`: build the git-status sink into
   `gs` before the `sinks` slice; `gs.Gate = server.PublishGate` unless
   `os.Getenv("FIDES_GITSTATUS_GATE") == "false"`; put `gs` where `:222` is.
   One-line why comment.
   → verify by `go build ./... && go vet ./...`.
   Deps: 1, 2
   Traps:
   - `server` is the `*api.Server` built at `:168`.
   - Keep the sink name `git-commit-status` (`sink.go:53`): the dispatcher
     freezes sink names per event (`docs/UPGRADING.md:80-86`).
   Skills: none

5. **Docs.**
   - `docs/UPGRADING.md`, new top section above `## Admission webhook`
     (`:10`), `## Gate verdict commit status`: Fides also posts `fides/gate`,
     the change-gate verdict of the commit (every flow's newest trail for the
     commit must pass: controls, evidence, waivers, a human approval);
     `fides/compliance` is unchanged and will be retired in a later release;
     move branch protection to require `fides/gate` once one commit shows it;
     a flow that should not gate merges must not record `git_commit`, or must
     pass; `FIDES_GITSTATUS_GATE=false` turns it off; waiver and control
     edits refresh it on the next attestation or approval; the new
     `trail.changed` event reaches catch-all webhooks and SIEM forwarders.
   - `docs/features.md:390-392` and `web/features.md:378-380` (Git providers
     bullet): both contexts, the commit rule and the switch.
   - `docs/features.md:225-233` and `web/features.md` `### Outbound event delivery`
     (`:222`): every attestation and approval commits a `trail.changed`
     event (trail id and cause only).
   → verify by
   `markdownlint-cli2 docs/UPGRADING.md docs/features.md web/features.md`
   (0 errors) and `scripts/check-docs-web-parity.sh` (exit 0).
   Deps: none
   Traps: `docs/UPGRADING.md` has no `web/` twin; `features.md` has one.
   Skills: none

6. **Gates** (manager). `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   gosec
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   integration on `postgres:15-alpine -c fsync=off` at port 55474 with
   `FIDES_TEST_DB_DSN` set explicitly (keyword form),
   `go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v`,
   and grep the output for `--- PASS: TestIntegrationPublishGate`,
   `--- PASS: TestIntegrationAttestationEnqueuesTrailChanged` and
   `--- PASS: TestIntegrationApprovalEnqueuesTrailChanged` (a missing DSN
   skips them and exits 0); markdownlint on every changed `.md`.
   → verify by every command exiting 0 and the three PASS lines present.
   Deps: 1–5
   Traps: remove the container afterwards.
   Skills: none

## Post-merge

1. After the CI deploy to `sarc-aws`, only with the owner's OK: push a commit
   to a repository connected through `tenant_git_providers`, let its
   trail(s) attest, and confirm the commit shows `fides/gate` whose state
   matches `GET /api/v1/trails/{id}/change-gate` (`approved`) for its trail.
   Record an approval and confirm the status refreshes.
2. Open the follow-up issue: retire `fides/compliance` after users have moved
   branch protection (default-off switch for the old context first, then
   removal), and enqueue `trail.changed` on waiver and control edits.

## Tests

- `go test -count=1 ./pkg/gitstatus/ -v`: all pass, including the five new
  tests.
- Integration (step 2 command) with
  `-run '^(TestIntegrationPublishGate|TestIntegrationAttestationEnqueuesTrailChanged|TestIntegrationApprovalEnqueuesTrailChanged|TestMutationCredentialsIntegration|TestRecording(Idempotency|Attachments)Integration)$'`
  or the full CI pattern: all pass, with PASS lines (not SKIP).
- Step 6 gates: all exit 0.

## Rollback

- **First, either way:** tell users who made `fides/gate` a required check
  to switch branch protection back to `fides/compliance`. Both rollbacks
  stop new `fides/gate` statuses, so new commits would wait forever on the
  required check.
- Immediate, no code deploy: set `FIDES_GITSTATUS_GATE=false` and restart.
  `trail.changed` events are still enqueued and still reach catch-all
  webhooks and the Splunk/OTLP forwarders; the git-status sink ignores them.
- Full: revert the merge commit. No migration, no data to undo. Pending
  `trail.changed` events in the outbox are ignored by the reverted git-status
  sink (unknown type) and are still delivered to catch-all webhooks and the
  Splunk/OTLP forwarders (`cmd/server/main.go:231-245`).

## Deviations

1. Step 1: `gateDescription` cuts a description over 140 characters to 137
   plus `...`. The plan required at most 140 for large counts but did not
   say how. Real counts stay far below the limit.
2. Step 2: `PublishGate` compares the repository path case-insensitively as
   well as the host (the plan only said the host). This is stricter: a
   case variant of the same repository still counts toward the verdict.
3. Step 2 test: the fixture adds a second control, `gate-574-unit`
   (requires `unit`). A control with one failing and one missing type
   counts as failed, not missing (`change_gate.go:152-164`), so one
   control could never give `Missing=1`. As a result the `serialised`
   subtest expects `Failed: 2` for B.
4. Step 3 test: the forced-failure CHECK constraint is added `NOT VALID`,
   because Postgres checks a new constraint against existing rows and the
   first approval's `trail.changed` row is one of them.
5. Step 3: the approval upsert and enqueue sit in a helper,
   `recordApprovalTx` (`pkg/api/approvals.go`). Behaviour is as planned.
6. Step 6: `pkg/api/snapshot_rls_integration_test.go` counted 3 outbox
   events. It now counts 4 (`check(1, 4)`, `delivered != 4`,
   `check(2, 4)`), because an ingested attestation commits
   `trail.changed` as well as `compliance.evaluated`, as D2 intends. This
   file is not in `files:`, which needs a re-approved frontmatter edit.

7. Diff review r1 F1: creating a trail with a commit also enqueues
   `trail.changed` (new cause `trail`), in the create's transaction. It
   uses a new helper, `inTx`, which reuses the request's transaction or opens
   a READ COMMITTED one; `appendAttestation` now uses `inTx` too, with the
   same behaviour. This touches `pkg/api/server.go` (`handleCreateTrail`
   and the inbound webhook trail insert), which is not in `files:`.
8. Diff review r1 F2/F3: `GatePublisher` gets a `provider` argument. Trails
   are grouped by the new `Repo.StatusKey(provider)`: the lower-cased host
   plus the full path for GitLab, or `owner/repo` for the other providers,
   exactly what each client posts to. This replaces the host-and-path match
   of Deviation 2. `matchProvider` compares hosts case-insensitively, which
   also applies to `fides/compliance`, so a mixed-case remote now gets that
   status where it was skipped before.
9. Diff review r1 F5: `ParseRepo` returns an error instead of panicking on an
   scp-style remote with no `:` after the `@`. This touches
   `pkg/gitstatus/gitstatus.go`, which is not in `files:`.
10. Diff review r1 F6: `PublishGate` runs in `gateScope`, which is
    `WithOrgScope` with `sql.LevelReadCommitted`. I did not change
    `WithOrgScope` itself, because its 17 other callers do not need it.
11. Diff review r1 F4: the cross-tenant overwrite is handled in the docs, not
    in code (see Review triage).

## Evidence

- 1 red: `go test -count=1 ./pkg/gitstatus/ -run 'TestSink|TestGateDescription' -v` → FAIL fides/pkg/gitstatus [build failed] (undefined: GateResult, TrailChangedEventType)
- 1: `go test -count=1 ./pkg/gitstatus/ -run 'TestSink|TestGateDescription' -v` → ok fides/pkg/gitstatus; PASS TestSinkGateStatus, TestSinkComplianceUnchanged, TestSinkWithoutGate, TestSinkGateErrorFails, TestGateDescription
- 1: pkg/gitstatus/sink.go
- 2 red: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$' -v -timeout 30m` → FAIL fides/pkg/api [build failed] (g.server.PublishGate undefined)
- 2 red: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$/^serialised$' -v -timeout 30m` with the lock statement replaced by `SELECT $1::text` → FAIL: B is not waiting on the gate lock (0 waiters)
- 2: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$' -v -timeout 30m` → ok; PASS verdict, serialised, commit
- 2: pkg/api/gate_status_integration_test.go
- 3 red: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegration(Attestation|Approval)EnqueuesTrailChanged$' -v -timeout 30m` → FAIL: trail.changed events = 0, want 1; approval trail.changed events = 0, want 1
- 3: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegration(Attestation|Approval)EnqueuesTrailChanged$|^TestIntegrationPublishGate$|^TestMutationCredentialsIntegration$|^TestRecording(Idempotency|Attachments)Integration$' -v -timeout 30m` → ok; all six PASS
- 4: `go build ./... && go vet ./...` → exit 0
- 5: `markdownlint-cli2 docs/UPGRADING.md docs/features.md web/features.md` → Summary: 0 error(s)
- 5: `scripts/check-docs-web-parity.sh` → docs/ and web/ document the same sections (exit 0)
- 6: `go build ./... && go vet ./... && go test -p 1 -count=1 ./...` → exit 0, 32 packages ok
- 6: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` → exit 0, Issues: 0
- 6: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v` → exit 0, 59 PASS, 0 FAIL, 0 SKIP, including the three new TestIntegration tests
- O1: `go test -count=1 ./pkg/gitstatus/ -run 'TestSinkGateStatus|TestSinkComplianceUnchanged' -v` → PASS (GitHub and GitLab)
- O2: `go test -count=1 ./pkg/gitstatus/ -run TestGateDescription -v` → PASS; TestIntegrationPublishGate/verdict → PASS
- O3: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegration(Attestation|Approval)EnqueuesTrailChanged$' -v` → PASS
- O4: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$' -v` → PASS serialised, commit
- O5: `go test -count=1 ./pkg/gitstatus/ -run TestSinkWithoutGate -v` → PASS
- O6: docs/UPGRADING.md

- 1: `go test -count=1 ./pkg/gitstatus/ -v` → ok fides/pkg/gitstatus; PASS includes TestParseRepo (malformed scp remotes), TestStatusKey, TestSinkGateMixedCaseHost
- 3 red: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationTrailCreationEnqueuesTrailChanged$' -v` with the trail-creation enqueue replaced by `return nil` → FAIL: trail creation trail.changed events = 0, want 1
- 2 red: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$/^commit$' -v` with the parser's colon check removed → panic: runtime error: slice bounds out of range [:-1]
- 2 red: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegrationPublishGate$/^serialised$' -v` with the lock statement replaced (filtered pg_locks query) → FAIL: B is not waiting on the gate lock (0 waiters)
- 2: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 ./pkg/api/ -run '^TestIntegration(PublishGate|AttestationEnqueuesTrailChanged|ApprovalEnqueuesTrailChanged|TrailCreationEnqueuesTrailChanged)$' -v` (fresh container) → ok; all PASS, subtests verdict, serialised, commit
- 6: `go build ./... && go vet ./... && go test -p 1 -count=1 ./...` → exit 0, 32 packages ok
- 6: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` → exit 0, Issues: 0
- 6: `FIDES_TEST_DB_DSN='host=localhost port=55474 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 -timeout 30m ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v` → exit 0, 60 PASS, 0 FAIL, 0 SKIP, the four gate TestIntegration tests PASS
- 5: `markdownlint-cli2 docs/UPGRADING.md docs/features.md web/features.md` → Summary: 0 error(s); `scripts/check-docs-web-parity.sh` → exit 0

## Review triage

- codex r1: 7 findings
- codex r1 F1 [blocker] attestation producers with `ingestOrg=nil` (branch protection, CRA filings, flags) never emit `compliance.evaluated`, others discard enqueue errors, so `fides/gate` can stay green => fixed (plan: D2 reworked, `trail.changed` enqueued in `insertAttestation` for every producer in the row's transaction, fail closed; step 3 test writes a nil-org branch-protection-shaped failing attestation on a green trail and sees the event and a red gate; `compliance.evaluated` untouched)
- codex r1 F2 [blocker] approval upsert and outbox enqueue run through `s.q` (pool or pinned conn, not a tx) and can commit apart => fixed (plan: step 3 runs upsert and enqueue in one `db.BeginTx` transaction, commits before the SoD refresh; test forces enqueue failure with a CHECK constraint and asserts no approval row)
- codex r1 F3 [blocker] two trails on one repository and SHA post conflicting verdicts to one context => fixed (plan: new D5, verdict per commit over the newest trail of each flow with the same commit and parsed repository, success only if all approve; lock keyed by commit; `commit` subtest covers opposite verdicts, scp/https forms, a superseding re-run and another repository)
- codex r1 F4 [blocker] the verdict test cannot reach green because `bool_and` keeps an earlier failure => fixed (plan: separate trails for red and green, red trail has one failing and one missing type so `Missing` is nonzero, trap added; fixture control archived)
- codex r1 F5 [blocker] the O4 test can pass without proving freshness or lock waiting => fixed (plan: `serialised` subtest seeds a green approved trail, asserts A got green, commits a failure, proves B waits via `pg_locks`, then B gets red; lock-removed red runs that subtest alone)
- codex r1 F6 [blocker] a gate failure retries the whole delivery and can overwrite a newer `fides/compliance` with an older payload => fixed (plan: gate rides its own `trail.changed` event, so its deliveries and retries are separate rows; `TestSinkComplianceUnchanged` proves `compliance.evaluated` never calls the gate)
- codex r1 F7 rollback only warns for the full revert and wrongly says pending events reach catch-all webhooks only => fixed (plan: Rollback changes branch protection first for both paths and names the Splunk/OTLP forwarders)
- codex-diff r1: 8 findings
- codex-diff r1 F1 [blocker] a new trail that supersedes a passing run does not refresh the gate => fixed (pkg/api/server.go: trail create and inbound-webhook trail insert enqueue `trail.changed` in their transaction when a commit is set; TestIntegrationTrailCreationEnqueuesTrailChanged covers an evidence-less re-run turning a green commit red)
- codex-diff r1 F2 [blocker] gate provider routing matches hosts case-sensitively while aggregation does not => fixed (pkg/gitstatus/sink.go: `matchProvider` uses `strings.EqualFold`; TestSinkGateMixedCaseHost delivers from a mixed-case trail)
- codex-diff r1 F3 [blocker] the aggregation key differs from the provider's repository key (owner/repo for GitHub, Bitbucket, Azure) => fixed (pkg/gitstatus/gitstatus.go: `Repo.StatusKey(provider)` used for both grouping and the event trail, with the provider passed through `GatePublisher`; TestStatusKey and the deep-path case in the `commit` subtest)
- codex-diff r1 F4 [blocker] two tenants on one repository and SHA overwrite each other's required gate => fixed (docs/UPGRADING.md, docs/features.md, web/features.md: a repository is connected to one tenant only. Smallest safe choice: a post needs that tenant's own provider token with status-write on the repository, so no tenant gains a capability it lacks; pooling evidence across orgs would cross the RLS boundary; per-tenant contexts would break the single required check name)
- codex-diff r1 F5 [blocker] `ParseRepo` can panic on a malformed scp remote stored on another trail => fixed (pkg/gitstatus/gitstatus.go: error instead of an out-of-range slice; TestParseRepo malformed cases and a malformed trail in the `commit` subtest; red was a panic)
- codex-diff r1 F6 the publishing transaction does not set READ COMMITTED explicitly => fixed (pkg/api/change_gate.go: `gateScope` begins with `sql.LevelReadCommitted`)
- codex-diff r1 F7 the serialisation test counts every ungranted advisory lock in the cluster => fixed (pkg/api/gate_status_integration_test.go: filters `pg_locks` by the current database and the classid/objid of this commit's gate key)
- codex-diff r1 F8 the code commit added `snapshot_rls_integration_test.go` to `files:` without a recorded approval => fixed (5c1434f)
