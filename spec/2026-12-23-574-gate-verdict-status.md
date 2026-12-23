---
status: approved
issue: 574
intent: intent/2026-12-23-574-gate-verdict-status.md
---

# Spec: Publish the gate verdict as a commit status

## Design

### Decisions (owner-approved, from the lead's recommendations)

- **D1. A parallel `fides/gate` context.** `fides/compliance` stays exactly
  as it is. A second status, context `fides/gate`, carries the change-gate
  verdict for the trail, computed by the existing `computeChangeGate`
  (`pkg/api/change_gate.go:15-218`). It is `success` when the gate's
  `approved` is true (`:183`), and the provider's failure state otherwise.
  The description gives a short reason: failed controls, controls missing
  evidence, no human approval.
  - **No pending state.** The gate has none: missing evidence and a missing
    approval are both `recommendation: "hold"` (`:184-196`). Adding a third
    state would widen `Verdict` and all four provider clients
    (`pkg/gitstatus/gitstatus.go:69-105`) for no gate behaviour. Smallest safe
    option: a hold is a failure, which is what branch protection needs.
- **D2. Republished on every trail change, through the outbox.** The sink
  recomputes the gate at delivery time; it never trusts an event payload for
  the verdict. Triggers:
  - `compliance.evaluated` with a `trail_id`: already enqueued on every
    attestation (`pkg/api/attestation_chain.go:120-129`), on segregation of
    duties (`pkg/api/sod.go:206-210`), fetched attestations
    (`pkg/api/attest_fetch.go:206`) and ServiceNow
    (`pkg/api/servicenow_handlers.go:242`).
  - **New** `approval.recorded`, enqueued by `handleRecordApproval` after its
    insert (`pkg/api/approvals.go:183-190`). Needed because an approval does
    not always produce an event today: the SoD attestation is skipped while
    evidence is incomplete (`sod.go:160-170`) and when its verdict is
    unchanged (`sod.go:177-193`). Without it, the first human approval would
    leave `fides/gate` on "no human approval". Payload:
    `{"trail_id": "<uuid>", "role": "<approver|deployer>"}`, no identity.
  - Idempotent like the current sink: a commit status is keyed by commit and
    context on both providers, so a repeated post just restates the latest
    verdict. A retry of a delivery recomputes, so it posts the current
    verdict, not the one at enqueue time.
- **D3. On by default, with an off switch.** The new context is additive, so
  it breaks nothing and ships enabled. `FIDES_GITSTATUS_GATE=false` turns it
  off (read once in `cmd/server/main.go`, next to the existing
  `FIDES_EVENTS_ENABLED` check at `:219`). No per-tenant setting: there is no
  status-selection column in `tenant_git_providers`, and adding one means a
  migration for a switch nobody asked to vary per tenant. Retiring
  `fides/compliance` is a later issue, named in Post-merge and in
  `docs/UPGRADING.md`.
- **D4. Every provider the sink supports.** The gate status goes through the
  same `PostStatus` (`pkg/gitstatus/clients.go:18-31`), so GitHub, GitLab,
  Bitbucket and Azure DevOps all get it. Tests cover GitHub and GitLab with
  `httptest` servers, no network.

### Concurrency: per-trail serialisation (part of D2)

Recomputing at delivery time is order-independent for one dispatcher, which
claims one delivery at a time (`pkg/events/dispatcher.go:102-116`). With more
than one replica (`charts/fides/values.yaml:8` sets `replicaCount`, so it can
be raised), two dispatchers can deliver two events for the same trail at once:

1. Replica A computes `success` (all controls pass so far).
2. A failing attestation commits; replica B computes `failure` and posts it.
3. Replica A posts its older `success` last. Branch protection passes.

So the compute and the post run under a transaction-scoped advisory lock per
trail, the pattern `attestation_chain.go:72` already uses:
`SELECT pg_advisory_xact_lock(hashtextextended('gate-status:' || $1::text, 0))`.
A second delivery waits until the first has posted, then reads committed state
again (Postgres READ COMMITTED takes a new snapshot per statement). The event
is committed with its cause (same transaction), so a delivery that sees the
event also sees the change. The lock is held across one HTTP call, bounded by
the sink client's 10-second timeout (`sink.go:48`), on one pooled connection
per in-flight delivery.

### Shape of the change

- **`pkg/gitstatus`** stays free of `pkg/api` (which already imports it,
  `pkg/api/attest_fetch.go:92`). It gets:
  - `GateResult{Approved bool; Failed, Missing, HumanApprovers int}`;
  - `GatePublisher func(ctx, orgID, trailID uuid.UUID, publish func(GateResult) error) error`;
  - an exported `Sink.Gate GatePublisher` field; nil means off, and the sink
    then behaves exactly as today;
  - `ApprovalEventType = "approval.recorded"`;
  - `Deliver`: for `compliance.evaluated` it posts `fides/compliance` as now,
    then `fides/gate`; for `approval.recorded` it posts `fides/gate` only.
    Repository, commit and provider are resolved once, as today
    (`sink.go:78-98`). Any error returns, so the dispatcher retries.
  - `gateDescription(GateResult) string`: `Fides: change gate approved`, or
    `Fides gate on hold:` and a space, followed by the non-empty parts of
    `<n> failed control(s)`, `<n> control(s) missing evidence`,
    `no human approval`, joined by a comma and a space. Always under GitHub's 140-character
    limit.
- **`pkg/api`** gets `(*Server).PublishGate`, a `GatePublisher`, appended to
  `change_gate.go`: `db.WithOrgScope` (`pkg/db/scope.go:91`) → advisory lock
  → `computeChangeGate(db.WithQuerier(ctx, tx), …)` → map the result to
  `GateResult` → `publish`. It calls only `computeChangeGate`, which reads;
  it does **not** emit the SoD attestation that `handleChangeGate` does
  (`:243`).
- **`cmd/server/main.go:222`**: build the sink into a variable and set
  `Gate = server.PublishGate` unless `FIDES_GITSTATUS_GATE=false`.

## Alternatives rejected

- **Change `fides/compliance` to the gate verdict.** Breaks every branch
  protection rule that relies on today's meaning, in one step. The issue asks
  for a parallel context first.
- **Put the verdict in the event payload at enqueue time.** The verdict would
  be stale by delivery, retries would replay a stale verdict, and every
  enqueue site would have to compute the gate inside its own transaction.
- **Re-implement the gate in `pkg/gitstatus`.** Two evaluations drift; the
  owner asked to reuse `computeChangeGate`.
- **Move `computeChangeGate` into a shared package.** A large move of
  `*Server` helpers for no behaviour gain; a function value injected from
  `main.go` does the same with no move.
- **Republish on approvals via the SoD event only.** Misses the incomplete
  and unchanged cases (D2).
- **Reuse `compliance.evaluated` for approvals.** Slack posts every
  `compliance.evaluated` (`pkg/slack/slack.go:97`) and the ServiceNow GRC sink
  acts on it (`pkg/servicenow/grc.go:110`); an approval is not a compliance
  result, so those sinks would emit noise.
- **A per-tenant switch.** Needs a migration and API/CLI surface; nothing
  asks to vary it per tenant (D3).
- **A pending state.** See D1.
- **Accept the multi-replica race.** It can publish `success` after a failing
  attestation; a merge gate must not.

## Risks

- **Held connection.** The lock transaction spans one provider call (≤10 s).
  The dispatcher delivers one event at a time per replica, so at most one
  connection per replica is held this way. Low.
- **Lock waits.** A second delivery for the same trail waits up to that call
  plus the gate's queries; its lease is 1 minute
  (`dispatcher.go:46`). Low.
- **Gate not refreshed on waiver or control edits.** Creating a waiver or
  archiving a control changes the gate without an event on the trail.
  The status refreshes on the next attestation or approval. Shortcut, noted
  in the code and the docs; a follow-up can enqueue on those changes.
- **New event type for webhooks.** Subscribers with an empty `event_types`
  list get `approval.recorded`. Additive; documented in `docs/features.md`.
- **Users keep requiring `fides/compliance`.** Nothing changes for them until
  they switch; UPGRADING says to.
- **Host:** server on `sarc-aws`, after the CI deploy. No migration.

## Verification

- O1: `pkg/gitstatus` unit tests with GitHub and GitLab `httptest` servers:
  a `compliance.evaluated` event posts `fides/compliance` (state from the
  payload, as today) and `fides/gate` (state from the fake gate);
  approved → `success`, not approved → `failure` / `failed`.
- O2: unit test of `gateDescription` for each part and the approved case,
  plus the posted description in the sink test; integration test of
  `PublishGate` mapping a trail with a failing control and no approval to
  `Failed=1`, `HumanApprovers=0`, `Approved=false`.
- O3: unit test that `approval.recorded` posts only `fides/gate`; integration
  test that `POST /api/v1/trails/{id}/approvals` with `FIDES_EVENTS_ENABLED=true`
  writes one `approval.recorded` row in `integration_events`.
- O4: integration test that two concurrent `PublishGate` calls for one trail
  never run `publish` at the same time, and that the second sees a change
  committed while the first held the lock.
- O5: unit test that a sink with a nil `Gate` posts only `fides/compliance`;
  the `main.go` switch is one reviewed line, covered by `go build`/`go vet`.
- O6: `docs/UPGRADING.md` top section, markdownlint clean.
- O7: post-merge, with the owner's OK: a commit on a connected repository
  shows `fides/gate`, and its state matches
  `GET /api/v1/trails/{id}/change-gate` for that trail.
