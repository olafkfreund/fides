---
status: approved
issue: 574
intent: intent/2026-12-23-574-gate-verdict-status.md
---

# Spec: Publish the gate verdict as a commit status

Revision r2: reworked after codex plan review r1 (F1, F3, F6 change the
design; see the plan's Review triage). Back to `draft` for re-approval.

## Design

### Decisions (owner-approved D1–D4, refined in r2; D5 new in r2)

- **D1. A parallel `fides/gate` context.** `fides/compliance` stays exactly
  as it is: same event, same payload source, same description, same
  delivery. A second status, context `fides/gate`, carries the change-gate
  verdict of the **commit** (D5), built from the existing `computeChangeGate`
  (`pkg/api/change_gate.go:15-218`) per trail. It is `success` only when
  every counted trail's `approved` is true (`:183`), and the provider's
  failure state otherwise. The description gives a short reason: failed
  controls, controls missing evidence, trails without a human approval.
  - **No pending state.** The gate has none: missing evidence and a missing
    approval are both `recommendation: "hold"` (`:184-196`). A third state
    would widen `Verdict` and all four provider clients
    (`pkg/gitstatus/gitstatus.go:69-105`) for no gate behaviour. A hold is a
    failure, which is what branch protection needs.
- **D2. Republished on every gate input change, through the outbox, as its
  own event.** A new event type, `trail.changed`, payload
  `{"trail_id": "<uuid>", "cause": "attestation" | "approval"}` (no identity),
  is the only trigger for `fides/gate`. `compliance.evaluated` keeps
  triggering only `fides/compliance`.
  - **Attestations:** enqueued inside `insertAttestation`
    (`pkg/api/attestation_chain.go:56-132`), the single writer every
    producer goes through (`appendAttestation`, `:39-53`), in the same
    transaction as the row. That covers the producers that never emit
    `compliance.evaluated` because they pass `ingestOrg=nil`:
    branch protection (`pkg/api/branch_protection.go:82-89`), CRA filings
    (`pkg/api/cra_filings.go:282`), flag changes (`pkg/api/flags.go:103`);
    and those that discard their enqueue error: fetched attestations
    (`pkg/api/attest_fetch.go:185`, `:206`), ServiceNow
    (`pkg/api/servicenow_handlers.go:228`, `:242`), SoD (`pkg/api/sod.go:195`,
    `:207`). The org is `ingestOrg` when set, else read from the trail's flow
    in the same transaction. An enqueue failure rolls the attestation back
    (fail closed, as ingest already does). Producers' own
    `compliance.evaluated` calls are left exactly as they are.
  - **Approvals:** `handleRecordApproval` runs its upsert
    (`pkg/api/approvals.go:183-190`) and the `trail.changed` enqueue in one
    transaction opened with `db.BeginTx` (`pkg/db/scope.go:37-47`, on the
    request's pinned connection under RLS), commits, and only then runs the
    SoD refresh (`:196-201`). Today `s.q` is the pool or a pinned
    `*sql.Conn`, not a transaction (`pkg/api/server.go:370-375`,
    `pkg/api/auth_middleware.go:191-198`), so two separate statements could
    commit apart. Needed because an approval does not always produce an
    attestation: SoD is skipped while incomplete (`sod.go:160-170`) and when
    unchanged (`sod.go:177-193`).
  - **Independent retries.** Because the gate rides its own event, its
    deliveries are separate rows in `integration_event_deliveries` from the
    `compliance.evaluated` ones (`pkg/events/dispatcher.go:84-100`). A failed
    gate post never re-runs a `fides/compliance` post, so an older
    compliance payload cannot overwrite a newer one.
  - **Idempotent:** a status is keyed by commit and context, and the sink
    recomputes at delivery time, never from the payload, so a repeat or a
    retry posts the current verdict.
- **D3. On by default, with an off switch.** Additive, so enabled.
  `FIDES_GITSTATUS_GATE=false` stops `fides/gate` posts (read in
  `cmd/server/main.go`, next to `FIDES_EVENTS_ENABLED` at `:219`).
  `trail.changed` is still enqueued; the sink ignores it. No per-tenant
  switch (would need a migration). Retiring `fides/compliance` is a later
  issue (Post-merge, `docs/UPGRADING.md`).
- **D4. Every provider the sink supports.** Same `PostStatus`
  (`pkg/gitstatus/clients.go:18-31`): GitHub, GitLab, Bitbucket, Azure DevOps.
  Tests cover GitHub and GitLab with `httptest`, no network.
- **D5 (new, r2). The verdict is per commit, over the latest trail of each
  flow.** Trails are unique only per `(flow_id, name)`
  (`pkg/db/migrations/0001_init.sql:75-91`), so one repository and SHA can
  have several trails: re-runs (Fides' own publish re-runs suffix the trail
  name, #577) and several flows (build, deploy, scan). The provider keys a
  status by commit and context, so a per-trail post would let whichever
  trail posted last decide.
  - Counted trails: in the event's org, every trail whose `git_commit`
    equals the event trail's (case-insensitive) and whose `git_repository`
    parses (`gitstatus.ParseRepo`) to the same host and path; of those, the
    newest per flow (`created_at DESC, id DESC`).
  - `fides/gate` is `success` only when **every** counted trail is approved.
  - Why newest per flow: a re-run supersedes the failed run of the same
    pipeline, as a re-run's CI status does. It is not a bypass: the newer
    trail must itself pass every control with compliant evidence and carry
    a human approval.
  - Why all flows: each flow that recorded evidence for the commit is a gate
    the change has to pass; dropping one would let the lenient pipeline
    speak for the strict one.

### Concurrency: per-commit serialisation (part of D2/D5)

One dispatcher claims one delivery at a time
(`pkg/events/dispatcher.go:102-116`), but `replicaCount` can be raised
(`charts/fides/values.yaml:8`). Two replicas could compute concurrently and
the older verdict could be posted last (`success` after a failing
attestation). So `PublishGate` takes
`pg_advisory_xact_lock(hashtextextended('gate-status:' || lower($1), 0))` on
the **commit SHA**, the provider's key, before it reads the counted trails
and computes, and holds it until `publish` returns. A second delivery for the
same commit, from any of its trails, waits, then reads committed state
afresh (READ COMMITTED takes a new snapshot per statement). Every trigger is
committed with its cause, so a delivery that sees the event sees the change.
The lock spans one provider call, bounded by the sink client's 10-second
timeout (`pkg/gitstatus/sink.go:48`).

### Shape of the change

- **`pkg/gitstatus`** stays free of `pkg/api` (`pkg/api/attest_fetch.go:92`
  already imports `gitstatus`):
  - `TrailChangedEventType = "trail.changed"`;
  - `GateResult{Approved bool; Trails, Held, Failed, Missing, NoApproval int}`;
  - `type GatePublisher func(ctx context.Context, orgID, trailID uuid.UUID, publish func(GateResult) error) error`;
  - an exported `Sink.Gate GatePublisher` field; nil means `fides/gate` is
    off;
  - `Deliver`: `compliance.evaluated` → `fides/compliance` exactly as today;
    `trail.changed` → `fides/gate` only, when `Gate` is set. Repository,
    commit and provider resolution (`sink.go:78-98`) shared. Errors return,
    so the dispatcher retries that delivery alone.
  - `gateDescription(GateResult) string`: `Fides: change gate approved`; or
    `Fides gate on hold`, then `(<held> of <trails> trails)` when more than
    one trail counts, then a colon and the non-empty parts
    `<n> failed control(s)`, `<n> control(s) missing evidence`,
    `<n> trail(s) without human approval`, comma-separated. Under GitHub's
    140-character limit.
- **`pkg/api`**:
  - `(*Server).PublishGate`, appended to `change_gate.go`: `db.WithOrgScope`
    → read the event trail's repository and commit → commit lock → select
    the counted trails (D5; read all rows and close before computing, one
    connection) → `computeChangeGate(db.WithQuerier(ctx, tx), …)` for each →
    sum into `GateResult` → `publish`. Read-only: it never emits the SoD
    attestation that `handleChangeGate` does (`:243`).
  - `insertAttestation` enqueues `trail.changed` (D2).
  - `handleRecordApproval` upsert and enqueue in one transaction (D2).
- **`cmd/server/main.go:222`**: build the sink into a variable, set
  `Gate = server.PublishGate` unless `FIDES_GITSTATUS_GATE=false`.

## Alternatives rejected

- **Change `fides/compliance` to the gate verdict.** Breaks every rule that
  relies on today's meaning in one step; the issue asks for a parallel
  context first.
- **Ride the gate on `compliance.evaluated` (r1 design).** Misses the
  producers that never emit it (codex r1 F1), and couples retries: a failed
  gate post re-ran the compliance post with an older payload (F6).
- **Patch each producer to emit an event.** Seven call sites, and the next
  producer forgets; the shared writer is one place, in the row's transaction.
- **Verdict in the payload at enqueue time.** Stale by delivery; retries
  replay it.
- **Re-implement or move `computeChangeGate`.** Two evaluations drift; a
  function value injected from `main.go` reuses it with no move.
- **Reuse `compliance.evaluated` for approvals.** Slack posts it
  (`pkg/slack/slack.go:97`) and the GRC sink acts on it
  (`pkg/servicenow/grc.go:110`).
- **One status per trail, or per flow (`fides/gate/<flow>`).** Per trail:
  the last post wins (F3). Per flow: branch protection would have to list
  dynamic context names.
- **All trails of the commit, ever.** A failed run could never be fixed by a
  re-run.
- **Lock per trail (r1).** Two trails of one commit would still race (F3).
- **A per-tenant switch; a pending state; accepting the replica race.** As
  in D3, D1 and the concurrency section.

## Risks

- **More outbox rows.** One `trail.changed` per attestation and approval, on
  top of today's events. Catch-all webhooks and the Splunk/OTLP forwarders
  (`cmd/server/main.go:231-245`) receive them. Additive; documented.
- **Attestation writes now depend on the outbox insert** for producers that
  were best-effort before. An outbox insert fails only when the database
  does, which fails the attestation anyway.
- **A pipeline flow that is not meant to gate merges** (a nightly scan) and
  records the same commit now counts (D5). Documented in UPGRADING; such a
  flow should not set `git_commit`, or must pass.
- **Held connection and lock waits.** One provider call (≤10 s) per held
  lock, one in-flight delivery per replica; lease is 1 minute
  (`dispatcher.go:46`). Low.
- **Waiver and control edits do not republish.** Shortcut; the status
  catches up on the next attestation or approval. Follow-up issue.
- **Users keep requiring `fides/compliance`.** Unchanged for them until they
  switch.
- **Host:** server on `sarc-aws`, after the CI deploy. No migration.

## Verification

- O1: `pkg/gitstatus` unit tests with GitHub and GitLab `httptest` servers:
  `trail.changed` posts only `fides/gate` (approved → `success`, not →
  `failure` / `failed`); `compliance.evaluated` posts only
  `fides/compliance`, with its state from the payload as today.
- O2: `gateDescription` unit test; `PublishGate` integration test on a trail
  with one failing and one missing required type and no approval →
  `Failed=1, Missing=1, NoApproval=1, Approved=false`.
- O3: integration tests: an attestation written with `ingestOrg=nil` (the
  branch-protection shape) on a green trail enqueues one `trail.changed`
  and `PublishGate` then reports red; an approval POST enqueues one
  `trail.changed` and its forced enqueue failure leaves no approval row.
- O4: integration test: A publishes green and blocks holding the lock; a
  failing attestation commits; B is shown waiting on the advisory lock
  (`pg_locks`); A is released; B publishes red. Lock-removed red on that
  subtest alone. Plus two trails of one commit with opposite verdicts →
  red, then a newer passing trail in the failing flow → green.
- O5: unit test: nil `Gate` → `trail.changed` posts nothing and
  `compliance.evaluated` still posts `fides/compliance`; the `main.go`
  switch is one reviewed line.
- O6: `docs/UPGRADING.md` top section, markdownlint clean.
- O7: post-merge, with the owner's OK: a commit on a connected repository
  shows `fides/gate` matching `GET /api/v1/trails/{id}/change-gate` for its
  trail(s).
