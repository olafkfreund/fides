---
status: approved
issue: 574
author: olafkfreund
---

# Intent: Publish the gate verdict as a commit status

## Problem

Fides posts one commit status, `fides/compliance`, on the trail's commit
(`pkg/gitstatus/sink.go:100-106`). The sink takes `compliant` from the payload
of the `compliance.evaluated` event that triggered it
(`sink.go:55-58`, `:101`). That payload holds the result of **one**
attestation (`pkg/api/attestation_chain.go:120-129`), not the trail's verdict.

So the status flips with whichever attestation landed last:

- A trail with a failing SAST attestation gets `failure`. A later, passing
  unit-test attestation on the same trail turns the same status `success`.
  Branch protection then lets the merge through with a failed control.
- A trail missing required evidence, or without the human approval the change
  gate requires, can still show `success`.

The real verdict already exists: the change gate
(`computeChangeGate`, `pkg/api/change_gate.go:15-218`) checks every active
control against the trail's attestations, applies waivers, and requires at
least one human approval (`:183`). Nothing publishes it to the git provider.

## Proposed outcome

- **O1.** For a trail with a git repository and commit on a configured
  GitHub or GitLab host, Fides posts a second status, `fides/gate`, next to
  `fides/compliance`. It is `success` only when the change gate says
  approved, and a failure state otherwise. `fides/compliance` is unchanged.
- **O2.** A failing `fides/gate` status says why in its description: the
  number of failed controls, the number of controls missing evidence, and
  whether a human approval is missing.
- **O3.** The `fides/gate` status is recomputed and posted again whenever an
  attestation lands on the trail or an approval is recorded for it.
- **O4.** Two deliveries for the same trail at the same time cannot leave an
  older verdict as the last status posted.
- **O5.** An operator can switch `fides/gate` off without a code change;
  `fides/compliance` keeps working when it is off.
- **O6.** `docs/UPGRADING.md` tells users to move branch protection to
  `fides/gate`, and says `fides/compliance` will be retired in a later
  release.
- **O7.** After the deploy, a real commit on a connected repository shows a
  `fides/gate` status that matches the trail's change gate in the portal.

## Affected users and systems

- Tenants with a git provider configured (`tenant_git_providers`) and
  `FIDES_EVENTS_ENABLED=true`: they see one new status per trail commit.
- Branch protection rules: unaffected until a user chooses to require
  `fides/gate`.
- `pkg/gitstatus` (the sink), `pkg/api` (change gate, approvals),
  `cmd/server` (sink wiring), `docs/`.
- Webhook subscribers with an empty `event_types` list receive one new event
  type when an approval is recorded.
- The server on EKS `sarc-aws`, namespace `fides`, after the normal CI deploy.

## Constraints

- Additive only: `fides/compliance`, its payload source and its description
  stay exactly as they are. Retiring it is a later issue.
- Reuse the change gate evaluation; do not write a second one.
- Use the existing outbox and sink path; no new tables, no migration.
- Tests use fake providers (`httptest`); no network.
- Fail closed: if the gate cannot be computed, the delivery fails and is
  retried; it never posts `success` on an error.

## Open questions

None. The owner approved the lead's recommendations (D1–D4 in the spec).
