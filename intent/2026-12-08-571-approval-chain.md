---
status: approved
issue: 571
author: olafkfreund
---

# Intent: Chain approvals and require an authenticated human approver

## Problem

A change is approved by `POST /api/v1/trails/{id}/approvals`
(`handleRecordApproval`, `pkg/api/approvals.go:104`). The change gate approves a
trail only when it counts at least one human sign-off
(`humanApprovers >= 1`, `pkg/api/change_gate.go:183`). Three things make that
sign-off weak evidence.

1. **It is mutable.** The row is an upsert on `(trail_id, approved_by)`
   (`approvals.go:186`). A second call by the same identity overwrites its
   reason, role and time, so the first sign-off is lost. The row sits in
   `trail_approvals`, outside the per-trail attestation hash chain
   (`pkg/api/attestation_chain.go`), so nothing shows that it changed.
2. **It is not tied to what was reviewed.** An approval names a trail, not an
   artifact digest. After #570 a digest can no longer move between trails, but a
   new digest can still be reported into an approved trail, and the existing
   approval then covers an image nobody reviewed.
3. **"Human" is asserted, not authenticated.** The gate counts any row with
   `approver_kind = 'session'`. A service key with `may_delegate_approvals`, or
   with the Admin role, can pass `on_behalf_of` with any registered user's email
   when `FIDES_DELEGATED_APPROVAL_ENABLED=true`. The row is then written as
   `session` (`approvals.go:177`) and counts as that person's sign-off, without
   that person ever authenticating to Fides. The SARC portal uses exactly this
   flow today. Deployer-role rows also count as human approvals
   (`change_gate.go:118`).

| Reader of `trail_approvals` | What it decides |
|---|---|
| `pkg/api/change_gate.go:108` | whether a change is approved, and its risk score |
| `pkg/api/sod.go:134` | the segregation-of-duties attestation (committer, approver, deployer) |
| `pkg/api/signed_audit.go:222` | `approvals.json` in the signed audit pack |

## Proposed outcome

- An approval is an **append-only** record. A new approval, a change of mind or
  a withdrawal is a new entry; no entry is updated or deleted. Each entry is
  hash-chained, so an export shows any gap or edit.
- Each approval names the **artifact digest(s)** it covers. The change gate
  counts an approval only for those digests; a digest reported to the trail
  after the approval needs a new one.
- The gate counts an approval as human only when **a human principal
  authenticated to Fides** made it (an SSO or local-login session). An API key
  can still record service sign-offs such as a deployer, but they never count
  as the human approval.
- The audit pack carries the chain and verifies offline.
- The SARC portal keeps working: it is migrated to a flow where the human
  authenticates before the switch is made.

## Affected users and systems

- `pkg/api/approvals.go`, `change_gate.go`, `sod.go`, `signed_audit.go`; a new
  migration for `trail_approvals` or its successor.
- The CLI `fides approve`, the portal approval UI, MCP tools that read
  approvals.
- **The SARC portal** (external client on sarc-aws), which approves through a
  shared service key with `on_behalf_of`.
- Pipelines that call `fides approve` with an API key and expect the gate to
  pass.
- Docs: `docs/segregation-of-duties.md`, `docs/features.md`,
  `docs/first-run.md`, `docs/UPGRADING.md`, and their `web/` copies.

## Constraints

- **Breaking.** Ship behind a switch that defaults to today's behaviour, migrate
  SARC, then flip the default in a later release (the #563 pattern).
- Existing approvals stay readable and stay in audit packs. Old rows are marked
  as unchained and undigested; they are not rewritten.
- No deploy to sarc-aws without the owner's OK.
- Approvals must not flip attestation-based verdicts: if they join the
  attestation chain, `change_gate.go` must not count them as compliance
  evidence.
- Respect the #569 reserved-type list if approvals become a server-written
  attestation type.

## Open questions

All resolved by the owner on 2026-12-23 (the lead's recommendations). The spec
carries them as D1–D6.

1. **How does a SARC user authenticate to Fides?** Resolved: (c) plus (b).
   No OIDC verifier is added. Delegated (`on_behalf_of`) approvals are still
   recorded, but once the switch is on they never count as the human
   approval. A human counts only when the request comes from a real Fides
   login session. SARC users approve in the Fides portal with their own
   login.
2. **Where does the chain live?** Resolved: (b), a hash chain on the
   approvals table itself, so attestation-based verdicts never change. The
   table becomes append-only.
3. **Which digests does an approval cover?** Resolved: (a), every artifact
   bound to the trail when the approval is recorded. The gate counts an
   approval only if it covers every artifact the trail has now.
4. **Does a deployer have to be human?** Resolved: no. Deployer rows never
   count as the human approval.
5. **Withdrawal.** Resolved: yes, as a new `revoke` entry by the same
   identity. The latest entry per approver wins.
6. **Switch.** `FIDES_REQUIRE_HUMAN_APPROVAL`, default off, controls the
   counting rules. The append-only chain and the digest recording apply
   always. Old rows are kept, marked unchained, and stay in the audit pack.
