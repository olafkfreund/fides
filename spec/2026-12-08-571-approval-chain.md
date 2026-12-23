---
status: approved
issue: 571
intent: intent/2026-12-08-571-approval-chain.md
---

# Spec: Chain approvals and require an authenticated human approver

## Design

### Decisions carried from the approved intent

- **D1, human authentication.** No OIDC verifier is added; the server has
  none.
  - A human approval counts only when the request principal has
    `Kind == "session"`. Only the session cookie produces that: SSO
    (`pkg/api/login_handlers.go:167`) or local login (`:251`, and the portal
    admin through `resolvePortalPrincipal`, `:254`). Service keys are
    `Kind "service"` (`pkg/api/service_accounts.go:90`,
    `pkg/api/auth_middleware.go:165`).
  - A delegated (`on_behalf_of`) approval is still recorded. With the
    switch on it is stored with `approver_kind = 'delegated'` and never
    counts. With the switch off it is stored as `session`, as today
    (`pkg/api/approvals.go:177`), so SARC and
    `pkg/api/delegation_e2e_integration_test.go:165` see no change.
  - SARC migrates by sending its users to the Fides portal. The portal
    already has an **Approve** button on the Flows page that POSTs this
    endpoint with the session cookie
    (`portal/src/app/(portal)/flows/page.tsx:156-160`, button at `:259`).
    No new approve UI is needed.
  - **`fides approve` cannot make a human approval.** The CLI sends
    `Authorization: Bearer <config.Token>`, and the middleware accepts a
    bearer only as `FIDES_API_TOKEN` or a service-account key
    (`auth_middleware.go:141-175`). Sessions are cookie-only (`:133-139`).
    With the switch on, CLI approvals are recorded but never count as
    human. The spec says so in `UPGRADING.md` and the CLI reference.
- **D2, chain location.** A hash chain on `trail_approvals` itself, not
  attestations, so no attestation-based verdict changes.
  - New columns: `action` (`approve` | `revoke`), `artifact_digests TEXT[]`,
    `prev_hash`, `entry_hash`. A row with `entry_hash IS NULL` is a legacy
    (unchained) row.
  - Appends are serialized per trail the way attestations are
    (`pkg/api/attestation_chain.go:39-54`, lock at `:72`):
    `pg_advisory_xact_lock(hashtextextended('approval-chain:' || trail_id, 0))`
    in a READ COMMITTED transaction, or inside the request's existing
    transaction. Then the handler reads the head in a separate statement.
  - **Append-only in the database.** The `UNIQUE(trail_id, approved_by)`
    upsert goes. `REVOKE UPDATE, DELETE` would not work: `fides_app` is a
    member of the table owner role (`pkg/db/schema-rls.sql:18-22`), and an
    owner keeps every privilege. So a `BEFORE UPDATE OR DELETE` trigger
    raises `trail_approvals is append-only`. A DELETE is let through only
    when it runs inside another trigger (`pg_trigger_depth() > 1`) **and**
    the row's parent trail or organization no longer exists. That is
    exactly the shape of the `ON DELETE CASCADE` from `trails` and
    `organizations` (RI cascades run after the parent row is gone), so
    deleting a trail or a tenant still works, and no other delete passes.
    Anyone who could add a trigger to fake that shape could also drop this
    one; the trigger is a guard against the application and mistakes, not
    against the table owner (codex r1).
- **D3, digests.** Each new entry records, sorted, every `sha256` in
  `artifacts WHERE trail_id = $trail AND org_id = $org`, read inside the
  chain lock. With the switch on, the gate counts an approval only if its
  digests include every digest bound to the trail now. A digest reported
  after the approval needs a new approval. A trail with no artifacts is
  covered by any approval.
- **D4, deployer.** A deployer need not be human. With the switch on,
  `role = 'deployer'` rows never count toward `human_approvers`. They still
  feed the deployer list and the SoD attestation.
- **D5, withdrawal.** `POST …/approvals` accepts `"action": "revoke"`. It
  appends a `revoke` entry for the same identity that approval would be
  recorded for (the principal, or the honored `on_behalf_of`). The latest
  entry per `approved_by` wins; an identity whose latest entry is a revoke
  has no approval. A revoke with no current approval for that identity
  returns 409 `no approval to revoke` and writes nothing. Revoke applies
  with the switch off too: it is new, so no existing caller sends it.
- **D6, switch.** `FIDES_REQUIRE_HUMAN_APPROVAL=true` turns on the counting
  rules in D1, D3, D4 and D7. Default off: the count stays what it is today
  (`approver_kind = 'session'`, any role, `change_gate.go:118`), applied to
  each identity's latest entry. The append-only chain, the trigger and the
  digest recording apply always.
  - Old rows are kept as they are: unchained, with no digests. With the
    switch on they never count.
  - `approvals.json` in the signed audit pack carries every row, old and
    new (`to_jsonb`, `pkg/api/signed_audit.go:222-223`, unchanged). The
    offline verifier (`fides verify-pack`) checks the chain.

### Decisions made in this spec

These are the smallest safe options for points the intent left open.

- **D7, per-request portal Basic Auth.** `PORTAL_USERNAME`/`PORTAL_PASSWORD`
  Basic Auth (`auth_middleware.go:112-124`) builds a `Kind "session"`
  principal on every request. That is a shared static password, as
  scriptable as an API key, not a login. The middleware sets that
  principal's `Kind` to `"basic"`; logging in through `/login` with the
  same account still makes a real session. Only `approvals.go:77` compares
  `Kind` (it requires `"service"`), so nothing else changes. The stored
  `approver_kind` is `basic` from this release on. It counts with the
  switch off, so today's count is kept, and does not count with it on.
- **D8, legacy rows in the audit pack.** An old, unchained row cannot be
  hash-checked. The verifier does **not** mark the pack incomplete for it,
  because that would turn `verify-pack` exit 0 into exit 3 for every trail
  approved before this release. `auditpack.Result` gains
  `LegacyApprovals int`. On success the CLI adds one line:
  `N approvals predate the approval chain and are not hash-verified`.
  A broken chain is a violation, as for the attestation chain: a bad hash,
  a wrong `prev_hash`, or an unchained row after the first chained one.
- **D9, gate output.** `approvals` in the change-gate response gains
  `stale`. It lists the identities whose approval would count but does not
  cover the trail's current artifacts. It is filled only with the switch
  on. The portal's existing "awaiting a human approval" summary then has a
  visible reason.
- **D10, list endpoint.** `GET …/approvals` returns the full entry log, now
  with `action` and `artifact_digests`, in the existing order. A repeated
  approval is now two rows; `UPGRADING.md` says so.
- **D11, CLI and portal.** `fides approve` gains `--revoke`, which sends
  `action: revoke`. The portal Flows page gains a **Withdraw** button next to
  **Approve**, so a human can revoke their own sign-off.
- **D12, service-account identity for approvals.** A service-account key's
  principal has no email or user id (`pkg/api/service_accounts.go:90`), so
  `approverIdentity` (`pkg/api/approvals.go:19-26`) gives every account the
  same `service-account`. Under D5 one account could then withdraw
  another's approval. The approval handler (only; remediation, allowlist and
  change-control links keep `approverIdentity`) uses
  `service-account:<service_accounts.id>`. The principal gains
  `ServiceAccountID`, set in `authServiceAccountKey`. The account id, not
  the key id, so rotating a key does not orphan the account's approval.
  The static `FIDES_API_TOKEN` principal stays `service-account`: it is one
  credential. Old `service-account` rows stay as they are; no new key can
  revoke them, and service rows never count as human anyway.
- **D13, a withdrawal re-opens the SoD control.** The SoD attestation is
  only recorded when the evaluation is complete
  (`pkg/api/sod.go:158-169`), and the gate reads attestation history
  (`change_gate.go:15-20`). So if the only deployer withdraws, the old
  compliant SoD attestation would keep the control green. The gate
  therefore re-evaluates SoD live from the effective approvals: if a SoD
  attestation is present and the live evaluation is incomplete, the
  `segregation-of-duties` type is treated as **missing**, so a control that
  requires it is listed under `missing_evidence`. Missing, not failed, so a
  new approval makes it green again without a new trail. A live collision
  is recorded as an attestation already, so it needs no extra rule.
  Before this change, the only way to lose a role was a role change by
  upsert, which this rule also catches.

### The chain entry

`pkg/ledger` gains `Approval` and `ApprovalHash`, next to the attestation
hashes, reusing the length-prefixed `hashFields` (`pkg/ledger/ledger.go:126`):

```text
hashFields("fides:approval:v1", trail_id, approved_by, approver_kind, role,
           action, reason, delegated_by, join(sorted artifact_digests, ","),
           created_at UTC as 2006-01-02T15:04:05.000000Z, prev_hash)
```

- NULL `reason` and `delegated_by` hash as `""`.
- `created_at` is set by the server, not by the column default: now,
  truncated to microseconds. If that is not after the latest `created_at`
  of **any** row on the trail, legacy rows included, it is that value plus
  1 µs. So a legacy row with a future timestamp cannot sort after the first
  chained row, the order by `created_at, id` is the chain order, and the
  value hashed is the value stored (codex r1).
- `prev_hash` is the latest `entry_hash` on the trail, or `""` for the
  first chained entry.
- `ledger.VerifyApprovals([]Approval) (legacy int, err error)` takes rows
  in `created_at, id` order. Legacy rows must come first. Then each chained
  row's `prev_hash` must equal the previous `entry_hash`, the first one's
  must be `""`, and every `entry_hash` must recompute. The server tests and
  the offline verifier both use it.

### The readers

One helper, `effectiveApprovals(ctx, orgID, trailID)`, replaces the three
open-coded queries. It selects each identity's latest entry:

```sql
SELECT DISTINCT ON (approved_by) approved_by, approver_kind, role, action,
       COALESCE(delegated_by, ''), artifact_digests, entry_hash IS NOT NULL, created_at
  FROM trail_approvals WHERE trail_id = $1 AND org_id = $2
 ORDER BY approved_by, created_at DESC, id DESC
```

It drops revokes and sorts the rest by `created_at`, the order the readers
use today.

| Reader | Change |
|---|---|
| `change_gate.go:101-130` | uses the helper; counts per D6. Switch off: `kind IN ('session','basic')`. Switch on: chained, `kind = 'session'`, no `delegated_by`, `role = 'approver'`, digests cover the trail's current artifacts; otherwise listed in `stale` when only coverage fails |
| `sod.go:133-155` | uses the helper, so a revoked approver drops out of the SoD evaluation; the read part is split out so the gate can evaluate SoD live (D13) |
| `signed_audit.go:222-223` | unchanged: exports every row with the new columns |

### Docs

- `docs/UPGRADING.md`: a new top section, "Approvals are append-only and can
  require a human". It covers the always-on storage change, the switch,
  what stops counting when it is on (CLI and API keys, delegation, Basic
  Auth, deployers, old rows, approvals that do not cover a new digest), the
  SARC path (the portal Approve button), revoke, and the planned default
  flip.
- `docs/segregation-of-duties.md` and `web/segregation-of-duties.md`: a new
  section, "Append-only approvals and the human sign-off", plus a sentence
  in "On-behalf-of delegation".
- `docs/cli-reference.md` and `web/cli-reference.md`: `--revoke`, and that a
  CLI approval never counts as human with the switch on.
- `docs/features.md`: the delegation paragraph (`:361-370`; `web/features.md`
  does not describe delegation) says delegated approvals count toward
  four-eyes. It gains "unless `FIDES_REQUIRE_HUMAN_APPROVAL=true`".

## Alternatives rejected

- **Approvals as a server-written attestation in the trail chain** (intent
  Q2 a). Rejected by the owner: the gate reads attestations as compliance
  evidence, so an approval would join the verdict inputs. #569's
  reserved-type list would also need it.
- **Forwarding SARC's OIDC ID token** (intent Q1 a). It needs an OIDC
  verifier, JWKS fetching and audience configuration, and the server has
  none. Rejected by the owner for now.
- **`REVOKE UPDATE, DELETE ON trail_approvals FROM fides_app`.** It has no
  effect, because the app role owns the table (D2).
- **A blanket DELETE block.** Deleting a trail or a tenant would then fail
  on the cascade.
- **A caller-supplied digest list** (intent Q3 b). More API surface, and the
  caller could leave out a digest. The owner chose "every bound artifact".
- **Marking legacy approvals as incomplete in the pack** (D8). It is
  correct in principle but breaks `verify-pack` exit codes for every old
  trail.
- **A new `Principal` field for Basic Auth** (D7). Setting `Kind` is one
  line and has no other readers.
- **A server-side approval-chain verify endpoint.** Nobody asked for one,
  and the offline verifier covers the audit need. Add it next to
  `handleVerifyTrailChain` if wanted.

## Risks

- **Rolling deploy window.** Old pods still run the upsert, whose
  `ON CONFLICT (trail_id, approved_by)` needs the constraint the migration
  drops. Until they are replaced, an approval POST served by an old pod
  fails with a 500 and the caller retries. The window is the rollout, and
  `UPGRADING.md` says so.
- **Rollback is a tested down script**, not a plain revert:
  `pkg/db/rollback/0035_trail_approval_chain.down.sql`, run in one
  transaction. It deletes every row of an identity whose latest entry is a
  revoke, keeps the latest row per identity, drops the chain columns, the
  trigger, the function and the index, restores the unique constraint, and
  deletes `0035` from `schema_migrations`, so a later upgrade re-applies
  the migration and every surviving row is legacy.

- **The trigger blocks operator repair.** A wrong approval can only be
  revoked, never edited. Fixing data needs `ALTER TABLE … DISABLE TRIGGER`
  by the owner role, and the chain then shows the edit. This is intended.
- **Tests that delete approval rows directly** break:
  `pkg/api/approvals_delegation_test.go:186` resets with
  `DELETE FROM trail_approvals`. It moves to a fresh trail per subtest.
- **Tests that build the schema from `schema.sql`.** They do not run
  migrations; they apply chosen ones through
  `applyAttestationValidationMigration`
  (`pkg/api/attestation_schema_integration_test.go:17-26`). The new
  migration joins that list and must be idempotent (shared database,
  applied many times). `pkg/api/exceptions_integration_test.go:32` uses
  `schema.sql`, calls `computeChangeGate`, and does not call the helper
  today, so it gains the call.
- **Rows recorded before the flip.** Chained rows recorded while the switch
  was off by a real session count after the flip, which is correct.
  Delegated rows from that time are excluded by `delegated_by`. Basic Auth
  rows are stored as `basic` from this release on, so they are excluded
  too. Approvals from before this release are legacy rows and do not count.
  In-flight trails then need one new approval, which `UPGRADING.md` says.
- **Every new digest needs a new approval** when the switch is on. A
  pipeline that reports a digest after sign-off now holds the gate. That is
  the point of D3, and it is documented.
- **The trigger is idempotent** (`CREATE OR REPLACE FUNCTION`,
  `DROP TRIGGER IF EXISTS`) and is created in the schema the migration runs
  in, so the private-schema test fixtures and `db.Migrate` both work.
- **Hosts.** A migration (0035, which the lead may renumber at merge) runs
  on boot. No config change is needed. sarc-aws gets it on the next CI
  deploy after merge. Turning the switch on there waits for SARC's move to
  the portal and the owner's OK.

## Verification

- **Red first:** a new `TestIntegrationApprovalChain` in
  `pkg/api/approval_chain_integration_test.go`, on `newRouteAuthFixture`.
  It must fail before the fix on: append-only rows and chaining, the
  trigger, digest recording, every switch-on exclusion (stale digest,
  delegated, deployer, Basic Auth, legacy), revoke, and the concurrent
  appends forming one valid chain.
- A red unit test in `pkg/auditpack`: a pack whose `approvals.json` has a
  tampered chained row is accepted before the fix and rejected after.
- `pkg/ledger` known-answer and verify tests for `ApprovalHash` and
  `VerifyApprovals`.
- Also covered: the same delegated row before and after the flip, two
  service accounts that cannot withdraw each other's approval, a
  future-dated legacy row followed by an append, the SoD control going
  missing after the only deployer withdraws, a tenant cascade, the
  upgrade → rollback → upgrade cycle, and a real POST → list → signed
  export → offline verify path.
- The existing delegation, SoD, signed-audit and pagination tests pass,
  with the switch off by default.
- **Repo gates:** `go build ./...`, `go vet ./...`, `go test -p 1 ./...`;
  the CI integration command against `postgres:15-alpine`; gosec; the
  portal build; `scripts/check-docs-web-parity.sh`.
