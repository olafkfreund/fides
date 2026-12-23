---
status: draft
issue: 571
spec: spec/2026-12-08-571-approval-chain.md
tiers:
  1: "standard — new pure hash and verify functions with known-answer unit tests"
  2: "standard — red integration test only; its red run is the check"
  3: "heavy — migration: drops a unique constraint and adds an append-only trigger"
  4: "heavy — security (who counts as human, Basic Auth kind) and concurrency (per-trail chain lock)"
  5: "heavy — security: the change gate's human-approval verdict"
  6: "heavy — tamper evidence: offline audit-pack verification of the chain"
  7: "light — one CLI flag and one portal button, checked by go build/test and the portal build"
  8: "light — documentation, checked by the parity script and greps"
  9: "light — gates only, no edits"
reviewers:
  - codex       # plan review (agent-team on)
  - codex-diff  # diff review (agent-team on)
files:
  - plan/2026-12-08-571-approval-chain.md
  - pkg/ledger/approval.go
  - pkg/ledger/approval_test.go
  - pkg/db/migrations/0035_trail_approval_chain.sql
  - pkg/api/approvals.go
  - pkg/api/auth_middleware.go
  - pkg/api/change_gate.go
  - pkg/api/sod.go
  - pkg/api/approval_chain_integration_test.go
  - pkg/api/attestation_schema_integration_test.go
  - pkg/api/approvals_delegation_test.go
  - pkg/api/exceptions_integration_test.go
  - pkg/auditpack/evidence.go
  - pkg/auditpack/verify.go
  - cmd/cli/audit_pack.go
  - cmd/cli/audit_pack_test.go
  - cmd/cli/governance.go
  - portal/src/app/(portal)/flows/page.tsx
  - docs/UPGRADING.md
  - docs/segregation-of-duties.md
  - web/segregation-of-duties.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/features.md
dependencies: []
---

# Plan: Chain approvals and require an authenticated human approver

## Summary of the approved decisions

Today `POST /api/v1/trails/{id}/approvals` (`handleRecordApproval`,
`pkg/api/approvals.go:104-205`) upserts one row per `(trail_id,
approved_by)` (`:183-190`). The change gate counts every
`approver_kind = 'session'` row as a human sign-off, deployers included
(`pkg/api/change_gate.go:101-130`, verdict at `:183`). A delegated
`on_behalf_of` row is written as `session` (`approvals.go:177`).

Decisions (spec D1–D11):

- **D1:** only a session-cookie principal (`Kind "session"`, from SSO or
  local login) can count as the human approval. With the switch on, a
  delegated approval is stored as `approver_kind = 'delegated'` and never
  counts; with it off it is stored as `session`, as today. SARC users
  approve with the existing portal **Approve** button
  (`portal/src/app/(portal)/flows/page.tsx:156-160`, `:259`). `fides
  approve` sends only bearer API keys (`pkg/api/auth_middleware.go:141-175`),
  so with the switch on it never counts as human.
- **D2:** a per-trail hash chain on `trail_approvals` (`action`,
  `artifact_digests`, `prev_hash`, `entry_hash`; `entry_hash IS NULL` means
  a legacy row). Appends take
  `pg_advisory_xact_lock(hashtextextended('approval-chain:' || $1::text, 0))`.
  The table is append-only. The unique constraint is dropped, and a
  `BEFORE UPDATE OR DELETE` trigger raises unless the DELETE comes from the
  FK cascade (`pg_trigger_depth() > 1`). `REVOKE` would do nothing: the app
  role owns the table (`pkg/db/schema-rls.sql:18-22`).
- **D3:** each entry records the sorted digests of every artifact bound to
  the trail at the time. With the switch on, the gate counts an approval
  only if those cover every artifact bound now.
- **D4:** with the switch on, deployer rows never count as human.
- **D5:** `"action": "revoke"` appends a revoke entry for the same
  identity. The latest entry per `approved_by` wins. A revoke with nothing
  to revoke gets 409 `no approval to revoke`.
- **D6:** `FIDES_REQUIRE_HUMAN_APPROVAL=true` turns on the counting rules
  (default off: today's count, on each identity's latest entry). The chain,
  the trigger and the digests apply always. Legacy rows are kept and never
  count with the switch on. `approvals.json` carries every row;
  `fides verify-pack` checks the chain.
- **D7:** per-request portal Basic Auth (`auth_middleware.go:112-124`)
  gets `Kind "basic"`. It counts with the switch off and not with it on.
- **D8:** legacy rows in a pack are reported in
  `Result.LegacyApprovals`, not as incomplete. A broken chain is a
  violation.
- **D9:** the gate's `approvals` gains `stale`, the identities whose
  approval fails only the digest check (switch on).
- **D10:** `GET …/approvals` lists every entry with `action` and
  `artifact_digests`.
- **D11:** `fides approve --revoke`, and a portal **Withdraw** button.

Hash, from spec "The chain entry":
`hashFields("fides:approval:v1", trail_id, approved_by, approver_kind, role,
action, reason, delegated_by, join(sorted digests, ","),
created_at.UTC().Format("2006-01-02T15:04:05.000000Z"), prev_hash)`. NULL
text hashes as `""`. The server sets `created_at`: now truncated to µs, or
the head's plus 1 µs if not later.

## Steps

1. **Ledger functions.** `pkg/ledger/approval.go` (new): `type Approval
   struct { TrailID, ApprovedBy, ApproverKind, Role, Action, Reason,
   DelegatedBy string; ArtifactDigests []string; CreatedAt time.Time;
   PrevHash, EntryHash string; Legacy bool }`,
   `func ApprovalHash(a Approval) string` (sorts a copy of the digests), and
   `func VerifyApprovals(entries []Approval) (legacy int, err error)`.
   - The rules: legacy rows first, then a contiguous chain; the first
     chained `PrevHash == ""`; each later one equals the previous
     `EntryHash`; every `EntryHash` recomputes; an unchained row after a
     chained one is an error naming its index.
   - `pkg/ledger/approval_test.go` (new): a known-answer hash, digest order
     not mattering, a 3-entry chain passing, and failures for a changed
     field, a wrong `PrevHash`, a dropped middle entry and a legacy row
     after a chained one.
   → verify by `go test ./pkg/ledger/ -run 'Approval' -count=1 -v` → PASS.
   Deps: none
   Traps:
   - Reuse `hashFields` (`pkg/ledger/ledger.go:126`); do not add a
     separator scheme.
   - Use a fixed layout, not `RFC3339Nano`, which drops trailing zeros.
     Postgres keeps µs, so the hash must too.

2. **Red integration test.** `pkg/api/approval_chain_integration_test.go`
   (new): `TestIntegrationApprovalChain` on `newRouteAuthFixture(t)`
   (`pkg/api/auth_routes_integration_test.go:64`). Run it against the
   unchanged code and record red.
   → verify by
   `FIDES_TEST_DB_DSN='host=localhost port=55471 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain$' -count=1 -v -timeout 30m`.
   Expected red: every subtest but 4 fails (missing columns, one row
   instead of two, or a human count that should be 0).
   Deps: 1
   Traps:
   - Post with `invokeRecordApproval(t, f.server, principal, trail, body)`
     (`pkg/api/approvals_delegation_test.go:134`). Build principals by hand:
     sessions are `&auth.Principal{OrgID: org, Kind: "session", Role:
     auth.RoleWriter, Email: "<name>@example.invalid"}`. For Basic Auth
     (case 8) go through `f.handler` with `req.SetBasicAuth` and
     `t.Setenv` of `PORTAL_USERNAME`, `PORTAL_PASSWORD` and
     `FIDES_API_ORG_ID=f.own["org"]`.
   - The gate is `f.server.computeChangeGate(ctx, org, trail)`; read
     `out["approvals"].(map[string]any)` for `human_approvers`, `stale`,
     `approvers` and `deployers`. Do not assert `approved`: the fixture's
     controls may be unmet.
   - Each subtest gets its own trail: `INSERT INTO trails (id, flow_id,
     name) VALUES ($1, $2, $3)` with `f.own["flow"]`. Bind artifacts with
     `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES
     ($1, $2, $3, 'x', 'docker')`, using `fmt.Sprintf("%064x", n)`
     digests.
   - Toggle the switch with
     `t.Setenv("FIDES_REQUIRE_HUMAN_APPROVAL", "true")`, per subtest.
   - Cases, as `t.Run` subtests:
     1. **Append-only:** a session approves twice. There are 2 rows, both
        with `entry_hash` set. Row 1 has `prev_hash = ''`, row 2 has
        `prev_hash` = row 1's `entry_hash`, and `ledger.VerifyApprovals`
        on the rows (`ORDER BY created_at, id`) returns `0, nil`.
     2. **Trigger:** `UPDATE trail_approvals SET reason='x' WHERE
        trail_id=$1` and `DELETE FROM trail_approvals WHERE trail_id=$1`
        both fail with `append-only`. `DELETE FROM trails WHERE id=$1`
        succeeds, and no approval rows remain.
     3. **Digests:** with artifacts A and B bound, the entry's
        `artifact_digests` is `{A,B}` sorted.
     4. **Covered (switch on):** a session approval with A bound gives
        `human_approvers` 1 and an empty `stale`.
     5. **Stale:** after case 4's approval, bind C. Switch on:
        `human_approvers` 0, `stale` is `[alice]`. Switch off:
        `human_approvers` 1.
     6. **Delegated:** `FIDES_DELEGATED_APPROVAL_ENABLED=true`, a service
        principal with `MayDelegateApprovals: true` and `on_behalf_of` set
        to a user inserted into `users` for the own org. Switch on: the row
        is `approver_kind = 'delegated'` with `delegated_by` set, and
        `human_approvers` is 0. Switch off: the row is `session` and
        `human_approvers` is 1.
     7. **Deployer:** a session with `role: deployer`. Switch on:
        `human_approvers` 0, and the identity is in `deployers`.
     8. **Basic Auth:** the stored `approver_kind` is `basic`.
        `human_approvers` is 0 with the switch on and 1 with it off.
     9. **Revoke:** alice approves, then revokes (`"action": "revoke"`,
        201). There are 2 rows, the second with `action = 'revoke'`;
        `human_approvers` is 0 and alice is not in `approvers`.
        `recordSegregationOfDutiesAttestation`'s result has no alice in
        `Approvers`. Carol revokes without having approved: 409
        `no approval to revoke`, and the row count is unchanged.
     10. **Legacy:** a row inserted directly
         (`INSERT INTO trail_approvals (org_id,trail_id,approved_by,approver_kind) VALUES (…,'session')`).
         Switch off: `human_approvers` 1. Switch on: 0.
     11. **Concurrent:** 10 goroutines, 10 different sessions, released
         together by a closed channel. All return 201. `VerifyApprovals`
         over the rows returns `0, nil`, and `created_at` is strictly
         increasing.
   - Local Postgres: `docker run -d --rm --name fides571 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides -p 55471:5432 postgres:15-alpine -c fsync=off -c synchronous_commit=off -c full_page_writes=off`.
     Remove it when done.

3. **Migration.** `pkg/db/migrations/0035_trail_approval_chain.sql` (new),
   idempotent:

   ```sql
   ALTER TABLE trail_approvals DROP CONSTRAINT IF EXISTS trail_approvals_trail_id_approved_by_key;
   ALTER TABLE trail_approvals
       ADD COLUMN IF NOT EXISTS action VARCHAR(10) NOT NULL DEFAULT 'approve',
       ADD COLUMN IF NOT EXISTS artifact_digests TEXT[],
       ADD COLUMN IF NOT EXISTS prev_hash VARCHAR(64),
       ADD COLUMN IF NOT EXISTS entry_hash VARCHAR(64);
   CREATE INDEX IF NOT EXISTS idx_trail_approvals_chain ON trail_approvals(trail_id, created_at, id);
   CREATE OR REPLACE FUNCTION fides_trail_approvals_append_only() RETURNS trigger
   LANGUAGE plpgsql AS $$
   BEGIN
     -- FK cascades from trails/organizations run inside an RI trigger.
     IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN RETURN OLD; END IF;
     RAISE EXCEPTION 'trail_approvals is append-only';
   END $$;
   DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;
   CREATE TRIGGER trail_approvals_append_only BEFORE UPDATE OR DELETE ON trail_approvals
       FOR EACH ROW EXECUTE FUNCTION fides_trail_approvals_append_only();
   ```

   Also add `"0035_trail_approval_chain.sql"` to the list in
   `applyAttestationValidationMigration`
   (`pkg/api/attestation_schema_integration_test.go:19`). Add a call to it
   after the `schema.sql` exec in `pkg/api/exceptions_integration_test.go:32-35`.
   In `pkg/api/approvals_delegation_test.go`, replace the
   `reset()` `DELETE` (`:186`) with a fresh trail per subtest (a helper that
   inserts one and returns its id). Its subtests then use that id.
   → verify by step 2's command: case 2 passes. Also
   `go test -p 1 ./pkg/db/ -count=1` → ok (the `schema.sql` ↔
   `0001_init.sql` test is unaffected), and
   `go test -p 1 ./pkg/api/ -run 'Delegation|ChangeGateHonoursException' -count=1 -timeout 30m`
   with the DSN → ok.
   Deps: 2
   Traps:
   - Do **not** touch `schema.sql` or `0001_init.sql`. Recent migrations
     (`0034`) leave them alone, and `pkg/db/migrate_test.go:15-25` keeps the
     two byte-identical.
   - Number 0035. Another team may take it; the lead renumbers at merge.
     Then update the helper list too.
   - Confirm the constraint name in a scratch psql (`\d trail_approvals`)
     before relying on it.
   - Shared-database tests apply this file repeatedly, so every statement
     must be a no-op the second time.
   - Heavy-step evidence: record the step 2 red run of case 2 as `- 3 red:`.

4. **Writer.** `pkg/api/approvals.go`:
   - Add `func humanApprovalRequired() bool { return
     os.Getenv("FIDES_REQUIRE_HUMAN_APPROVAL") == "true" }`, next to
     `delegatedApprovalEnabled` (`:46-48`).
   - The request gains an `Action` field (JSON `action`): empty or
     `approve`, or `revoke`; anything else is a 400
     `action must be 'approve' or 'revoke'`. Put it next to the role check
     (`:141-148`).
   - At `:177`, `kind = "session"` becomes `"delegated"` when
     `humanApprovalRequired()`.
   - Replace the upsert (`:183-190`) with a call to a new
     `s.appendApproval(ctx, entry) error`, shaped like `appendAttestation`
     (`pkg/api/attestation_chain.go:39-54`): reuse the request's `*sql.Tx`
     if there is one, otherwise `db.BeginTx(ctx, s.DB,
     &sql.TxOptions{Isolation: sql.LevelReadCommitted})`. Inside, in order:
     1. take the advisory lock (D2), as its own statement;
     2. for a revoke, check that the identity's latest entry is an
        approve:
        `SELECT action FROM trail_approvals WHERE trail_id=$1 AND org_id=$2 AND approved_by=$3 ORDER BY created_at DESC, id DESC LIMIT 1`.
        Otherwise return a sentinel `errNothingToRevoke`, which the handler
        maps to 409 `no approval to revoke`;
     3. read the head:
        `SELECT entry_hash, created_at FROM trail_approvals WHERE trail_id=$1 AND entry_hash IS NOT NULL ORDER BY created_at DESC, id DESC LIMIT 1`
        (`sql.ErrNoRows` means `""`);
     4. read the digests:
        `SELECT sha256 FROM artifacts WHERE trail_id=$1 AND org_id=$2 ORDER BY sha256`;
     5. set `created_at` (now in UTC truncated to µs, or head + 1 µs), then
        `entry_hash = ledger.ApprovalHash(…)`;
     6. `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind, reason, role, delegated_by, action, artifact_digests, prev_hash, entry_hash, created_at) VALUES (…)`,
        passing the digests with `pq.Array`.
   - The response adds `action`, `artifact_digests` and `entry_hash`;
     `status` is `"revoked"` for a revoke. The SoD refresh after it stays.
   - `handleListApprovals` (`:207-251`): select and return `action` and
     `artifact_digests` too.
   - `pkg/api/auth_middleware.go:121-122`: after `resolvePortalPrincipal`,
     set `principal.Kind = "basic"`, with a one-line comment: per-request
     shared credential, not a login (#571).
   → verify by step 2's command: cases 1, 2, 3, 6 (row kinds), 8 (row kind),
   9 (rows and 409) and 11 pass.
   Deps: 1, 3
   Traps:
   - `resolvePortalPrincipal` is also used by `/login`
     (`pkg/api/login_handlers.go:306`). Set `Kind` only in the middleware,
     so a real login stays `session`.
   - Hash the stored values exactly: the role after defaulting, the reason
     as sent (`""` when empty), `delegated_by` `""` when not delegated.
   - `grep -rn 'BasicAuth' pkg/api/*_test.go` before the change. Fix any
     test that expects a Basic Auth approval to be stored as `session`.
   - Delegated with the switch off must still return `"kind": "session"`
     (`pkg/api/delegation_e2e_integration_test.go:165`).
   - Heavy-step evidence: record the step 2 red run of these cases as
     `- 4 red:`.

5. **Readers and gate.** Add `effectiveApprovals(ctx, orgID, trailID)
   ([]approvalEntry, error)` to `pkg/api/approvals.go`. It runs the
   `DISTINCT ON` query from the spec ("The readers"), drops revokes and
   sorts by `created_at`.
   - `pkg/api/change_gate.go:101-130`: use it. Count `humanApprovers` with
     `countsAsHuman(e, current)`. Switch off: kind is `session` or `basic`.
     Switch on: chained, kind `session`, no `delegated_by`, role
     `approver`, and the digests cover `current`. Read `current` once with
     `SELECT sha256 FROM artifacts WHERE trail_id=$1 AND org_id=$2`.
     Collect `stale`: switch on, every rule but coverage holds. Add
     `"stale": stale` (never nil) to the `approvals` map (`:209-215`).
   - `pkg/api/sod.go:133-155`: build `approvers` and `deployers` from the
     helper.
   - Keep the existing rule that a failed iteration is an error, not a
     short result (`rows.Err()`).
   → verify by step 2's command: all 11 cases pass, 3 runs (`-count=3`).
   Then
   `go test -p 1 ./pkg/api/ -run 'SoD|SegregationOfDuties|Delegation|ChangeGate|Pagination|SignedAudit' -count=1 -timeout 30m`
   with the DSN → ok.
   Deps: 4
   Traps:
   - The gate query had no `org_id` filter; the helper adds one
     (`computeChangeGate` has `orgID`).
   - The switch-off count must equal today's for every existing fixture.
     Legacy `session` rows, and delegated rows stored as `session`, still
     count.
   - Heavy-step evidence: record the step 2 red run of cases 5, 6, 7, 8, 9
     and 10 (the gate parts) as `- 5 red:`.

6. **Audit pack.** First the red test. In `cmd/cli/audit_pack_test.go`,
   replace `[]byte("[]")` for `approvals.json` (`:190`) with a
   package-level `var fixtureApprovals = "[]"`, so one test can swap it.
   Add `TestVerifyPackApprovalChain`. It builds rows with `ledger.ApprovalHash`
   in `to_jsonb` shape (`created_at` as `"2026-12-23T10:00:00.123456+00:00"`):
   - one legacy and two chained rows → exit OK, and the output contains
     `1 approvals predate the approval chain`;
   - the same with the second chained row's `reason` changed → exit
     violation.

   Run it red (both fail before the fix). Then:
   - `pkg/auditpack/verify.go:31-34`: add `LegacyApprovals int` to `Result`.
   - `pkg/auditpack/evidence.go`, after the ledger check (`:97-106`): decode
     `approvals` into `ledger.Approval`. Each row's `trail_id` must equal
     `trail.ID`; parse `created_at` with `time.RFC3339Nano`; a NULL
     `entry_hash` means `Legacy`. Then call `ledger.VerifyApprovals`. An
     error returns `fmt.Errorf("invalid approval chain: %w", err)`, a
     violation. Set `r.LegacyApprovals`.
   - `cmd/cli/audit_pack.go:143-144` (the default branch): when
     `result.LegacyApprovals > 0`, print
     `%d approvals predate the approval chain and are not hash-verified`,
     indented two spaces like the incomplete reasons.
   → verify by
   `go test ./pkg/auditpack/ ./cmd/cli/ -run 'VerifyPack|Archive|Retained' -count=1 -v`
   → PASS, and `go test ./pkg/api/ -run SignedAudit -count=1 -timeout 30m`
   with the DSN → ok.
   Deps: 1, 4
   Traps:
   - Decode with a local struct of pointers (`*string` for `reason`,
     `delegated_by`, `prev_hash`, `entry_hash`), because legacy rows have
     NULLs. `approvals.json` is read non-strict (`evidence.go:60`); keep
     that, so new columns stay compatible.
   - Old packs have rows without the new keys: they are legacy rows and
     verify.
   - `pkg/api/signed_audit_integration_test.go:55` and `:285` insert legacy
     rows directly, before any chained row, so those packs still verify.
   - Heavy-step evidence: record the red run as `- 6 red:`.

7. **CLI and portal.** `cmd/cli/governance.go:354-373`: add
   `revoke := cmd.Bool("revoke", false, "withdraw your approval on the trail")`
   and send `"action": "revoke"` when set, with the message
   `Approval revoked`. Update the usage line.
   `portal/src/app/(portal)/flows/page.tsx`: add `withdrawTrail`, a copy of
   `approveTrail` (`:156-161`) posting `{ action: "revoke" }`, and a
   **Withdraw** button after **Approve** (`:259`) with the same classes.
   → verify by `go build ./... && go test ./cmd/cli/ -count=1` → ok, and
   `cd portal && NODE_ENV=development npm ci --include=dev && unset NODE_ENV && npm run build`
   → exit 0.
   Deps: 4
   Traps:
   - The portal build writes `portal/out`. Do not commit it or `web/`
     assets; `web/` is build output (CLAUDE.md).
   - Read `portal/AGENTS.md` first (Next 16).

8. **Docs.**
   - `docs/UPGRADING.md`: a new top section, above `## Admission webhook`
     (`:10`), titled `## Approvals are append-only and can require a human`.
     Short points:
     - always on: entries are append-only and hash-chained, and record the
       trail's digests. A repeated approval is a new entry, and
       `GET …/approvals` lists them all with `action`. UPDATE and DELETE
       are refused by a trigger; deleting a trail or tenant still cascades.
       Per-request portal Basic Auth approvals are stored as `basic`.
     - new: `"action": "revoke"` and `fides approve --revoke`.
     - `FIDES_REQUIRE_HUMAN_APPROVAL=true` counts only a logged-in portal
       session's approver sign-off that covers every artifact on the trail.
       CLI and API-key approvals, delegated (`on_behalf_of`) approvals,
       Basic Auth, deployers and approvals from before this release never
       count. Re-approve in-flight trails after turning it on.
     - SARC: users sign in to Fides and press **Approve** on the trail in
       Flows. Turn the switch on only after that works. A later release
       makes it the default.
     - `fides verify-pack` checks the approval chain and lists
       pre-upgrade approvals as not hash-verified.
   - `docs/segregation-of-duties.md` and `web/segregation-of-duties.md`: a
     new section `## Append-only approvals and the human sign-off`, above
     the "Common compliant: false causes" heading, with the same content
     condensed, and one sentence at the end of `## On-behalf-of delegation`:
     with `FIDES_REQUIRE_HUMAN_APPROVAL=true` a delegated approval is
     recorded but never counts as the human approval.
   - `docs/cli-reference.md` and `web/cli-reference.md` (`:163`): add
     `[--revoke]`, and "never counts as the human approval when
     `FIDES_REQUIRE_HUMAN_APPROVAL=true` (API keys are not a login)".
   - `docs/features.md`: in the delegation paragraph (`:361-370`), add
     "unless `FIDES_REQUIRE_HUMAN_APPROVAL=true`" after "counts toward
     four-eyes".
   → verify by `bash scripts/check-docs-web-parity.sh` → exit 0;
   `grep -n '^## Approvals are append-only' docs/UPGRADING.md` → one line,
   above `## Admission webhook`;
   `grep -c 'FIDES_REQUIRE_HUMAN_APPROVAL' docs/segregation-of-duties.md web/segregation-of-duties.md docs/cli-reference.md web/cli-reference.md docs/features.md`
   → each ≥ 1; and `markdownlint-cli2` on the changed docs → 0 errors.
   Deps: none
   Traps: `docs/UPGRADING.md` has no `web/` twin, and `web/features.md`
   does not describe delegation, so only `docs/features.md` changes. The parity script
   compares headings only, so add the new heading to both
   segregation-of-duties copies.

9. **Gates** (manager).
   → `go build ./... && go vet ./...`; `go test -p 1 -count=1 ./...`; the
   CI integration command
   `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m`
   with the step 2 DSN; the full `./pkg/api/` run with the DSN (it picks up
   `TestChangeGateHonoursException` and the delegation tests, which the CI
   filter skips); and
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`
   → 0 issues.
   Deps: 1, 2, 3, 4, 5, 6, 7, 8
   Traps: plain `gosec` under the local Go 1.27 fails on export data; use
   the pinned toolchain line.

## Post-merge

1. After the CI deploy to sarc-aws, only with the owner's OK: in a sandbox
   tenant, approve a trail twice and confirm two chained rows, and that
   `UPDATE trail_approvals` is refused. Read-only otherwise.
2. With SARC: confirm that a SARC user can sign in to Fides and approve on
   Flows. Only then, with the owner's OK, set
   `FIDES_REQUIRE_HUMAN_APPROVAL=true` on sarc-aws.
3. File the follow-up issue that makes the switch the default.

## Tests

- Step 1: ledger unit tests.
- Step 2: red before steps 3–5, green after (3 runs).
- Step 6: red before, green after.
- Steps 3, 5, 6, 7, 8 and 9: the commands as listed.

## Rollback

A plain revert is not enough. The old upsert's `ON CONFLICT (trail_id,
approved_by)` needs the unique constraint that 0035 drops, so reverted code
would fail every approval with a 500. Roll back by reverting the merge
commit and then, as the table owner:

```sql
DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;
DELETE FROM trail_approvals a USING trail_approvals b
 WHERE a.trail_id = b.trail_id AND a.approved_by = b.approved_by
   AND (a.created_at, a.id) < (b.created_at, b.id);
ALTER TABLE trail_approvals ADD CONSTRAINT trail_approvals_trail_id_approved_by_key UNIQUE (trail_id, approved_by);
```

This keeps each identity's latest entry and loses the history, and a
latest `revoke` row then reads as an approval. Delete those rows too
(`DELETE FROM trail_approvals WHERE action = 'revoke'`) before re-adding
the constraint. The extra columns can stay; old code ignores them. Export
the affected trails' audit packs first, so the chain survives off-database.

## Deviations

None yet.

## Evidence

## Review triage
