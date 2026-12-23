---
status: approved
issue: 571
spec: spec/2026-12-08-571-approval-chain.md
tiers:
  1: "standard — new pure hash and verify functions with known-answer unit tests"
  2: "standard — red integration test only; its red run is the check"
  3: "heavy — migration and its down script: drops a unique constraint, adds an append-only trigger"
  4: "heavy — security (who counts as human, Basic Auth kind, service identity) and concurrency (per-trail chain lock)"
  5: "heavy — security: the change gate's human-approval and SoD verdicts"
  6: "heavy — tamper evidence: offline audit-pack verification of the chain"
  7: "light — one CLI flag and one portal button, checked by the CLI request-capture test and the portal build"
  8: "light — documentation, checked by the parity script and greps"
  9: "light — gates only, no edits"
reviewers:
  - codex       # plan review (agent-team on)
  - codex-diff  # diff review (agent-team on)
files:
  - plan/2026-12-08-571-approval-chain.md
  - spec/2026-12-08-571-approval-chain.md
  - pkg/ledger/approval.go
  - pkg/ledger/approval_test.go
  - pkg/db/migrations/0035_trail_approval_chain.sql
  - pkg/db/rollback/0035_trail_approval_chain.down.sql
  - pkg/auth/auth.go
  - pkg/api/approvals.go
  - pkg/api/auth_middleware.go
  - pkg/api/service_accounts.go
  - pkg/api/change_gate.go
  - pkg/api/sod.go
  - pkg/api/approval_chain_integration_test.go
  - pkg/api/attestation_schema_integration_test.go
  - pkg/api/approvals_delegation_test.go
  - pkg/api/exceptions_integration_test.go
  - pkg/api/signed_audit_integration_test.go
  - pkg/auditpack/evidence.go
  - pkg/auditpack/verify.go
  - cmd/cli/audit_pack.go
  - cmd/cli/audit_pack_test.go
  - cmd/cli/governance.go
  - cmd/cli/integrations_cover2_test.go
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

Decisions (spec D1–D13):

- **D1:** only a session-cookie principal (`Kind "session"`, from SSO or
  local login) can count as the human approval. With the switch on, a
  delegated approval is stored as `approver_kind = 'delegated'` and never
  counts; with it off it is stored as `session`, as today, and is excluded
  after the flip by `delegated_by IS NOT NULL`. SARC users approve with the
  existing portal **Approve** button
  (`portal/src/app/(portal)/flows/page.tsx:156-160`, `:259`). `fides
  approve` sends only bearer API keys (`pkg/api/auth_middleware.go:141-175`),
  so with the switch on it never counts as human.
- **D2:** a per-trail hash chain on `trail_approvals` (`action`,
  `artifact_digests`, `prev_hash`, `entry_hash`; `entry_hash IS NULL` means
  a legacy row). Appends take
  `pg_advisory_xact_lock(hashtextextended('approval-chain:' || $1::text, 0))`.
  The table is append-only. The unique constraint is dropped, and a
  `BEFORE UPDATE OR DELETE` trigger raises, except for a DELETE that runs
  inside another trigger **and** whose parent trail or organization is
  already gone, which is the FK cascade. `REVOKE` would do nothing: the app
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
- **D12:** a service-account key approves as
  `service-account:<service_accounts.id>` (account id, so a key rotation
  keeps the identity), so two accounts can never withdraw each other's
  approval. The static `FIDES_API_TOKEN` stays `service-account`. Only the
  approval handler changes; `approverIdentity`'s other callers
  (remediation, allowlist, change-control links) keep it as is.
- **D13:** the gate re-evaluates SoD live. If a `segregation-of-duties`
  attestation exists but the live evaluation from the effective approvals
  is incomplete (a role was withdrawn), the type counts as **missing**, so
  a control requiring it is held and a new approval re-opens it.

Hash, from spec "The chain entry":
`hashFields("fides:approval:v1", trail_id, approved_by, approver_kind, role,
action, reason, delegated_by, join(sorted digests, ","),
created_at.UTC().Format("2006-01-02T15:04:05.000000Z"), prev_hash)`. NULL
text hashes as `""`. The server sets `created_at`: now truncated to µs, or,
if not later, the latest `created_at` of **any** row on the trail plus 1 µs.
`prev_hash` comes from the latest **chained** row.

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
   Expected red: every subtest except `covered/gate` fails. That one is
   written so it fails too, because it asserts that `stale` is present and
   empty, and today's response has no `stale`.
   Deps: 1
   Traps:
   - **Subtest names split writer from gate checks**, so steps 3–5 can each
     cite exactly the ones they turn green: `<case>/sql` (seeded rows and
     direct SQL only), `<case>/row` (the stored rows and the HTTP response
     after a POST), and `<case>/gate` (`computeChangeGate` output). Each
     case is a `t.Run("<case>", …)` whose setup runs once, with those
     subtests inside it.
   - Post with `invokeRecordApproval(t, f.server, principal, trail, body)`
     (`pkg/api/approvals_delegation_test.go:134`). Build principals by hand:
     sessions are `&auth.Principal{OrgID: org, Kind: "session", Role:
     auth.RoleWriter, Email: "<name>@example.invalid"}`. For Basic Auth and
     service keys, go through `f.handler`. Basic Auth uses
     `req.SetBasicAuth` and `t.Setenv` of `PORTAL_USERNAME`,
     `PORTAL_PASSWORD` and `FIDES_API_ORG_ID=f.own["org"]`. Service keys
     use two Writer accounts created with `POST /api/v1/tenant/service-accounts`
     and keys issued with `POST /api/v1/tenant/service-accounts/{id}/keys`
     (`pkg/api/server.go:312`, `:314`), as an Admin session, sent as
     `Bearer`.
   - The gate is `f.server.computeChangeGate(ctx, org, trail)`; read
     `out["approvals"].(map[string]any)` for `human_approvers`, `stale`,
     `approvers` and `deployers`, and `out["missing_evidence"]`. Only case
     `sod-withdraw` asserts `approved`, and it seeds its own control.
   - **Every case gets its own trail**: `INSERT INTO trails (id, flow_id,
     name, tags) VALUES ($1, $2, $3, $4::jsonb)` with `f.own["flow"]`. No
     case depends on another's rows. Bind artifacts with
     `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES
     ($1, $2, $3, 'x', 'docker')`, using `fmt.Sprintf("%064x", n)`
     digests.
   - Toggle the switch with `t.Setenv("FIDES_REQUIRE_HUMAN_APPROVAL", …)`
     inside the subtest that needs it.
   - Cases:
     1. `append-only/row`: a session approves twice. There are 2 rows, both
        with `entry_hash` set. Row 1 has `prev_hash = ''`, row 2 has
        `prev_hash` = row 1's `entry_hash`, and `ledger.VerifyApprovals`
        on the rows (`ORDER BY created_at, id`) returns `0, nil`.
     2. `trigger/sql`, on rows inserted directly with SQL, no handler:
        - `UPDATE trail_approvals SET reason='x' WHERE trail_id=$1` fails
          with `append-only`.
        - `DELETE FROM trail_approvals WHERE trail_id=$1` fails with
          `append-only`.
        - `DELETE FROM trails WHERE id=$1` succeeds, and no approval rows
          remain.
        - Tenant cascade: seed a throwaway organization, flow, trail and
          approval. `DELETE FROM organizations WHERE id=$1` succeeds, and no
          rows remain.
     3. `digests/row`: with artifacts A and B bound, the entry's
        `artifact_digests` is `{A,B}` sorted.
     4. `covered/gate`: a session approval with A bound, switch on.
        `human_approvers` is 1, and `stale` is present and empty.
     5. `stale/gate`: its own trail. Bind A, a session approves, bind C.
        Switch on: `human_approvers` 0, `stale` is `[that identity]`.
        Switch off: `human_approvers` 1.
     6. `delegated-flip`, with `FIDES_DELEGATED_APPROVAL_ENABLED=true` and a
        service principal with `MayDelegateApprovals: true` delegating to a
        user inserted into `users` for the own org. With the **switch off**,
        record the delegated approval and a genuine session approval by
        another identity.
        - `row`: the delegated row is `approver_kind = 'session'` with
          `delegated_by` set (today's storage).
        - `gate`: switch off gives `human_approvers` 2. Then switch **on**,
          same rows, no new POST: `human_approvers` 1, the session one.
        - `row-on`: a delegated POST with the switch on is stored as
          `delegated`.
     7. `deployer/gate`: a session with `role: deployer`. Switch on:
        `human_approvers` 0, and the identity is in `deployers`.
     8. `basic`:
        - `row`: the stored `approver_kind` is `basic`.
        - `gate`: `human_approvers` is 0 with the switch on and 1 with it
          off.
     9. `revoke`: alice approves, then revokes (`"action": "revoke"`).
        - `row`: 201 with `status: revoked`; 2 rows, the second with
          `action = 'revoke'`. `GET …/approvals` through `f.handler` returns
          both entries, each with `action` and `artifact_digests`. Carol
          revokes without having approved: 409 `no approval to revoke`, and
          the row count is unchanged.
        - `gate`: `human_approvers` 0, and alice is not in `approvers`.
     10. `service-identity/row`: keys of two different service accounts, X
         and Y, each approve. Their rows have different `approved_by`
         values (`service-account:<id>`). Y revokes: only Y's identity gets
         a revoke row, and X's latest entry is still `approve`. X revokes
         twice: the second time gets a 409.
     11. `legacy/gate`: a row inserted directly
         (`INSERT INTO trail_approvals (org_id,trail_id,approved_by,approver_kind) VALUES (…,'session')`).
         Switch off: `human_approvers` 1. Switch on: 0.
     12. `future-legacy/row`: a legacy row inserted with
         `created_at = now() + interval '1 hour'`, then a session approval.
         The new row's `created_at` is after the legacy one, and
         `VerifyApprovals` on the rows returns `1, nil`.
     13. `concurrent/row`: 10 goroutines, 10 different sessions, released
         together by a closed channel. All return 201. `VerifyApprovals`
         over the rows returns `0, nil`, and `created_at` is strictly
         increasing.
     14. `sod-withdraw/gate`, switch off:
         - Setup: seed a control for the own org with
           `required_types = '{segregation-of-duties}'`, and a trail with
           tags `{"committer":"c@example.invalid"}`. A session approver and
           a session deployer, distinct identities, record approvals. Then
           `computeChangeGate` and `emitSegregationOfDutiesAttestation`
           record a compliant SoD attestation.
         - The control is in `passed`.
         - The deployer revokes. The control is now in `missing_evidence`,
           not `passed`, and `approved` is false.
         - The deployer approves again: the control is back in `passed`.
   - Local Postgres: `docker run -d --rm --name fides571 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides -p 55471:5432 postgres:15-alpine -c fsync=off -c synchronous_commit=off -c full_page_writes=off`.
     Remove it when done.

3. **Migration and down script.**
   `pkg/db/migrations/0035_trail_approval_chain.sql` (new), idempotent:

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
     -- Only the FK cascade passes: it runs inside the RI trigger, after the parent row is gone.
     IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1
        AND (NOT EXISTS (SELECT 1 FROM trails WHERE id = OLD.trail_id)
             OR NOT EXISTS (SELECT 1 FROM organizations WHERE id = OLD.org_id)) THEN
       RETURN OLD;
     END IF;
     RAISE EXCEPTION 'trail_approvals is append-only';
   END $$;
   DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;
   CREATE TRIGGER trail_approvals_append_only BEFORE UPDATE OR DELETE ON trail_approvals
       FOR EACH ROW EXECUTE FUNCTION fides_trail_approvals_append_only();
   ```

   `pkg/db/rollback/0035_trail_approval_chain.down.sql` (new; not under
   `migrations/`, so the migrator never embeds it). It is one transaction,
   `BEGIN; … COMMIT;`, run in this order:
   1. `DROP TRIGGER IF EXISTS trail_approvals_append_only ON trail_approvals;`
      and `DROP FUNCTION IF EXISTS fides_trail_approvals_append_only();`
   2. Delete every row of an identity whose latest entry is a revoke:
      `DELETE FROM trail_approvals t USING (SELECT DISTINCT ON (trail_id, approved_by) trail_id, approved_by, action FROM trail_approvals ORDER BY trail_id, approved_by, created_at DESC, id DESC) l WHERE l.action = 'revoke' AND t.trail_id = l.trail_id AND t.approved_by = l.approved_by;`
   3. Keep the latest row per identity:
      `DELETE FROM trail_approvals a USING trail_approvals b WHERE a.trail_id = b.trail_id AND a.approved_by = b.approved_by AND (a.created_at, a.id) < (b.created_at, b.id);`
   4. `DROP INDEX IF EXISTS idx_trail_approvals_chain;`, then drop the four
      columns, so every surviving row is legacy on a later upgrade.
   5. `ALTER TABLE trail_approvals ADD CONSTRAINT trail_approvals_trail_id_approved_by_key UNIQUE (trail_id, approved_by);`
   6. `DELETE FROM schema_migrations WHERE version = '0035_trail_approval_chain.sql';`

   Test changes:
   - Add `"0035_trail_approval_chain.sql"` to the list in
     `applyAttestationValidationMigration`
     (`pkg/api/attestation_schema_integration_test.go:19`).
   - Call it after the `schema.sql` exec in
     `pkg/api/exceptions_integration_test.go:32-35`.
   - In `pkg/api/approvals_delegation_test.go`, replace the `reset()`
     `DELETE` (`:186`) with a fresh trail per subtest: a helper that
     inserts one and returns its id.
   - Add case 15 to `TestIntegrationApprovalChain`, `rollback-cycle/sql`,
     using only SQL and `db.Migrate`:
     1. Seed alice (approve) and bob (approve, then revoke) as chained-shape
        rows inserted with SQL.
     2. Run the down file through `f.pool.Exec`.
     3. Expect: only alice's row remains, the unique constraint exists, the
        chain columns and the trigger are gone, and `schema_migrations`
        lacks `0035`.
     4. Run `db.Migrate(ctx, f.pool)`: the trigger and columns are back,
        and alice's row has `entry_hash IS NULL`.
   → verify by step 2's command with `-run '^TestIntegrationApprovalChain$/^(trigger|rollback-cycle)$/^sql$'`
   → PASS, and `go test -p 1 ./pkg/db/ -count=1` → ok (the `schema.sql` ↔
   `0001_init.sql` test is unaffected). The handler suites run at step 4,
   not here: the old upsert cannot work without the constraint.
   Deps: 2
   Traps:
   - Do **not** touch `schema.sql` or `0001_init.sql`. Recent migrations
     (`0034`) leave them alone, and `pkg/db/migrate_test.go:15-25` keeps the
     two byte-identical.
   - Number 0035. If the lead renumbers it at merge, update the helper
     list, the down file's name and its `schema_migrations` version too.
   - Confirm the constraint name in a scratch psql (`\d trail_approvals`)
     before relying on it.
   - Shared-database tests apply this file repeatedly, so every statement
     must be a no-op the second time.
   - The fixture's private schema is first on `search_path`, so
     `db.Migrate` and the down file act on it. Check that
     `schema_migrations` resolves there too, not in `public`.
   - Heavy-step evidence: record the step 2 red run of these subtests as
     `- 3 red:`.

4. **Writer.** `pkg/api/approvals.go`, `pkg/auth/auth.go`,
   `pkg/api/service_accounts.go`, `pkg/api/auth_middleware.go`:
   - Add `func humanApprovalRequired() bool { return
     os.Getenv("FIDES_REQUIRE_HUMAN_APPROVAL") == "true" }`, next to
     `delegatedApprovalEnabled` (`:46-48`).
   - D12:
     - `auth.Principal` (`pkg/auth/auth.go:41-57`) gains
       `ServiceAccountID uuid.UUID`.
     - `authServiceAccountKey` (`pkg/api/service_accounts.go:53-91`) also
       selects `sa.id` and sets it.
     - Add `approvalIdentity(p)` next to `approverIdentity`: when
       `p.Kind == "service" && p.ServiceAccountID != uuid.Nil`, it returns
       `"service-account:" + id`, otherwise `approverIdentity(p)`.
     - Use it at `:151` and `:175` only.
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
     3. read the chain head:
        `SELECT entry_hash FROM trail_approvals WHERE trail_id=$1 AND entry_hash IS NOT NULL ORDER BY created_at DESC, id DESC LIMIT 1`
        (`sql.ErrNoRows` means `""`), and the ordering floor from all rows:
        `SELECT max(created_at) FROM trail_approvals WHERE trail_id=$1`
        (`sql.NullTime`);
     4. read the digests:
        `SELECT sha256 FROM artifacts WHERE trail_id=$1 AND org_id=$2 ORDER BY sha256`;
     5. set `created_at` (now in UTC truncated to µs, or floor + 1 µs if
        not later), then `entry_hash = ledger.ApprovalHash(…)`;
     6. `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind, reason, role, delegated_by, action, artifact_digests, prev_hash, entry_hash, created_at) VALUES (…)`,
        passing the digests with `pq.Array`.
   - The response adds `action`, `artifact_digests` and `entry_hash`;
     `status` is `"revoked"` for a revoke. The SoD refresh after it stays.
   - `handleListApprovals` (`:207-251`): select and return `action` and
     `artifact_digests` too.
   - `pkg/api/auth_middleware.go:121-122`: after `resolvePortalPrincipal`,
     set `principal.Kind = "basic"`, with a one-line comment: per-request
     shared credential, not a login (#571).
   → verify by step 2's command with `-run '^TestIntegrationApprovalChain$/[^/]+/^(row|row-on|sql)$'`
   → PASS (every `row`, `row-on` and `sql` subtest). Then, with the DSN,
   `go test -p 1 ./pkg/api/ -run 'Delegation|ChangeGateHonoursException|ServiceAccount' -count=1 -timeout 30m`
   → ok.
   Deps: 1, 3
   Traps:
   - `resolvePortalPrincipal` is also used by `/login`
     (`pkg/api/login_handlers.go:306`). Set `Kind` only in the middleware,
     so a real login stays `session`.
   - Do not change `approverIdentity` itself. Remediation's proposer/approver
     checks (`pkg/api/remediation.go:78`, `:316`, `:354`) depend on it.
   - Hash the stored values exactly: the role after defaulting, the reason
     as sent (`""` when empty), `delegated_by` `""` when not delegated.
   - `grep -rn 'BasicAuth' pkg/api/*_test.go` before the change. Fix any
     test that expects a Basic Auth approval to be stored as `session`.
   - Delegated with the switch off must still return `"kind": "session"`
     (`pkg/api/delegation_e2e_integration_test.go:165`).
   - Heavy-step evidence: record the step 2 red run of these subtests as
     `- 4 red:`.

5. **Readers and gate.** Add `effectiveApprovals(ctx, orgID, trailID)
   ([]approvalEntry, error)` to `pkg/api/approvals.go`. It runs the
   `DISTINCT ON` query from the spec ("The readers"), drops revokes and
   sorts by `created_at`.
   - `pkg/api/sod.go:124-155`: split the read into
     `evaluateTrailSoD(ctx, orgID, trailID) (sodAttestation, error)`. It
     reads the committer tag and the effective approvals and returns
     `evaluateSegregationOfDuties(…)`. `recordSegregationOfDutiesAttestation`
     calls it and keeps the rest of its body unchanged.
   - `pkg/api/change_gate.go`:
     - After `typeCompliant` is filled (`:15-40`), D13: if
       `typeCompliant[SegregationOfDutiesAttestationType]` is present,
       call `evaluateTrailSoD`. When the result is `incomplete`,
       `delete(typeCompliant, SegregationOfDutiesAttestationType)`, so
       the control falls into `missing`.
     - `:101-130`: use the helper. Count `humanApprovers` with
       `countsAsHuman(e, current)`:
       - switch off: kind is `session` or `basic`;
       - switch on: chained, kind `session`, no `delegated_by`, role
         `approver`, and the digests cover `current`.
       Read `current` once with
       `SELECT sha256 FROM artifacts WHERE trail_id=$1 AND org_id=$2`.
     - Collect `stale` (switch on): every rule but coverage holds. Add
       `"stale": stale` (never nil) to the `approvals` map (`:209-215`).
   - Keep the existing rule that a failed iteration is an error, not a
     short result (`rows.Err()`).
   → verify by step 2's command: all subtests pass, 3 runs (`-count=3`).
   Then, with the DSN,
   `go test -p 1 ./pkg/api/ -run 'SoD|SegregationOfDuties|Delegation|ChangeGate|Pagination|SignedAudit' -count=1 -timeout 30m`
   → ok.
   Deps: 4
   Traps:
   - The gate query had no `org_id` filter; the helper adds one
     (`computeChangeGate` has `orgID`).
   - The switch-off count must equal today's for every existing fixture.
     Legacy `session` rows, and delegated rows stored as `session`, still
     count.
   - D13 must not change any existing SoD test: today a trail with a
     compliant SoD attestation always has all three roles, unless a role
     was changed by the old upsert.
   - Heavy-step evidence: record the step 2 red run of the `gate` subtests
     as `- 5 red:`.

6. **Audit pack.** Red tests first:
   - `cmd/cli/audit_pack_test.go`: replace `[]byte("[]")` for
     `approvals.json` (`:190`) with a package-level
     `var fixtureApprovals = "[]"`. Add `TestVerifyPackApprovalChain`. It
     builds rows with `ledger.ApprovalHash` in `to_jsonb` shape
     (`created_at` as `"2026-12-23T10:00:00.123456+00:00"`):
     - one legacy and two chained rows → exit OK, and the output contains
       `1 approvals predate the approval chain`;
     - the same with the second chained row's `reason` changed → exit
       violation.
   - The real path. In `pkg/api/signed_audit_integration_test.go`, add a
     subtest at the end of `TestSignedAuditPackIntegration` (`:35`):
     1. Create a fresh trail in `f.own["org"]` with one bound artifact.
     2. Through `invokeRecordApproval`, alice approves and bob approves
        then revokes.
     3. `GET /api/v1/trails/{id}/audit-package` for that trail, signed
        with the test's current key; copy the request in the `get` closure
        at `:118`.
     4. `auditpack.Verify` succeeds with `LegacyApprovals == 0`.
     5. `approvals.json` in the ZIP has 3 rows; the last is bob's
        `revoke`, and each has `artifact_digests`.
     Tampering is covered by the CLI test above: a changed row breaks the
     signature here before the chain check runs.

   Run both red (the CLI cases fail; the server subtest fails on
   `LegacyApprovals`). Then:
   - `pkg/auditpack/verify.go:31-34`: add `LegacyApprovals int` to `Result`.
   - `pkg/auditpack/evidence.go`, after the ledger check (`:97-106`):
     - Decode `approvals` into `ledger.Approval`. Each row's `trail_id`
       must equal `trail.ID`; parse `created_at` with `time.RFC3339Nano`;
       a NULL `entry_hash` means `Legacy`.
     - Call `ledger.VerifyApprovals`. An error returns
       `fmt.Errorf("invalid approval chain: %w", err)`, a violation.
     - Set `r.LegacyApprovals`.
   - `cmd/cli/audit_pack.go:143-144` (the default branch): when
     `result.LegacyApprovals > 0`, print
     `%d approvals predate the approval chain and are not hash-verified`,
     indented two spaces like the incomplete reasons.
   → verify by
   `go test ./pkg/auditpack/ ./cmd/cli/ -run 'VerifyPack|Archive|Retained' -count=1 -v`
   → PASS, and
   `go test -p 1 ./pkg/api/ -run '^TestSignedAuditPackIntegration$' -count=1 -v -timeout 30m`
   with the DSN → PASS.
   Deps: 1, 5
   Traps:
   - Decode with a local struct of pointers (`*string` for `reason`,
     `delegated_by`, `prev_hash`, `entry_hash`), because legacy rows have
     NULLs. `approvals.json` is read non-strict (`evidence.go:60`); keep
     that, so new columns stay compatible.
   - Old packs have rows without the new keys: they are legacy rows and
     verify.
   - The test's existing legacy inserts (`:55`, and `:285` inside a
     concurrent-export subtest) are on `f.own["trail"]`. The new subtest
     uses its own trail, so a legacy insert never lands after a chained
     row in a verified pack.
   - The existing assertion `len(got.Incomplete) != 2` (`:153`) stays
     true: D8 adds nothing to `Incomplete`.
   - Heavy-step evidence: record the red runs as `- 6 red:`.

7. **CLI and portal.**
   - `cmd/cli/governance.go:354-373`: add
     `revoke := cmd.Bool("revoke", false, "withdraw your approval on the trail")`
     and send `"action": "revoke"` when set, with the message
     `Approval revoked`. Update the usage line.
   - Extend `TestHandleApprove` (`cmd/cli/integrations_cover2_test.go:213`)
     with a second call using `--revoke`: the path is the same, and
     `got.body["action"] == "revoke"`. The first call has no `action` key.
   - `portal/src/app/(portal)/flows/page.tsx`: add `withdrawTrail`, a copy
     of `approveTrail` (`:156-161`) posting `{ action: "revoke" }` and then
     `evalGate(trailId)`, and a **Withdraw** button after **Approve**
     (`:259`) with the same classes.
   → verify by `go build ./... && go test ./cmd/cli/ -run 'HandleApprove' -count=1 -v`
   → PASS;
   `cd portal && NODE_ENV=development npm ci --include=dev && unset NODE_ENV && npm run build`
   → exit 0; and `grep -n 'action: "revoke"' "portal/src/app/(portal)/flows/page.tsx"`
   → one line.
   Deps: 4
   Traps:
   - The portal has no test runner (`portal/package.json` has no test
     script), so the button's behaviour is checked by the API's
     `revoke/row` and `revoke/gate` subtests, which receive the same body.
     Post-merge item 1 checks it in a browser.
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
       Per-request portal Basic Auth approvals are stored as `basic`, and
       service-account keys approve as `service-account:<account id>`.
     - during the rolling deploy, an approval served by a pod still on the
       old version fails with a 500 until that pod is replaced; retry it.
     - rollback is `pkg/db/rollback/0035_trail_approval_chain.down.sql`,
       not a plain revert, and it discards approval history. Export audit
       packs first.
     - new: `"action": "revoke"` and `fides approve --revoke`. A withdrawn
       approver or deployer re-opens the SoD control.
     - `FIDES_REQUIRE_HUMAN_APPROVAL=true` counts only a logged-in portal
       session's approver sign-off that covers every artifact on the trail.
       CLI and API-key approvals, delegated (`on_behalf_of`) approvals,
       including ones recorded before the flip, Basic Auth, deployers and
       approvals from before this release never count. Re-approve in-flight
       trails after turning it on.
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
   does not describe delegation, so only `docs/features.md` changes. The
   parity script compares headings only, so add the new heading to both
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

1. After the CI deploy to sarc-aws, only with the owner's OK, in a sandbox
   tenant:
   - approve a trail twice and confirm two chained rows;
   - confirm that `UPDATE trail_approvals` is refused;
   - press **Withdraw** in the portal and confirm the gate holds.

   Read-only otherwise.
2. With SARC: confirm that a SARC user can sign in to Fides and approve on
   Flows. Only then, with the owner's OK, set
   `FIDES_REQUIRE_HUMAN_APPROVAL=true` on sarc-aws.
3. File the follow-up issue that makes the switch the default.

## Tests

- Step 1: ledger unit tests.
- Step 2: red before steps 3–5, green after (3 runs). Steps 3, 4 and 5 each
  cite the subtests they turn green.
- Step 6: CLI and server red before, green after.
- Steps 3, 5, 6, 7, 8 and 9: the commands as listed.

## Rollback

Not a plain revert: the old upsert's `ON CONFLICT (trail_id, approved_by)`
needs the constraint that 0035 drops, so reverted code fails every approval
with a 500. Instead:

1. Export the affected trails' audit packs, so the chain survives
   off-database.
2. Run `pkg/db/rollback/0035_trail_approval_chain.down.sql` as the table
   owner. It is one transaction:
   - it removes every row of a withdrawn identity and keeps the latest row
     of each other identity;
   - it drops the chain columns, trigger, function and index;
   - it restores the unique constraint;
   - it deletes `0035` from `schema_migrations`.
3. Revert the merge commit and deploy.

A later upgrade re-applies 0035, and every surviving row is legacy. Step
3's `rollback-cycle/sql` subtest proves the upgrade → rollback → upgrade
cycle with an active and a withdrawn identity. Approval history is lost by
design.

## Deviations

- **Step 5, gate error handling.** The old approvals query in
  `computeChangeGate` ignored a query error and read it as "no
  approvals" (`if arows, aerr := …; aerr == nil`). `effectiveApprovals`
  returns the error, and the gate returns it as a 500. This follows the
  file's own rule that a dropped row must not read as a short result.
- **Step 6, red runs.** The server subtest `approval chain` could not show
  a behavioural red: before the change it did not compile
  (`auditpack.Result` had no `LegacyApprovals`), and with only the field
  added it would pass trivially. The CLI test's red stopped at its first
  case (`t.Fatalf`), so the tampered-row case was observed only green
  (exit 2, `invalid approval chain`).
- **Step 7, portal build.** The documented build fails on the unchanged
  HEAD too: `npm ci` does not install `zod-to-json-schema`, an optional
  peer of `@mcp-b/webmcp-ts-sdk` that Turbopack still resolves. Not fixed
  here (out of scope; a `package.json` change). Compilation of this change
  was proven in a scratch copy with that peer added (Evidence 7).
- **codex-diff r1 F2, rollout.** Fixed in the docs only. The old reader
  cannot be changed, and preventing the overlap in code would mean setting
  `strategy: Recreate` on `fides-server` in `kubernetes/fides-deploy.yaml`,
  which is outside `files:` and is a deploy decision. Without that change the
  drain is a manual step before merging.
- **codex-diff r1 F5, new invariant.** The trigger now also checks INSERT, so
  an approval must reference a trail in its own organization. The signed-audit
  test seeded a foreign-org row on purpose. It now seeds that row with the
  trigger disabled, as pre-upgrade data, which keeps the export's org-filter
  coverage. Pre-upgrade rows that break the invariant are not cleaned up.
- **codex-diff r1 F7, schema.** `trail_approvals.created_at` becomes NOT
  NULL (the down script makes it nullable again). `schema.sql` is unchanged,
  because `0001_init.sql` must stay byte-identical to it.
- Rollout (lead decision under the owner's 2026-12-23 instruction to use the lead's suggestions): instead of a manual scale-to-zero on sarc-aws, `kubernetes/fides-deploy.yaml` and `charts/fides/templates/deployment.yaml` set `strategy: Recreate` on the server, so old and new pods never overlap. Both files are outside `files:`; UPGRADING updated to match.

- Merge: migration renumbered 0035 -> 0039 at merge time because another branch merged 0035 first; file renamed and references updated, no SQL change.

## Evidence

- 1: pkg/ledger/approval.go
- 1: pkg/ledger/approval_test.go
- 1: `go test ./pkg/ledger/ -run 'Approval' -count=1 -v` → PASS (TestApprovalHashKnownAnswer, TestVerifyApprovals)
- 2: pkg/api/approval_chain_integration_test.go
- 2: `go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain$' -count=1 -v -timeout 30m` (unchanged code, postgres:15-alpine on 55471) → FAIL on every subtest, `covered/gate` included (`approvals.stale missing`); causes as planned: `column "action" does not exist` (row subtests, rollback-cycle), UPDATE/DELETE not refused (trigger), stale/deployer/basic/legacy/delegated-flip counted as human with the switch on, revoke stored as an approval, SoD control still `passed` after the deployer withdrew
- 3 red: the step 2 run → `trigger/sql` FAIL (`UPDATE … err = <nil>, want append-only`, same for DELETE), `rollback-cycle/sql` FAIL (`column "action" … does not exist`)
- 3: pkg/db/migrations/0035_trail_approval_chain.sql
- 3: pkg/db/rollback/0035_trail_approval_chain.down.sql
- 3: pkg/api/attestation_schema_integration_test.go
- 3: pkg/api/exceptions_integration_test.go
- 3: pkg/api/approvals_delegation_test.go
- 3: `go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain$/^(trigger|rollback-cycle)$/^sql$' -count=1 -v -timeout 30m` → PASS (trigger/sql incl. trail and tenant cascades, rollback-cycle/sql); `go test -p 1 ./pkg/db/ -count=1` → ok; constraint name confirmed as Postgres's default `<table>_<cols>_key` in a scratch schema
- 4 red: the step 2 run → every `row`/`row-on` subtest FAIL (`append-only/row`, `digests/row`, `delegated-flip/row`, `delegated-flip/row-on`, `basic/row`, `revoke/row` (`status = approved, want revoked`), `service-identity/row`, `future-legacy/row`, `concurrent/row`), all on `column "action" does not exist` or the upsert
- 4: pkg/api/approvals.go
- 4: pkg/auth/auth.go
- 4: pkg/api/service_accounts.go
- 4: pkg/api/auth_middleware.go
- 4: `go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain$/[^/]+/^(row|row-on|sql)$' -count=1 -v -timeout 30m` → PASS (all 12 row/row-on/sql subtests); `go test -p 1 ./pkg/api/ -run 'Delegation|ChangeGateHonoursException|ServiceAccount' -count=1 -timeout 30m` → ok
- 5 red: the step 2 run → every `gate` subtest FAIL: `covered/gate` (`stale missing`), `stale/gate`, `delegated-flip/gate` (`switch on, same rows: human_approvers = 2, want 1`), `deployer/gate`, `basic/gate` (`switch on: human_approvers = 1, want 0`), `revoke/gate` (revoked approver still counted), `legacy/gate`, `sod-withdraw/gate` (`after the only deployer withdrew: control passed, want missing`)
- 5: pkg/api/change_gate.go
- 5: pkg/api/sod.go
- 5: `go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain$' -count=3 -v -timeout 30m` → ok, 105 PASS (35 per run: every case and subtest), 0 FAIL; `go test -p 1 ./pkg/api/ -run 'SoD|SegregationOfDuties|Delegation|ChangeGate|Pagination|SignedAudit' -count=1 -timeout 30m` → ok
- 6 red: `go test ./cmd/cli/ -run 'TestVerifyPackApprovalChain' -count=1 -v` (before the verifier change) → FAIL: `got exit 0, expected 0 and "1 approvals predate the approval chain"` (the legacy-note case; the test stops there, so the tampered case was not reached in the red run); the server subtest `approval chain` did not compile before the change (`got.LegacyApprovals undefined`), see Deviations
- 6: pkg/auditpack/verify.go
- 6: pkg/auditpack/evidence.go
- 6: cmd/cli/audit_pack.go
- 6: cmd/cli/audit_pack_test.go
- 6: pkg/api/signed_audit_integration_test.go
- 6: `go test ./pkg/auditpack/ ./cmd/cli/ -run 'VerifyPack|Archive|Retained' -count=1 -v` → PASS (TestVerifyPackApprovalChain: legacy note printed, tampered row → exit 2 `invalid approval chain`); `go test -p 1 ./pkg/api/ -run '^TestSignedAuditPackIntegration$' -count=1 -v -timeout 30m` → PASS, incl. new subtest `approval_chain` (real POSTs → signed export → `auditpack.Verify`, `LegacyApprovals == 0`, 3 rows with chain fields, last is bob's revoke)
- 7: cmd/cli/governance.go
- 7: cmd/cli/integrations_cover2_test.go
- 7: portal/src/app/(portal)/flows/page.tsx
- 7: `go build ./... && go test ./cmd/cli/ -run 'HandleApprove' -count=1 -v` → PASS (plain approve sends no `action`; `--revoke` sends `action: revoke` to the same path); `grep -n 'action: "revoke"' "portal/src/app/(portal)/flows/page.tsx"` → 1 line (165)
- 7: `cd portal && NODE_ENV=development npm ci --include=dev && unset NODE_ENV && npm run build` → ci 0, build exit 1 `Module not found: Can't resolve 'zod-to-json-schema'` (from `@mcp-b/webmcp-ts-sdk`); the same build of unchanged HEAD in a scratch copy fails identically (pre-existing, see Deviations). With the optional peer added in the scratch copy only (`npm i --no-save zod-to-json-schema@3.25.2`): HEAD build → exit 0, this change's `flows/page.tsx` → exit 0, and the "Withdraw" button is in the emitted chunk. No `portal/out`, `.next` or `web/` output left in the worktree
- 8: docs/UPGRADING.md
- 8: docs/segregation-of-duties.md
- 8: web/segregation-of-duties.md
- 8: docs/cli-reference.md
- 8: web/cli-reference.md
- 8: docs/features.md
- 8: `bash scripts/check-docs-web-parity.sh` → exit 0 ("docs/ and web/ document the same sections."); `grep -n -E '^## (Approvals are append-only|Admission webhook)' docs/UPGRADING.md` → 10 and 41; `grep -c FIDES_REQUIRE_HUMAN_APPROVAL` → 2, 2, 1, 1, 1 on the five docs; `markdownlint-cli2` on the six changed docs → 0 errors
- 9: `go build ./... && go vet ./...` → ok; `go test -p 1 -count=1 ./...` (no DSN) → exit 0, 32 packages ok
- 9: `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v -timeout 30m` (keyword DSN, postgres:15-alpine on 55471) → all 5 packages ok, 716 PASS, 0 FAIL, 0 SKIP
- 9: `go test -p 1 ./pkg/api/ -count=1 -timeout 30m` with the DSN (incl. TestChangeGateHonoursException and the delegation tests) → ok
- 9: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high -quiet ./...` → rc 0, no issues
- r1 red: with the committed (HEAD) `0035_trail_approval_chain.sql`, `.down.sql`, `change_gate.go` and `sod.go` put back temporarily, `go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain(UnderRLS)?$/^(trigger|sod-collision|rollback-cycle|rollback-two-tenants)$' -count=1 -v` (Postgres on `-p 127.0.0.1::5432`) → FAIL for each finding: `TRUNCATE: err = <nil>` (F3, also as the owner under RLS); `nested delete with both parents present: err = <nil>` and `approval on another tenant's trail: err = <nil>` (F5); `live collision: sod-571 failed=false approved=true` (F4); `a legacy row kept a NULL created_at` (F7); `down script as the owner under forced RLS: pq: could not create unique index "trail_approvals_trail_id_approved_by_key" (23505)` (F1). Fix files restored afterwards
- r1: `go test ./pkg/ledger -run Approval -count=1` → ok; the fixed vector `47b5c8b8…6e7705` was cross-checked outside Go (Python sha256 over the `<len>:<field>` framing) (F8)
- r1: `go test -p 1 ./pkg/api/ -run '^TestIntegrationApprovalChain(UnderRLS)?$' -count=3 -v` → ok, 40 PASS per run, incl. the new `TestIntegrationApprovalChainUnderRLS` (NOBYPASSRLS role owns `trail_approvals` and the trigger function, `ApplyRLS` forces RLS: tenant-scoped refusals, TRUNCATE, a genuine trail cascade, the down script with two tenants and no tenant set, then `db.Migrate` as that role with untimed legacy rows in both tenants)
- r1: `go build ./... && go vet ./...` → ok; `go test -p 1 -count=1 ./...` (no DSN) → 32 packages ok; the CI integration command → 5 packages ok, 721 PASS, 0 FAIL, 0 SKIP; `go test -p 1 ./pkg/api/ -count=1 -timeout 30m` with the DSN → ok; gosec (pinned) → rc 0; docs parity → 0; `markdownlint-cli2 docs/UPGRADING.md` → 0 errors

## Review triage

- codex r1: 7 findings
- codex r1 F1 [blocker] the rollback leaves 0035 recorded as applied, omits revoke rows from the SQL block, and the forward rollout breaks old writers => fixed (plan: a tested one-transaction down script, `pkg/db/rollback/0035_trail_approval_chain.down.sql`, removes withdrawn identities, dedupes, drops the chain columns, trigger and function, restores the constraint and deletes the `schema_migrations` row; subtest `rollback-cycle/sql` proves upgrade → rollback → upgrade with an active and a withdrawn identity; the rolling-deploy 500 window is documented in spec Risks and `UPGRADING.md`, because no constraint can serve both the old upsert and append-only inserts)
- codex r1 F2 [blocker] a withdrawal can leave a satisfied SoD control green, because the incomplete result is never recorded => fixed (spec D13, plan step 5: the gate re-evaluates SoD live and treats the type as missing when incomplete; subtest `sod-withdraw/gate` checks passed → missing after the only deployer withdraws → passed after re-approval)
- codex r1 F3 [blocker] different service accounts share the identity `service-account` and could withdraw each other's approval => fixed (spec D12, plan step 4: approvals use `service-account:<service_accounts.id>` via a new `Principal.ServiceAccountID`; the account id rather than the key id, so rotating a key keeps the identity; `approverIdentity` is unchanged for remediation and the rest; subtest `service-identity/row` uses two real keys)
- codex r1 F4 [blocker] step 3's checkpoint ran the handler suites against the old upsert after dropping its constraint, and whole subtests mixed writer and gate checks => fixed (plan: step 3 checks only `sql` subtests on seeded rows; the handler suites move to step 4; subtests are split into `sql`, `row` and `gate`, and each step's `-run` names its own)
- codex r1 F5 the first chained row can sort before a future-dated legacy row => fixed (spec "The chain entry", plan step 4: the ordering floor is `max(created_at)` over all trail rows, while `prev_hash` comes from chained rows; subtest `future-legacy/row`)
- codex r1 F6 the switch-flip test wrote separate rows per mode, and case 5 depended on case 4 => fixed (plan: `delegated-flip` records one delegated row and one session row with the switch off, then flips the same rows: 2 → 1; every case has its own trail and setup)
- codex r1 F7 the public interfaces lacked behavioural acceptance checks => fixed for the API, CLI and pack (plan: `revoke/row` asserts GET returns the approve and revoke with digests; step 6 adds a real POST → signed export → `auditpack.Verify` subtest in `TestSignedAuditPackIntegration`; step 7 extends `TestHandleApprove` with `--revoke`); the portal part is rejected: the portal has no test runner, the button sends the same body the API subtests cover, and post-merge item 1 checks it in a browser
- codex r1 claim "the trigger admits only FK-cascade deletes" refuted => fixed (spec D2, plan step 3: the trigger also requires the parent trail or organization to be gone, which is the shape of an RI cascade; wording corrected; subtest `trigger/sql` adds the tenant cascade)
- codex-diff r1: 8 findings
- codex-diff r1 F1 [blocker] the rollback cleanup cannot see other tenants under forced RLS => fixed (pkg/db/rollback/0035_trail_approval_chain.down.sql: lifts FORCE for its transaction and restores it if it was set; the 0035 backfill uses the same `was_forced` pattern as 0033; tested as a non-superuser owner with two tenants)
- codex-diff r1 F2 [blocker] old gate readers in a mixed-version rollout can count a withdrawn sign-off => fixed (docs/UPGRADING.md: drain the old version first, by scaling `fides-server` to 0 before merging, because the default rolling update overlaps pods; a code-level guard would need a deploy-manifest change, see Deviations)
- codex-diff r1 F3 [blocker] TRUNCATE bypasses the row trigger => fixed (pkg/db/migrations/0035_trail_approval_chain.sql: `BEFORE TRUNCATE ... FOR EACH STATEMENT` guard on the same function; tested as superuser and as the owner)
- codex-diff r1 F4 [blocker] live SoD collisions do not feed the current gate verdict => fixed (pkg/api/change_gate.go: a live collision marks the SoD type failed even when no attestation is recorded yet; a live pass never overrides a recorded failure; tested against a previously compliant trail)
- codex-diff r1 F5 the trigger cannot tell a deleted parent from one hidden by RLS => fixed (pkg/db/migrations/0035_trail_approval_chain.sql: INSERT now requires the trail to belong to the approval's organization, so wherever an approval is visible its trail is too; tested with a nested non-cascade delete, under forced RLS)
- codex-diff r1 F6 the gate reads effective approvals twice => fixed (pkg/api/change_gate.go, pkg/api/sod.go: one read feeds both the live SoD check and the approver lists)
- codex-diff r1 F7 a NULL legacy created_at sorts after the chain => fixed (pkg/db/migrations/0035_trail_approval_chain.sql: backfills NULL to the epoch and sets NOT NULL before the trigger exists; tested through append, withdrawal and exporter order)
- codex-diff r1 F8 the hash test computes its expected value with the production helper => fixed (pkg/ledger/approval_test.go: a fixed literal digest, cross-checked outside Go)
