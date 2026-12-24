---
status: approved
issue: 592
spec: spec/2026-12-23-592-exposure-ledger-trail.md
tiers:
  1: "heavy — security: reserved type and client write refusal"
  2: "heavy — signed evidence; the tests are the only oracle for the chain"
  3: "heavy — ledger writes and concurrency"
  4: "heavy — changes the #585 transaction and the shared attestation append"
  5: "standard — three query filters with a regression test"
  6: "standard — one read route and Swagger"
  7: "light — documentation, checked by the parity script and markdownlint"
  8: "light — gates only, no edits"
reviewers:
  - codex        # plan review: agent-team on and steps are heavy
  - codex-diff   # diff review: a provider other than the implementer (Claude)
files:
  - plan/2026-12-23-592-exposure-ledger-trail.md
  - pkg/api/exposure_ledger.go
  - pkg/api/exposure_ledger_integration_test.go
  - pkg/api/exposure_job.go
  - pkg/api/exposure_job_integration_test.go
  - pkg/api/reserved_types.go
  - pkg/api/reserved_types_test.go
  - pkg/api/reserved_types_integration_test.go
  - pkg/api/trail_guard.go
  - pkg/api/ingest_handlers.go
  - pkg/api/attest_fetch.go
  - pkg/api/branch_protection.go
  - pkg/api/servicenow_handlers.go
  - pkg/api/server.go
  - pkg/api/attestation_chain.go
  - pkg/api/console_ui.go
  - pkg/api/metrics.go
  - pkg/api/compliance_correlation.go
  - pkg/api/swagger.go
  - pkg/api/auth_routes_integration_test.go
  - docs/verifying-a-fides-audit-pack.md
  - web/verifying-a-fides-audit-pack.md
  - docs/features.md
  - web/features.md
  - docs/UPGRADING.md
dependencies: []
---

# Plan: Exposure ledger trail (vuln-exposure)

## Summary of the decisions

- **D1:** `vuln-exposure` is a reserved attestation type.
- **D2:** flow `fides-exposure`, trail `exposure-ledger`, `git_commit ''`,
  `ON CONFLICT DO NOTHING`, advisory xact lock
  `hashtext('fides-exposure-trail-'||org)` on the create path only.
- **D3:** new segment `exposure-ledger-000002`, `-000003`, ... at 5 000
  attestations; its first record carries `previous_trail_id` and
  `previous_chain_head`.
- **D4:** free function over `*sql.Tx`, `insertAttestation`, `ingestOrg nil`.
- **D5:** issue's payload plus `opened_at` and `finding_status`.
- **D6:** `closed` uses the environment's newest snapshot id; others
  `last_snapshot_id`.
- **D7:** `artifact_sha256` column NULL; `Name` clamped to 100 bytes;
  `is_compliant = true` with a comment.
- **D8:** a ledger error rolls back the whole tenant transaction.
- **D9:** clients get 403 for any record on a ledger trail and for creating a
  trail in the flow. Anchoring stays allowed.
- **D10:** the type is left out of compliance counts.
- **D11:** no `trail.changed` event for the type.
- **D12:** `GET /api/v1/exposure/ledger`.
- **D13:** export through the existing signed audit pack.
- **D14:** no new switch. No migration (0044 stays free). No new dependency.

## Precondition

The #585 code is on this branch: `pkg/api/exposure_job.go` exists with
`matchOrg`, and `grep -n 'events\.\(Enqueue\|Exposure\)' pkg/api/exposure_job.go`
shows the three transition sites. If not, stop: the lead rebases first. If
`events.Exposure` or the `exposure_state` columns differ from #585's plan,
record it under Deviations before writing code.

## Test database (all integration commands)

```bash
docker run -d --rm --name fides-592 -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=fides \
  -p 127.0.0.1::5432 postgres:15-alpine -c fsync=off
PORT=$(docker port fides-592 5432 | cut -d: -f2)
export FIDES_TEST_DB_DSN="host=127.0.0.1 port=$PORT user=postgres password=pg dbname=fides sslmode=disable"
# when done: docker rm -f fides-592
```

## Steps

1. **Reserved type and client refusal.** Write the red tests first
   (`Reserved`, `ClientRefused`, the unit test).
   - `pkg/api/reserved_types.go:12-26`: add
     `VulnExposureAttestationType = "vuln-exposure"` and put it in the map.
   - `pkg/api/reserved_types_test.go:161-171`: six types.
   - `pkg/api/trail_guard.go`: add `exposureFlowName = "fides-exposure"` and
     `rejectExposureLedgerTrail(w, r, trailID) bool`, which answers 403 (500
     on a query error) when the trail's flow has that name.
   - Call it right after `requireTrailInOrg` in `ingest_handlers.go:118`,
     `attest_fetch.go:79`, `branch_protection.go:44` and
     `servicenow_handlers.go:180`.
   - `server.go`, `handleCreateTrail` (`:684`), after `requireFlowInOrg`
     (`:707`): 403 when the flow's name is `exposureFlowName`.
   Verify with
   `go test -p 1 ./pkg/api/ -run 'Reserved|ClientRefused' -count=1 -v`.
   Deps: none
   Traps: keep the refusal after the ownership check, so another tenant still
   gets 404. The ingest check must run on the resolved trail id, which also
   covers the artifact's own trail. Do not add it to `requireTrailInOrg`:
   anchoring and reads use that.
2. **Stubs and red tests.** New `pkg/api/exposure_ledger.go` with
   `exposureTrail(ctx, tx, orgID) (flowID, trailID uuid.UUID, err error)`,
   `recordExposureTransition(ctx, tx, orgID, eventType string, ev events.Exposure) error`,
   `var exposureSegmentSize = 5000` and `handleExposureLedger`, all doing
   nothing. New `pkg/api/exposure_ledger_integration_test.go` with every case
   under Tests. Verify with
   `go test -p 1 ./pkg/api/ -run 'IntegrationExposureLedger' -count=1 -v`: it
   compiles and each test fails on an assertion (exceptions under Tests).
   Record the output in Evidence.
   Deps: 1
   Traps: names must contain `Integration`. Reuse the #585 seed helpers in
   `exposure_job_integration_test.go`, `mustExec`, `newRouteAuthFixture`,
   `writerKey` and `postAttestationAs`
   (`reserved_types_integration_test.go:20-46`). The database is shared: use
   per-run unique ids and drop any test trigger in cleanup.
3. **Ledger writer.** `pkg/api/exposure_ledger.go`.
   - `exposureTrail`: select the flow by `(org_id, name)` and the newest trail
     with `name ~ '^exposure-ledger(-[0-9]{6})?$' ORDER BY name DESC LIMIT 1`.
     Only if either is missing: take the D2 lock, insert both with
     `ON CONFLICT DO NOTHING`, select again.
   - `recordExposureTransition`: get the trail; if it holds
     `exposureSegmentSize` or more attestations, insert the next segment and
     keep the old trail id and its last `content_hash` (by
     `created_at DESC, id DESC`) for the payload.
   - Read `opened_at, last_snapshot_id` from `exposure_state` by
     `ev.ExposureID` and `org_id`. For `closed`, take `id` from
     `environment_snapshots` for `ev.EnvironmentID` (joined to
     `environments` with `org_id`), newest `created_at`.
   - Read `package_purl, fixed_version, aliases, advisory_revision, status`
     from `vulnerability_findings` for `org_id`, `ev.ArtifactSHA256`,
     `ev.VulnID`, `package_name = ev.Package`, ordered by
     `(source = 'osv') DESC, id`, `LIMIT 1`. No row leaves them empty.
   - Marshal the payload (keys: `transition`, `exposure_id`, `vuln_id`,
     `aliases`, `package`, `purl`, `fixed`, `environment_id`, `environment`,
     `tier`, `service`, `artifact_sha256`, `snapshot_id`,
     `advisory_revision`, `finding_status`, `kev`, `opened_at`, `at`, and on a
     new segment `previous_trail_id`, `previous_chain_head`). `transition` is
     the event type without `exposure.`; `at` is `ev.At` in UTC RFC 3339.
   - `insertAttestation(ctx, tx, att, nil, attestationEvidence{})` with
     `Name = clampBytes(transition+" "+vuln+" "+env+"/"+service, 100)`
     (`findings.go:22`), `TypeName = VulnExposureAttestationType`,
     `IsCompliant: true` and the comment from D7. `ArtifactSHA256` stays nil.
   Add a `shortcut:` comment for the per-transition count and finding queries.
   Verify with step 4's command.
   Deps: 2
   Traps: everything runs on the passed `tx`, never on the pool: the pool has
   no tenant scope under RLS. `aliases` marshals as `[]`, not null. A closed
   episode's finding may be `resolved` or `withdrawn`: do not filter on
   status. Never log a purl or a package name.
4. **Wire into the job.** `pkg/api/exposure_job.go`: after the state write and
   next to each `events.Enqueue`, call `recordExposureTransition` with the
   same event type and value, and return its error. `attestation_chain.go:122`:
   skip the `trail.changed` block when
   `att.TypeName == VulnExposureAttestationType`.
   Verify with
   `go test -p 1 ./pkg/api/ -run 'IntegrationExposure|SignedAuditPack|IntegrationReservedTypes' -count=1 -v`
   Deps: 3
   Traps: the call must come after the row is inserted or closed, so the reads
   see `opened_at` and `last_snapshot_id`. A row that opens with `kev` writes
   two records. Do not log and continue on error (D8).
5. **Compliance counts.** Add `AND at.type_name <> 'vuln-exposure'` to
   `console_ui.go` (the queries at `:115-123` and `:136-142`), `metrics.go:39-41`
   and `compliance_correlation.go:154-158`. Run the `NoComplianceEffect` test
   before the edit to record red.
   Verify with
   `go test -p 1 ./pkg/api/ -run 'IntegrationExposureLedgerNoComplianceEffect' -count=1 -v`
   Deps: 4
   Traps: keep the tenant filter. Do not filter search or trail lists: the
   records must stay visible.
6. **API.** `handleExposureLedger` in `exposure_ledger.go` per D12: 401
   without `principalOrg`; `s.inTx` around `exposureTrail`; one query for the
   segment counts, joined `trails` to `flows` with `f.org_id`. Register
   `GET /api/v1/exposure/ledger` beside `server.go:93-95`; add
   `/exposure/ledger` to `SwaggerJSON` (`swagger.go:58-59`, paths relative to
   `/api/v1`).
   Verify with
   `go test -p 1 ./pkg/api/ -run 'IntegrationExposureLedgerAPI|EveryRoute|EveryDocumented|TenantScope' -count=1 -v`
   Deps: 4
   Traps: `GET` does not roll segments. `trails` is `[]`, never null.
7. **Docs.** "## Proof of exposure" in `docs/verifying-a-fides-audit-pack.md`
   and `web/verifying-a-fides-audit-pack.md`: get the trail ids from the API,
   `fides audit --signed --trail "$TRAIL_ID" --output exposure.zip`,
   `fides verify-pack exposure.zip --archive-key audit-pack-public.pem`,
   segments, and that independent time proof needs an anchor. One line in
   `docs/features.md` and `web/features.md` beside the exposure events. In
   `docs/UPGRADING.md`: a top section (new flow, read-only for clients, the
   query `SELECT org_id, id FROM flows WHERE name = 'fides-exposure'` to run
   before upgrading) and the reserved-type table at `:223-253` (six types,
   including the SQL list at `:252`).
   Verify with `bash scripts/check-docs-web-parity.sh` and `markdownlint-cli2`
   on the edited files.
   Deps: 6
   Traps: `docs/` and `web/` copies keep the same headings. There is no
   `web/UPGRADING.md`.
8. **Gates.** `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`;
   CI's integration line (`.github/workflows/go-build.yml:220`) with the test
   database;
   `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`;
   the parity script. Remove the container.
   Deps: 5, 7
   Traps: always `-p 1`.

## Post-merge

1. With the job switch off: no `fides-exposure` flow appears by itself.
2. Where the owner turns the job on: after one run, call
   `GET /api/v1/exposure/ledger`, check the count, run
   `GET /api/v1/trails/{id}/verify-chain` and export one signed pack. A second
   run adds no rows.

## Tests

Red runs: run each test against the step 2 stubs, or for steps 1 and 5 before
the edit. `GateUnchanged` asserts that nothing changes and passes against the
stub: prove it red once by temporarily writing the record to the build trail.
`Rerun` passes against the stub: its first-run assertion (three rows) is what
fails.

All names start `TestIntegrationExposureLedger` unless noted.

| Test | Asserts |
|---|---|
| `Transitions` | open, KEV added later, close: exactly three rows, in order, only on the ledger trail; payload keys, `tier`, `snapshot_id` of the closing snapshot; `content_hash` set; with `FIDES_LEDGER_EVIDENCE_V2=true`, `signed_by` is JSON null; `artifact_sha256` NULL; chain verifies |
| `Rerun` | a second run adds no rows and no second trail |
| `LongName` | a 255-byte service name still writes, name at most 100 bytes |
| `Rollback` | a test trigger rejects the insert for this run's service: `matchOrg` errors, no `exposure_state` row, no event |
| `Segments` | `exposureSegmentSize = 2`: third record lands on `exposure-ledger-000002` with the previous id and head; both trails verify |
| `ClientRefused` | Writer key: `vuln-exposure` is 403; another type on the ledger trail is 403; `POST /api/v1/trails` into the flow is 403; nothing written; another tenant gets 404 |
| `GateUnchanged` | a build trail's change-gate response is the same before and after a transition |
| `NoComplianceEffect` | console counts and metrics compliance rate are the same before and after |
| `NoTrailChanged` | with `FIDES_EVENTS_ENABLED=true`, no `trail.changed` outbox row for the ledger trail |
| `API` | returns ids, count and segments; a second call creates nothing; org B sees only its own |
| `AuditPack` | export the signed pack, `auditpack.Verify` passes; change one byte of `advisory_revision` in `chain.json` and repack: `Verify` fails, and `ledger.Verify` on the changed entries is invalid (so the chain, not only the archive signature, catches it) |
| `TestReservedConstantsMatchWriters` (unit) | six reserved types |

The #569 and #585 tests still pass. Copy the pack setup (storage, signing key,
`t.Setenv`) from `signed_audit_integration_test.go:35-116`.

## Rollback

Set `FIDES_EXPOSURE_MATCH_ENABLED` to anything but `true`: no more records.
Reverting the commit is safe: no migration. The flow, trails and attestations
stay as ordinary rows and can still be exported; after a revert clients can
write to them and post the type again. Do not delete ledger rows: they are
evidence.

## Deviations

- Step 4: `exposure_job.go` has one `events.Enqueue`, inside the `emit`
  closure that all three transitions use, so the ledger call is there once.
- Step 2: the #585 test fixture's restricted database role
  (`exposure_job_integration_test.go`) got `SELECT, INSERT` on `flows`,
  `trails` and `attestations`, which the job now writes.
- Not changed, outside this plan, from code reading and untested: an approval
  on a ledger trail (`sod.go`) and a CRA submission linked to it
  (`cra_filings.go`) still append their server-written attestations there. The
  ledger trail also counts as a trail in DORA and in control coverage.
- D9 completed by the manager: trail approvals (`pkg/api/approvals.go`) and artifact reports (`pkg/api/artifact_handlers.go`) also answer 403 on a ledger trail, and a CRA submission (`pkg/api/cra_filings.go`) skips a linked ledger trail instead of appending to it. Files outside `files:`. Approval and artifact cases added to TestIntegrationExposureLedgerClientRefused; the CRA skip has no dedicated test.

## Evidence

- 1 red: `go test -p 1 ./pkg/api/ -run 'Reserved|ClientRefused' -count=1` ->
  FAIL: reserved type, ledger trail and new trail answered 201, three server
  paths 400; reserved set had 5 types, want 6.
- 1: the same command -> ok.
- 2 red: `go test -p 1 ./pkg/api/ -run 'IntegrationExposureLedger' -count=1 -v`
  against the stubs -> FAIL on assertions: `Transitions`, `Rerun`, `LongName`,
  `Rollback`, `Segments`, `NoTrailChanged`, `API` (404) and `AuditPack`.
  `ClientRefused` (step 1) and `GateUnchanged` passed, as planned.
  `NoComplianceEffect` failed on the test's own decoding, fixed afterwards.
- 3: `go vet ./pkg/api/` -> ok; behaviour is checked by step 4's command.
- 4: `go test -p 1 ./pkg/api/ -run 'IntegrationExposure|SignedAuditPack|IntegrationReservedTypes' -count=1 -v`
  -> only `NoComplianceEffect` (step 5) and `API` (step 6) fail.
- 5 red: the step 4 run -> `NoComplianceEffect` FAIL "counts changed".
- 5: `go test -p 1 ./pkg/api/ -run 'IntegrationExposureLedgerNoComplianceEffect' -count=1`
  -> ok.
- 6 red: the step 2 and 4 runs -> `API` FAIL, 404 on `/api/v1/exposure/ledger`.
- 6: `go test -p 1 ./pkg/api/ -run 'IntegrationExposureLedger|EveryRoute|EveryDocumented|TenantScope|AuthRoutes|Route' -count=1 -v`
  -> ok, 129 of 129 routes documented.
- 7: no red run (documentation). `bash scripts/check-docs-web-parity.sh` -> ok;
  `markdownlint-cli2` on the five changed docs -> 0 errors.
- `GateUnchanged` red, once: ledger writer temporarily pointed at the build
  trail -> FAIL "gate changed" (attestation total 1 -> 2); restored, all
  `IntegrationExposureLedger` tests ok.
- 8: `go build ./...`, `go vet ./...`, `go test -p 1 -count=1 ./...` -> ok.
- 8: CI integration command (`go-build.yml:220`, `-count=1 -timeout 30m`) with
  `FIDES_TEST_DB_DSN` -> ok, 6 packages.
- 8: gosec v2.28.0 -> 0 issues; golangci-lint v2.12.2 -> 0 issues.
- D9 red (manager): `go test -p 1 ./pkg/api/ -run ExposureLedgerClientRefused` with both new guards removed → FAIL, approval 201 and artifact 201; restored → ok

## Review triage

- codex r1: not obtained (quota_exhausted, run refused)
- codex-diff r1: not obtained (quota_exhausted, run refused)
