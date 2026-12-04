---
status: approved
issue: 563
spec: spec/2026-12-04-563-ledger-v2-default.md
tiers:
  1: "heavy — ledger integrity: changes the default hash form of every new chain entry"
  2: "standard — startup warning only, unit-tested helper with captured log"
  3: "light — docs only, checked by the parity script"
reviewers:
  - codex   # plan reviewer under the agent-team policy; Claude manages and implements
files:
  - pkg/api/attestation_chain.go
  - pkg/api/attestation_chain_test.go
  - pkg/api/attestation_chain_integration_test.go
  - pkg/api/signed_audit_integration_test.go
  - cmd/server/main.go
  - docs/UPGRADING.md
  - docs/verifying-a-fides-audit-pack.md
  - web/verifying-a-fides-audit-pack.md
  - .claude/skills/fides/reference/configuration.md
  - plan/2026-12-04-563-ledger-v2-default.md
dependencies: []
---

# Plan: Commit evidence inputs to the chain by default

Approved decisions from the spec, restated here:

- New attestations are written as **ledger version 2 by default**. Only the exact value `FIDES_LEDGER_EVIDENCE_V2=false` keeps version 1. Every other value, including unset, `FALSE`, `0` and `no`, means version 2.
- The opt-out is temporary (one release) and logs a startup warning.
- No audit-pack marker: every entry already records its version. In a signed pack's `chain.json` that field is `Version` (`pkg/auditpack/format.go:47` wraps `ledger.Entry`); the unsigned export calls it `hash_version`. The spec says `hash_version` throughout; the decision is unchanged.
- Existing entries are never rehashed.
- Docs state that every ledger reader must be from a release that includes #556.

## Steps

1. `pkg/api/attestation_chain.go:88-89`: add exported `func LedgerEvidenceV2Enabled() bool { return os.Getenv("FIDES_LEDGER_EVIDENCE_V2") != "false" }` and use it in place of `== "true"`. Rewrite the comment at line 88: "Version 2 is the default; FIDES_LEDGER_EVIDENCE_V2=false keeps version 1 for one release while old readers are upgraded."

   Tests:
   - new `pkg/api/attestation_chain_test.go` (a plain unit test, created if absent): table test `TestLedgerEvidenceV2Enabled` for unset→true, `"true"`→true, `"false"`→false, `"FALSE"`/`"0"`/`"no"`→true;
   - `pkg/api/attestation_chain_integration_test.go:66`: change `""` to `"false"` so the mixed-chain test still writes v1 first;
   - add integration test `TestAttestationDefaultsToEvidenceV2Integration`: with the env unset, post one attestation and assert `hash_version = 2` and non-empty `evidence_inputs`, reusing the `newRouteAuthFixture` pattern from the same file.

   → verify by `go test ./pkg/api -run 'TestLedgerEvidenceV2Enabled' -count=1` and `FIDES_TEST_DB_DSN=... go test ./pkg/api -run 'TestAttestationDefaultsToEvidenceV2Integration|TestMixedAttestationChainAnchorIntegration' -count=1`
   Red evidence: run `TestAttestationDefaultsToEvidenceV2Integration` against the unchanged writer first (write the test, run it, then change the selector). It fails with `hash_version = 1`. The unit test can't be red, because the helper doesn't exist yet: it would be a compile failure, not a behaviour failure.
   Also in this step, `pkg/api/signed_audit_integration_test.go` (`TestSignedAuditPackIntegration`, about line 36): before the v2 writes, set `FIDES_LEDGER_EVIDENCE_V2=false`, post one attestation (a hashed v1 entry), then switch back to `true` for the existing writes. Assert that offline verification of the exported pack succeeds, with `LegacyCount == 1` and the expected v2 count, and that coverage is reported as incomplete (`pkg/auditpack/evidence.go:104`).
   Deps: none
   Traps:
   - `t.Setenv` with `""` is **not** unset. For the unset case call `t.Setenv("FIDES_LEDGER_EVIDENCE_V2", "")` and then `os.Unsetenv("FIDES_LEDGER_EVIDENCE_V2")`: `t.Setenv` registers the restore, and the unset makes the variable truly absent.
   - Integration tests need the `postgres:15-alpine` container.
   - Never rehash existing rows.

2. `pkg/api/attestation_chain.go`: add exported `func WarnLedgerConfig()`. If `!LedgerEvidenceV2Enabled()`, it logs `ledger: FIDES_LEDGER_EVIDENCE_V2=false — evidence inputs are not committed to the chain; new attestations use hash version 1 (opt-out is temporary)`. `cmd/server/main.go`, before the `ListenAndServe` goroutine (about line 181): call `api.WarnLedgerConfig()`.
   Test `TestWarnLedgerConfig` (in `pkg/api/attestation_chain_test.go`) captures `log` output with `log.SetOutput` (restored with `t.Cleanup`): exactly one matching line with `false`, none when unset or `true`.
   → verify by `go test ./pkg/api -run TestWarnLedgerConfig -count=1 && go build ./... && go vet ./cmd/server`
   Deps: 1
   Traps: #562 also adds a startup call in the same spot of `cmd/server/main.go`. Whichever branch merges second rebases and keeps both calls.

3. Docs:
   - `docs/UPGRADING.md`, section "Attestation evidence commitments" (lines 11-19): state that version 2 is now the default, that every ledger reader (server, `fides` CLI, offline audit-pack verifiers) must include #556, and that `FIDES_LEDGER_EVIDENCE_V2=false` holds back for one release.
   - `docs/verifying-a-fides-audit-pack.md:29-31` and `web/verifying-a-fides-audit-pack.md` (same paragraph): replace "Upgrade ledger readers before enabling version 2 evidence writes with `FIDES_LEDGER_EVIDENCE_V2=true`" with the default-on wording, and mention the opt-out.
   - `.claude/skills/fides/reference/configuration.md`: add a `FIDES_LEDGER_EVIDENCE_V2` row (default: version 2; `false` = temporary opt-out).

   → verify by `scripts/check-docs-web-parity.sh` (it compares headings only), plus `grep -rn "FIDES_LEDGER_EVIDENCE_V2=true" docs/ web/*.md .claude/skills/fides/reference/` returning no "set this to enable" instruction, and reading back both paragraphs and the config row
   Deps: 1
   Traps: keep the `docs/` and `web/` copies saying the same thing. `web/` has no Jekyll front matter.

## Post-merge

1. Before any deploy to `sarc-aws` (owner's go-ahead required), check whether `FIDES_LEDGER_EVIDENCE_V2` is set in namespace `fides`, and that every audit-pack verifier in use is from a release including #556.

## Tests

```bash
go build ./... && go vet ./... && go test ./... -count=1
gosec -severity medium -confidence high ./...
# Postgres integration tests (postgres:15-alpine), same command as CI (.github/workflows/go-build.yml:219)
FIDES_TEST_DB_DSN=... go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -count=1
go test ./cmd/cli -run AuditPack -count=1
go test ./pkg/ledger -run TestVerifyMixedCommitmentFixture -count=1
scripts/check-docs-web-parity.sh
```

All pass. `TestAttestationDefaultsToEvidenceV2Integration` is red before step 1.

## Rollback

Revert the merge commit, or set `FIDES_LEDGER_EVIDENCE_V2=false` and restart (no code change). Version 2 entries already written stay valid: readers from #556 onwards verify mixed chains. Never rehash them.

## Deviations

- Tests: `go test ./cmd/cli -run AuditPack` matches no test. The CLI audit-pack tests are `TestVerifyPackLocalFixtures` and `TestDownloadSignedAuditPublishesPair`; those were run instead.
- gosec run with `-exclude-dir=.devenv`: without it, gosec scans the local Go module cache under `.devenv/` (50 third-party findings, none in project code). CI has no `.devenv/`.

## Evidence

- 1 red: `go test ./pkg/api -run TestAttestationDefaultsToEvidenceV2Integration -count=1` (unchanged writer) → FAIL: unset FIDES_LEDGER_EVIDENCE_V2 wrote hash_version = 1, evidence_inputs = ""; want 2 with evidence
- 1: `go test ./pkg/api -run 'TestLedgerEvidenceV2Enabled|TestAttestationDefaultsToEvidenceV2Integration|TestMixedAttestationChainAnchorIntegration|TestSignedAuditPackIntegration' -count=1` → ok (all 4 PASS; signed pack: LegacyCount 1, incomplete "ledger has 1 unhashed and 1 legacy attestations")
- 1: pkg/api/attestation_chain_test.go
- 2: `go test ./pkg/api -run TestWarnLedgerConfig -count=1 && go build ./... && go vet ./cmd/server` → ok
- 3: `scripts/check-docs-web-parity.sh` → docs/ and web/ document the same sections; `grep -rn "FIDES_LEDGER_EVIDENCE_V2=true" docs/ web/*.md .claude/skills/fides/reference/` → no matches
- all: `go build ./... && go vet ./... && go test ./... -count=1` → ok; CI integration command → ok (pkg/api 169.7s); `go test ./pkg/ledger -run TestVerifyMixedCommitmentFixture` → ok; `gosec -severity medium -confidence high -exclude-dir=.devenv ./...` → 0 issues

## Review triage

- codex r1: 4 findings
- codex r1 F1 [blocker] Signed-pack tests never verify a hashed v1 entry followed by v2 => fixed (step 1: v1 predecessor in TestSignedAuditPackIntegration, LegacyCount assertion; file added)
- codex r1 F2 [blocker] Step 2 had no check that the startup warning is emitted => fixed (step 2: WarnLedgerConfig helper plus captured-log test)
- codex r1 F3 Field is `Version` in signed chain.json, not `hash_version` => fixed (plan restatement corrected; spec wording noted, decision unchanged)
- codex r1 F4 Parity script compares headings only, so it can't catch stale opt-in instructions => fixed (step 3: grep and readback added)
- codex-diff r1: 0 findings (verdict NOT READY only because its sandbox could not run `go test`: read-only /tmp, no FIDES_TEST_DB_DSN; it confirmed all 10 changed files map to plan steps, the docs parity script and the stale-instruction grep)
