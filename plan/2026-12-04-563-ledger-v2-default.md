---
status: draft
issue: 563
spec: spec/2026-12-04-563-ledger-v2-default.md
tiers:
  1: "heavy — ledger integrity: changes the default hash form of every new chain entry"
  2: "standard — startup warning only, unit-tested helper"
  3: "light — docs only, checked by the parity script"
reviewers:
  - codex   # plan reviewer under the agent-team policy; Claude manages and implements
files:
  - pkg/api/attestation_chain.go
  - pkg/api/attestation_chain_test.go
  - pkg/api/attestation_chain_integration_test.go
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
- No audit-pack marker: per-entry `hash_version` already shows the form.
- Existing entries are never rehashed.
- Docs state that every ledger reader must be from a release that includes #556.

## Steps

1. `pkg/api/attestation_chain.go:88-89`: add exported `func LedgerEvidenceV2Enabled() bool { return os.Getenv("FIDES_LEDGER_EVIDENCE_V2") != "false" }` and use it in place of `== "true"`. Rewrite the comment at line 88: "Version 2 is the default; FIDES_LEDGER_EVIDENCE_V2=false keeps version 1 for one release while old readers are upgraded."

   Tests:
   - new `pkg/api/attestation_chain_test.go` (a plain unit test, created if absent): table test `TestLedgerEvidenceV2Enabled` for unset→true, `"true"`→true, `"false"`→false, `"FALSE"`/`"0"`/`"no"`→true;
   - `pkg/api/attestation_chain_integration_test.go:66`: change `""` to `"false"` so the mixed-chain test still writes v1 first;
   - add integration test `TestAttestationDefaultsToEvidenceV2Integration`: with the env unset, post one attestation and assert `hash_version = 2` and non-empty `evidence_inputs`, reusing the `newRouteAuthFixture` pattern from the same file.

   → verify by `go test ./pkg/api -run 'TestLedgerEvidenceV2Enabled' -count=1` (red before the change: unset → false) and `FIDES_TEST_DB_DSN=... go test ./pkg/api -run 'TestAttestationDefaultsToEvidenceV2Integration|TestMixedAttestationChainAnchorIntegration' -count=1`
   Deps: none
   Traps:
   - `t.Setenv` with `""` is **not** unset. For the unset case call `t.Setenv("FIDES_LEDGER_EVIDENCE_V2", "")` and then `os.Unsetenv("FIDES_LEDGER_EVIDENCE_V2")`: `t.Setenv` registers the restore, and the unset makes the variable truly absent.
   - Integration tests need the `postgres:15-alpine` container.
   - Never rehash existing rows.

2. `cmd/server/main.go`, before the `ListenAndServe` goroutine (about line 180): if `!api.LedgerEvidenceV2Enabled()`, log `ledger: FIDES_LEDGER_EVIDENCE_V2=false — evidence inputs are not committed to the chain; new attestations use hash version 1 (opt-out is temporary)`. Use `!api.LedgerEvidenceV2Enabled()` from step 1 rather than re-reading the env var with different rules.
   → verify by `go build ./... && go vet ./cmd/server`
   Deps: 1
   Traps: #562 also adds a startup call in the same spot of `cmd/server/main.go`. Whichever branch merges second rebases and keeps both calls.

3. Docs:
   - `docs/UPGRADING.md`, section "Attestation evidence commitments" (lines 11-19): state that version 2 is now the default, that every ledger reader (server, `fides` CLI, offline audit-pack verifiers) must include #556, and that `FIDES_LEDGER_EVIDENCE_V2=false` holds back for one release.
   - `docs/verifying-a-fides-audit-pack.md:29-31` and `web/verifying-a-fides-audit-pack.md` (same paragraph): replace "Upgrade ledger readers before enabling version 2 evidence writes with `FIDES_LEDGER_EVIDENCE_V2=true`" with the default-on wording, and mention the opt-out.
   - `.claude/skills/fides/reference/configuration.md`: add a `FIDES_LEDGER_EVIDENCE_V2` row (default: version 2; `false` = temporary opt-out).

   → verify by `scripts/check-docs-web-parity.sh`
   Deps: 1
   Traps: keep the `docs/` and `web/` copies saying the same thing. `web/` has no Jekyll front matter.

## Post-merge

1. Before any deploy to `sarc-aws` (owner's go-ahead required), check whether `FIDES_LEDGER_EVIDENCE_V2` is set in namespace `fides`, and that every audit-pack verifier in use is from a release including #556.

## Tests

```bash
go build ./... && go vet ./... && go test ./... -count=1
gosec -severity medium -confidence high ./...
FIDES_TEST_DB_DSN=... go test ./... -run Integration -count=1   # postgres:15-alpine
go test ./pkg/ledger -run TestVerifyMixedCommitmentFixture -count=1
scripts/check-docs-web-parity.sh
```

All pass. The default-v2 unit and integration tests are red before step 1.

## Rollback

Revert the merge commit, or set `FIDES_LEDGER_EVIDENCE_V2=false` and restart (no code change). Version 2 entries already written stay valid: readers from #556 onwards verify mixed chains. Never rehash them.

## Deviations

None yet.

## Evidence

## Review triage
