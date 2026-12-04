---
status: approved
issue: 563
intent: intent/2026-12-04-563-ledger-v2-default.md
---

# Spec: Commit evidence inputs to the chain by default

## Design

### 1. Flip the default (intent open question 1: keep an explicit opt-out for one release)

In `pkg/api/attestation_chain.go:89`, replace:

```go
if os.Getenv("FIDES_LEDGER_EVIDENCE_V2") == "true" {
```

with a version-2 default. Only the exact value `false` keeps version 1. Unset, empty, `true` or any other value writes version 2, so a typo can't silently switch the commitment off. Rewrite the comment at line 88 ("Enable new writes once every active ledger reader supports version 2") to say v2 is the default and `false` is a temporary opt-out, to be removed in a later release.

Nothing else in the writer changes. The version-2 code path is the one #556 shipped and tested.

### 2. Make the opt-out visible (intent open question 2)

- **Startup:** `cmd/server/main.go` logs one warning when `FIDES_LEDGER_EVIDENCE_V2=false`: "evidence inputs are not committed to the chain; new attestations use hash version 1".
- **Audit packs:** no new marker. Every entry already carries `hash_version` and is exported with it, so an auditor sees version-1 entries written after the upgrade directly in the pack. Adding a marker would duplicate this.

### 3. Docs (intent open question 3: unknown external verifiers)

We don't know whether any verifier from before #556 is in use, so the docs carry the answer instead of the code:

- `docs/UPGRADING.md`: a new entry. Version 2 is now the default. Every reader that verifies the ledger, including offline audit-pack verifiers and `fides` CLIs, must be from a release that includes #556. `FIDES_LEDGER_EVIDENCE_V2=false` holds back for one release.
- `docs/verifying-a-fides-audit-pack.md` (and its `web/` copy): replace "when writers set `FIDES_LEDGER_EVIDENCE_V2=true`" with the new default.
- `.claude/skills/fides/reference/configuration.md`: document the variable and its default.

### 4. Tests

- `pkg/api/attestation_chain_integration_test.go:66` sets `""` to get version 1 for the mixed-chain test. Change it to `"false"`. The test keeps its meaning (v1 followed by v2) and also proves the opt-out still works.
- New unit-level check of the selector: unset → v2, `"false"` → v1, `"FALSE"`/`"0"`/`"no"` → v2 (only the exact opt-out value counts). Extract a tiny `ledgerEvidenceV2Enabled()` helper only if the test needs it; otherwise test through the existing integration fixture.
- Existing tests that set `"true"` keep passing unchanged.

## Alternatives rejected

| Alternative | Why rejected |
|---|---|
| Remove the flag entirely | Leaves no way to hold back while an old offline verifier is upgraded. One release with an explicit opt-out is cheap |
| Accept `false`, `0`, `no` and others as opt-out | More ways to switch off a security property by accident. Exact `false` only |
| Rehash or migrate existing entries to v2 | Breaks RFC 3161 anchors and already-exported packs. The intent forbids it |
| Add a pack-level "v1 mode" marker | `hash_version` per entry already shows it |

## Risks

- **Old external verifiers reject v2 entries** after the upgrade. Mitigated by UPGRADING, the one-release opt-out, and v2 being in the releases since #556. It can't be detected from the server.
- **Write cost:** v2 marshals and canonicalises evidence inputs per attestation. It is already exercised in CI under `true`, with no new queries. Acceptable.
- **Mixed chains** (v1 before the upgrade, v2 after) must verify. Covered by `TestMixedAttestationChainAnchorIntegration` and `TestVerifyMixedCommitmentFixture` (`pkg/ledger`).
- **`sarc-aws`:** check whether the flag is set today before deploying. The deploy needs the owner's go-ahead.

## Verification

1. With the flag unset, a new attestation is stored with `hash_version = 2` and non-empty `evidence_inputs` (integration test). *Red today*: version 1 is written.
2. `FIDES_LEDGER_EVIDENCE_V2=false` → version 1 and a startup warning.
3. The mixed chain (v1 then v2) verifies, through `ledger.Verify` and the signed audit-pack verification tests.
4. Gates: `go build ./...`, `go vet ./...`, `go test ./...`, gosec (`-severity medium -confidence high`), the Postgres integration tests, and `scripts/check-docs-web-parity.sh`.
