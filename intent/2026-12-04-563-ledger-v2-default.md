---
status: approved
issue: 563
author: olafkfreund
---

# Intent: Commit evidence inputs to the chain by default

## Problem

Since #556, an attestation chain entry can be hashed in version 2 form. That binds into the content hash:

- the attachments and their SHA-256 digests;
- artifact and signer metadata;
- the policy definition that judged the attestation.

Fides only writes version 2 when `FIDES_LEDGER_EVIDENCE_V2=true` (`pkg/api/attestation_chain.go:89`). Out of the box, every new attestation is still hashed in version 1 form. So:

- its evidence inputs are not tamper-evident: an attachment or the policy that judged it can be swapped without breaking the chain;
- signed audit packs (#528) cannot prove offline which evidence an entry was judged on;
- planned work (approvals recorded in the chain, spec and mandate digests) assumes every new entry carries a version 2 commitment, and would inherit this gap.

A security property that has to be switched on by hand is, in practice, off for most deployments.

## Proposed outcome

- A Fides server with default configuration writes version 2 entries for every new attestation.
- Existing version 0 and 1 entries keep their hashes and timestamps unchanged, and still verify, both online and in offline audit packs.
- Mixed chains (old v1 entries followed by new v2 entries) verify end to end.
- Operators who need to hold back for a while (for example, an out-of-date offline verifier still in use) have a documented, explicit way to keep writing version 1. Choosing it is visible, not silent.
- `docs/UPGRADING.md` and the audit-pack verification guide describe the new default and the reader requirement.

## Affected users and systems

- `pkg/api/attestation_chain.go` (writer); `pkg/ledger` (verification, already understands v2); `pkg/api/audit.go`, `pkg/api/signed_audit.go`, `pkg/auditpack` (readers and export).
- Anyone verifying chains or audit packs with a `fides` CLI or verifier built before #556. Those readers would reject version 2 entries.
- Docs: `docs/UPGRADING.md`, `docs/verifying-a-fides-audit-pack.md` and their `web/` copies.
- The `sarc-aws` deployment, if it doesn't set the flag today.

## Constraints

- **Must not rewrite or rehash existing entries.** Their hashes are anchored (RFC 3161) and exported in packs.
- **Must not break chain verification on upgrade**, including mixed chains and the existing mixed-commitment fixture test.
- The server, CLI and offline verifier in the same release must all read version 2. Older external readers are the compatibility risk; document it, don't hide it.
- Small PR; build, vet, test, gosec and the Postgres integration tests pass before merge.
- No deploy to `sarc-aws` without the owner's go-ahead.

## Open questions

1. **Keep an opt-out** (for example `FIDES_LEDGER_EVIDENCE_V2=false`) for one or more releases, or remove the flag entirely? Keeping it is kinder to old offline verifiers. Removing it means no deployment can silently run without the commitment.
2. If an opt-out stays, should a server running with it **report this** (startup warning, health or settings endpoint, or a marker in audit packs), so an auditor can see that evidence inputs were not committed?
3. Are there **external verifiers in use today**, for a customer or an auditor, that predate #556 and need upgrading first?
