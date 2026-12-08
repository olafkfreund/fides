---
status: approved
issue: 569
author: olafkfreund
---

# Intent: Reserve attestation types that only the server may write

## Problem

Some attestation types are evidence that Fides produces itself, from data it
has checked. The ingest API (`POST` handled by `handleReportAttestation`,
`pkg/api/ingest_handlers.go:49`) accepts any `type_name` from any caller with
a Writer key. So a CI job, or anyone holding its key, can post one of those
types with whatever payload it likes, and gates and audit packs treat it as
server evidence.

Types the server writes itself today:

| Type | Written by |
|---|---|
| `segregation-of-duties` | `pkg/api/sod.go:24`, `:199` |
| `flag.changed` | `pkg/api/flags.go:23`, `:107` |
| `servicenow-change` | `pkg/api/servicenow_handlers.go:232` |
| `slsa-provenance` (fetched and verified) | `pkg/api/attest_fetch.go:190` |
| `branch-protection` | `pkg/api/branch_protection.go:86` |
| `cra.submission` | `pkg/api/cra_filings.go:262` |

The most serious case is `segregation-of-duties`: a forged "committer ≠
approver" verdict passes the change gate.

The same handler also records every LLM assessment as provider `local`,
model `llama3`, whatever model actually ran
(`pkg/api/ingest_handlers.go:338`, gap 10 in #576). Assessments therefore
misstate which model produced them.

## Proposed outcome

- The ingest API rejects a reserved type from any API caller with
  `403 Forbidden` and a message naming the type. The server's own writers
  keep working.
- Every rejection is logged with the org, the key and the type, but not the
  payload.
- An LLM assessment records the provider and model that actually ran.
- UPGRADING says which types are reserved, and how to find existing rows of
  those types that clients posted (rather than the server).

## Affected users and systems

- `pkg/api/ingest_handlers.go` (the ingest path); the server writers listed
  above must keep their own path.
- CI pipelines and the `fides` CLI, if any of them post a reserved type
  today. `slsa-provenance` is the likely one, since pipelines produce
  provenance themselves.
- Existing ledger rows: they are never rewritten (the chain is
  append-only). The spec decides whether reports flag client-posted rows of
  reserved types.
- sarc-aws and any tenant whose CI posts these types.

## Constraints

- No change to existing chain entries or their hashes.
- Server writers must not go through a path an API key can reach.
- The check sits on the API boundary, before any write. It is checked in
  the same transaction as the append, not after it.
- No deploy to sarc-aws without the owner's OK.

## Open questions

Resolved by the owner on 2026-12-05 ("use the recommendations"):

1. **`slsa-provenance` is not reserved.** The CLI posts it through the
   generic ingest API (`fides attest slsa`, `cmd/cli/attest.go:141`). The
   reserved set is the other five types: `segregation-of-duties`,
   `flag.changed`, `servicenow-change`, `branch-protection` and
   `cra.submission`. Each has a server path: `flag.changed` via
   `POST /api/v1/flags/changed`, `branch-protection` via
   `POST /api/v1/verify-branch-protection`, and the other three are written
   by the server itself.
2. **No Admin exception.** Backfills go through the server's own paths.
3. **The reserved list is fixed in code,** not configurable per tenant.
