---
status: approved
issue: 569
intent: intent/2026-12-05-569-reserved-attestation-types.md
---

# Spec: Reserve attestation types that only the server may write

## Design

### Reserved types

A fixed set in code, `pkg/api/reserved_types.go`:

```go
// reservedAttestationTypes are written only by the server's own paths;
// the ingest API rejects them for every caller (#569).
var reservedAttestationTypes = map[string]bool{
    SegregationOfDutiesAttestationType: true, // "segregation-of-duties", sod.go
    FlagChangedAttestationType:         true, // "flag.changed", flags.go (POST /api/v1/flags/changed)
    "servicenow-change":                true, // servicenow_handlers.go
    "branch-protection":                true, // branch_protection.go (POST /api/v1/verify-branch-protection)
    "cra.submission":                   true, // cra_filings.go
}
```

- The three literals become named constants, used by both the writer and
  the set. A renamed type can then not drift out of the set.
- `slsa-provenance` stays open, because the CLI posts it through ingest
  (`cmd/cli/attest.go:141`).
- The match is exact and case-sensitive, the same as the gate's type
  matching. `type_name` is not normalised anywhere else, so
  `Segregation-Of-Duties` is a different type that no control or gate
  requires.

### Where the check sits

There is one client entry point for a caller-chosen `type_name`:
`POST /api/v1/attestations` → `handleReportAttestation`
(`pkg/api/server.go:197`, `pkg/api/ingest_handlers.go:49`). The six
server writers call `appendAttestation` directly (`sod.go:195`,
`flags.go:103`, `servicenow_handlers.go:228`, `branch_protection.go:82`,
`cra_filings.go:282`, `attest_fetch.go:185`), so they are unaffected.

- The check runs in `handleReportAttestation` right after `principalOrg`
  succeeds (`ingest_handlers.go:92-96`). That is before trail resolution,
  the idempotency lookup, uploads, the transaction and the append, so a
  rejected request writes nothing and costs no database query.
- The JSON and multipart bodies both set `req.TypeName` before this point
  (`ingest_handlers.go:55-71`), so both are covered.
- Response: `403 Forbidden` with the body
  `attestation type "<t>" is reserved for the server and cannot be reported`.
  The same response goes to every role, Admin included (owner decision 2).
- Log line:
  `ingest: rejected reserved attestation type "<t>" (org <org>, principal <kind>:<id-or-email>)`.
  It never includes the payload or signature.
- `cmd/mcp` and the remote MCP server reach ingest through this same HTTP
  route, so they are covered without changes.

### LLM assessment records the real model (gap 10)

`ingest_handlers.go:338` writes `"local", "llama3"` for every
assessment. Add `ai.Describe(c LLMClient) (provider, model string)` to
`pkg/ai/ai.go`, a type switch over the three concrete clients:

- `*OllamaClient` → `"ollama"`, `c.Model`;
- `*LlamaCppClient` → `"llamacpp"`, `""` (llama.cpp serves one model and
  the client does not know its name);
- `*GeminiClient` → `"gemini"`, `c.Model`;
- anything else (test fakes) → `"unknown"`, `""`.

The insert uses those values. An empty model is stored as `unspecified`,
not `llama3`. The `LLMClient` interface is unchanged.

### Existing rows

- Rows are never rewritten or flagged, because the chain is append-only.
- The table has no column for where a row came from. For v2 rows,
  `evidence_inputs` carries `signed_by`/`signature` keys only when the
  row came through ingest (`attestation_chain.go:65-70`).
- UPGRADING gives that query, with a note that v1 rows and v2 rows
  without those keys cannot be told apart. The plan confirms the JSON
  shape (keys present versus omitted) before the query is written.

### Docs

- `docs/UPGRADING.md`: the reserved list, the 403, the dedicated endpoints
  to use instead, and the query above.
- `docs/` and `web/` attestation docs: one line naming the reserved
  types, if those pages list types, in both copies.
- `.claude/skills/fides/reference/`: the same line, if it lists types.

## Alternatives rejected

- **A check inside `appendAttestation` with a "server" flag:** every
  server writer would have to pass the flag, and a missed one fails
  silently. The boundary check also stops the request before any work.
- **A configurable list per tenant:** a tenant admin could reopen it
  (owner decision 3).
- **Admin may post reserved types for backfills:** this reopens the hole
  for any leaked Admin key (owner decision 2).
- **Reserving `slsa-provenance`:** it breaks `fides attest slsa`
  (owner decision 1).
- **Rejecting at `withMutationRole`:** the route-level middleware does
  not parse bodies; the handler already does.

## Risks

- **A client that posts a reserved type today gets a 403** after the
  deploy. The repo's own CLI uses the dedicated endpoints for
  `flag.changed` and `branch-protection`, and nothing in `cmd/`,
  `.github/` or `docs/` posts the other three through ingest (checked
  2026-12-05). Unknown external clients would fail visibly with a named
  type, not silently.
- **The gate treats an existing client-posted reserved row as evidence**
  until the trail gets new server evidence. This is unchanged by this
  spec and out of scope; the UPGRADING query lets operators find such
  rows.
- **The `ai.Describe` type switch must list every concrete client.** A
  new client that is not added records `unknown`, which is honest, not
  wrong.
- **Hosts:** sarc-aws after deploy, which needs the owner's OK. There is
  no migration.

## Verification

- **Unit tests,** a table test over `handleReportAttestation`:
  - each reserved type, JSON and multipart → 403 with the type named;
  - nothing is written (no attestation rows);
  - no database query: run it with a nil DB, which must not panic, since
    the check runs before any query;
  - `slsa-provenance` and an ordinary type → not rejected by this check.
- **Integration (Postgres):** a Writer key posting `segregation-of-duties`
  gets a 403 and the trail chain length is unchanged. The server's own
  SoD path still records an attestation on the same trail.
- **Log test:** the rejection log line has org, principal and type, and
  no payload.
- **`ai.Describe` table test:** each client type, and a fake →
  `unknown`. The ingest assessment insert uses it; this is checked with
  a fake LLM in the existing async assessment test, if one exists,
  otherwise a new one.
- **Gates:** go build, vet, test, gosec, and the CI integration command.
  Run the route-inventory and OpenAPI tests unchanged: the route set
  does not change, only the documented 403 is added to the OpenAPI
  entry.
