---
status: draft
issue: 569
spec: spec/2026-12-05-569-reserved-attestation-types.md
tiers:
  1: "heavy — security: closes forged server evidence on the ingest API"
  2: "standard — Postgres regression test of the same boundary plus the server SoD path"
  3: "standard — new local helper and one insert change, with a table test"
  4: "light — OpenAPI response entry and docs, checked by existing drift and parity checks"
reviewers:
  - codex        # plan reviewer under the agent-team policy (step 1 is heavy); Claude manages and implements
  - codex-diff   # diff reviewer: a provider other than the implementer (Claude)
files:
  - pkg/api/reserved_types.go
  - pkg/api/reserved_types_test.go
  - pkg/api/reserved_types_integration_test.go
  - pkg/api/ingest_handlers.go
  - pkg/api/servicenow_handlers.go
  - pkg/api/branch_protection.go
  - pkg/api/cra_filings.go
  - pkg/ai/ai.go
  - pkg/ai/describe_test.go
  - pkg/api/swagger.go
  - docs/UPGRADING.md
  - docs/segregation-of-duties.md
  - web/segregation-of-duties.md
  - plan/2026-12-05-569-reserved-attestation-types.md
dependencies: []
---

# Plan: Reserve attestation types that only the server may write

Approved decisions from the spec:

- **Reserved types** (exact, case-sensitive match), fixed in code:
  `segregation-of-duties`, `flag.changed`, `servicenow-change`,
  `branch-protection`, `cra.submission`. `slsa-provenance` stays open.
- There is **no exception for any role**, Admin included.
- **The one client entry point** is `POST /api/v1/attestations` →
  `handleReportAttestation`. The check goes right after `principalOrg`,
  before any database query or upload. A reserved type gets `403` with
  the body
  `attestation type "<t>" is reserved for the server and cannot be reported`.
- **The log line** has the type, org and principal (kind plus email or
  user id), never the payload or signature.
- Server writers call `appendAttestation` directly and do not change
  behaviour. The three types that are string literals today become named
  constants used by both the writer and the set.
- **Gap 10:** `ai.Describe(LLMClient) (provider, model string)` is a type
  switch:
  - Ollama → `"ollama"` and its model;
  - llama.cpp → `"llamacpp"` and `""`;
  - Gemini → `"gemini"` and its model;
  - anything else → `"unknown"` and `""`.

  An empty model is stored as `unspecified`. The `LLMClient` interface
  is unchanged.
- **Existing rows** are never rewritten. UPGRADING gives a query for v2
  rows that came through ingest.
- No migration.

coders: none. Every step is sequential in one package, so the manager does
them all.

## Steps

1. Reserved set and the ingest check.
   - New `pkg/api/reserved_types.go`:
     - constants `ServiceNowChangeAttestationType = "servicenow-change"`,
       `BranchProtectionAttestationType = "branch-protection"` and
       `CRASubmissionAttestationType = "cra.submission"`;
     - `var reservedAttestationTypes = map[string]bool{…}` with the five
       types, using `SegregationOfDutiesAttestationType` (`sod.go:24`) and
       `FlagChangedAttestationType` (`flags.go:23`);
     - `func isReservedAttestationType(t string) bool`.
   - Replace the literals with the constants:
     - `servicenow_handlers.go:232` `"servicenow-change"`;
     - `branch_protection.go:86` `"branch-protection"`;
     - `cra_filings.go:262` (`const evidenceType = "cra.submission"`
       becomes `CRASubmissionAttestationType`, keeping the local name if
       it is used elsewhere in the function).

     Grep each literal across `pkg/api` (non-test) and replace every
     non-test use.
   - `pkg/api/ingest_handlers.go:91-95`, right after the `principalOrg`
     block:

     ```go
     if isReservedAttestationType(req.TypeName) {
         p, _ := auth.FromContext(r.Context())
         log.Printf("ingest: rejected reserved attestation type %q (org %s, principal %s:%s)", req.TypeName, callerOrg, p.Kind, principalLabel(p))
         http.Error(w, fmt.Sprintf("attestation type %q is reserved for the server and cannot be reported", req.TypeName), http.StatusForbidden)
         return
     }
     ```

     `principalLabel` returns `p.Email` if set, else `p.UserID.String()`.
     Use an existing helper if one exists (grep `Email != ""` in
     `pkg/api`); otherwise add a two-line one in `reserved_types.go`.
   - Tests, in new `pkg/api/reserved_types_test.go` (a plain unit test,
     with `newTestServer()` and a nil DB):
     - **`TestReportAttestationRejectsReservedTypes`:** a table over the
       five types × {JSON body, multipart body}, with
       `principalCtx(org)` (Admin, `trail_isolation_test.go:57`) and also
       a Writer principal. Expect `403`, a body containing the type, and
       no panic. The nil DB proves no query ran.
     - **`TestReportAttestationReservedCheckIsExact`:**
       `Segregation-Of-Duties` and `slsa-provenance` are not rejected by
       this check. Assert only that the status is not 403. The request
       then fails later on the nil DB; recover or stop at the trail
       lookup, whichever the handler does. If the nil DB panics, use a
       request that returns 400 before any DB access, such as an invalid
       payload JSON. Check `ingest_handlers.go:184` and order the request
       so the reserved check is passed and the payload check returns 400.
     - **`TestReservedRejectionLog`:** capture `log` output with
       `log.SetOutput` and assert it contains the type, org and
       principal, and not a sentinel string placed in the payload.
     - **`TestReservedConstantsMatchWriters`:** the set contains exactly
       the five names.

   Verify: `go test ./pkg/api -run 'Reserved' -count=1` passes.
   Red first: before the check, `TestReportAttestationRejectsReservedTypes`
   fails, with a non-403 status or a nil-DB panic.
   Deps: none.
   Traps:
   - The multipart branch sets `req.TypeName` from `r.FormValue` at
     line 71. The check must come after both branches.
   - The encrypted-payload branch (~line 175) runs later and only
     touches the payload. Do not move the check below it.
   - `principalOrg` returns false for no principal → 401 first. Keep
     that order.
   - Never log `req.Payload`, `req.Signature` or `req.SignedBy`.

2. Postgres integration test, in new
   `pkg/api/reserved_types_integration_test.go` (same build tag and
   `FIDES_TEST_DB_DSN` skip pattern as `attestation_chain_integration_test.go`):
   - Create an org and a trail.
   - Through the real router (`s.Routes()`), post `segregation-of-duties`
     with a Writer API key → 403. The trail's attestation count is
     unchanged.
   - Then run the server's own SoD path on the same trail (the function
     at `sod.go:119`, or record an approval via `approvals.go` as the
     existing SoD integration test does; reuse its setup). Exactly one
     `segregation-of-duties` row exists, with `content_hash` set.
   - Post `slsa-provenance` with the same key → not 403. It succeeds or
     fails for unrelated validation, but is never rejected as reserved.

   Verify: the CI integration command
   (`go test -tags integration ./pkg/api -run ReservedTypes -count=1`
   with `FIDES_TEST_DB_DSN`; copy the exact tags and flags from
   `.github/workflows/go-build.yml`) passes.
   Deps: 1.
   Traps:
   - Run the packages with `-p 1` locally. Parallel packages sharing one
     database can deadlock (seen on 2026-12-04 in `pkg/servicenow`).
   - Use the route's real middleware so the Writer role is enforced, as
     `auth_routes_integration_test.go` does.

3. The LLM assessment records the real model.
   - `pkg/ai/ai.go`: add `func Describe(c LLMClient) (provider, model string)`,
     a type switch over `*OllamaClient`, `*LlamaCppClient` and
     `*GeminiClient` (as in the decisions), with `"unknown", ""` as the
     default.
   - `pkg/api/ingest_handlers.go:338`: compute
     `provider, model := ai.Describe(s.LLM)` before the goroutine (`s.LLM`
     is read once), map `""` to `"unspecified"`, and pass them in place
     of `"local", "llama3"`.
   - Test: new `pkg/ai/describe_test.go`, a table test with the three
     constructors and a fake type.

   Verify: `go test ./pkg/ai -run Describe -count=1` passes, and
   `grep -n '"llama3"' pkg/api/ingest_handlers.go` finds nothing.
   Deps: none (independent, but done in order by the manager).
   Traps:
   - Do not change the `LLMClient` interface; other implementations and
     fakes exist (`grep -rn 'LLMClient' pkg cmd`).
   - Keep the write inside `db.WithOrgScope`.

4. API docs and user docs.
   - `pkg/api/swagger.go`, under `/attestations` `post` → `responses`
     (~line 584): add `"403": {"description": "The type_name is reserved for the server (segregation-of-duties, flag.changed, servicenow-change, branch-protection, cra.submission)"}`,
     in the same JSON style.
   - `docs/UPGRADING.md`: a new top section, "Reserved attestation
     types", covering:
     - the list and the 403;
     - the endpoints to use instead (`POST /api/v1/flags/changed`,
       `POST /api/v1/verify-branch-protection`; the other three are
       server-produced);
     - that no role is exempt;
     - the query
       `SELECT id, trail_id, type_name, created_at FROM attestations WHERE type_name IN (…five…) AND evidence_inputs IS NOT NULL AND jsonb_typeof(evidence_inputs->'signed_by') = 'string';`
       with the note that only v2 rows can be classified. Before
       writing it, confirm in Postgres (step 2's database) that a server
       SoD row has `signed_by` as JSON `null` and an ingest row has a
       string.
   - `docs/segregation-of-duties.md` and `web/segregation-of-duties.md`:
     one sentence after the opening paragraph, in both copies
     identically: the attestation is computed by the server only, and
     `POST /api/v1/attestations` rejects this type with 403.

   Verify:
   - the OpenAPI drift test and `TestEveryRouteIsDocumented`:
     `go test ./pkg/api -run 'OpenAPI|Documented' -count=1` passes;
   - `scripts/check-docs-web-parity.sh` passes.

   Deps: 1 (the docs describe step 1's behaviour), and 2 for the query
   check.
   Traps:
   - UPGRADING has no `web/` twin. The SoD doc does: keep both copies
     byte-identical in the edited region.

## Post-merge

1. Deploy to sarc-aws only with the owner's OK. The normal CI deploy runs
   on merge to main, so the owner's merge is that OK.
2. On sarc-aws, after the deploy, run the UPGRADING query read-only to see
   whether any client ever posted a reserved type. Report the count to
   the owner; do not change any rows.

## Tests

```bash
go build ./... && go vet ./...
go test ./pkg/api -run 'Reserved|OpenAPI|Documented' -count=1
go test ./pkg/ai -run Describe -count=1
FIDES_TEST_DB_DSN=... go test -p 1 -count=1 ./...        # full suite; integration via the CI tags
gosec -quiet -severity medium -confidence high -exclude-dir=.devenv ./...
scripts/check-docs-web-parity.sh
```

## Rollback

Revert the PR. No migration and no data change: rejected requests wrote
nothing, and the assessment rows written in the meantime simply hold the
real model name.

## Deviations

None yet.

## Evidence

None yet.

## Review triage

None yet.
