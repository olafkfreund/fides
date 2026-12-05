---
status: approved
issue: 569
spec: spec/2026-12-05-569-reserved-attestation-types.md
tiers:
  1: "heavy — security: closes forged server evidence on the ingest API; adds the key ID to the principal for audit logs"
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
  - pkg/auth/auth.go
  - pkg/api/service_accounts.go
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
  - docs/cli-reference.md
  - web/cli-reference.md
  - .claude/skills/fides/reference/commands.md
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
- **The log line** has the type, org and principal, never the payload or
  signature. To meet the intent's "the key", a service-key principal
  carries its non-secret key ID, a new `auth.Principal.KeyID` field set
  at `service_accounts.go:90`. The label is:
  - `key:<key id>` for a service key;
  - otherwise the email;
  - otherwise the user ID;
  - otherwise `static-token` for the env `FIDES_API_TOKEN` principal.
- The check covers `cmd/mcp` and offline replay, which both post to this route. The remote MCP server (`pkg/api/mcp_http.go`) has only read tools.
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

     The format becomes `(org %s, principal %s)` with
     `principalLabel(p)`, added in `reserved_types.go`. It returns:
     - `"key:"+p.KeyID.String()` when `p.KeyID != uuid.Nil`;
     - else `p.Kind+":"+p.Email` when the email is set;
     - else `p.Kind+":"+p.UserID.String()` when the user ID is not nil;
     - else `"static-token"`.

     `pkg/auth/auth.go:41`: add `KeyID uuid.UUID` to `Principal`, with a
     one-line comment: the service-account key's ID, non-secret, for
     audit logs. `pkg/api/service_accounts.go:90`: set `KeyID: keyID`.
     Nothing else reads it.
   - Tests, in new `pkg/api/reserved_types_test.go` (a plain unit test,
     with `newTestServer()` and a nil DB):
     - **`TestReportAttestationRejectsReservedTypes`:** a table over the
       five types × {JSON body, multipart body}, with
       `principalCtx(org)` (Admin, `trail_isolation_test.go:57`) and also
       a Writer principal. Expect `403`, a body containing the type, and
       no panic. The nil DB proves no query ran.
     - **`TestReportAttestationReservedCheckIsExact`:**
       `Segregation-Of-Duties` and `slsa-provenance` pass the check.
       Send a valid JSON body with an authenticated principal and
       `trail_id: "not-a-uuid"`, and assert exactly
       `400 invalid trail_id`. Trail parsing in
       `resolveAttestationTrailID` (`ingest_handlers.go:353`) rejects it
       before any DB access.
     - **`TestReportAttestationReservedNeedsAuthFirst`:** a well-formed
       reserved request with no principal → `401`, not `403`.
     - **`TestReservedRejectionLog`:** capture `log` output with
       `log.SetOutput`. Use two service principals with different
       `KeyID`s in the same org: their lines must differ and contain
       `key:<id>`. Each line contains the type and org, and not a
       sentinel string placed in the payload or signature.
     - **`TestPrincipalLabel`:** the four label cases.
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

2. Postgres integration test `TestIntegrationReservedTypes`, in new
   `pkg/api/reserved_types_integration_test.go`. It has no build tag;
   use the same `FIDES_TEST_DB_DSN` skip pattern as
   `attestation_chain_integration_test.go`. CI selects it by name with
   `-run 'Integration|EndToEnd'` (`go-build.yml:219`).
   - Create an org, a Writer service account key and a trail.
   - Through the real router (`s.Routes()`), post `segregation-of-duties`
     with the Writer key → 403. The trail's attestation count is
     unchanged.
   - Run the server's own SoD path on the same trail (`sod.go:124`, or
     record an approval via `approvals.go` as the existing SoD
     integration test does; reuse its setup). Exactly one
     `segregation-of-duties` row exists, with `content_hash` set.
   - Post a valid `slsa-provenance` report with the same key → exactly
     `201`.
   - With both rows present, assert
     `jsonb_typeof(evidence_inputs->'signed_by')`: `'null'` for the
     server SoD row and `'string'` for the ingest SLSA row. This is the
     check step 4's UPGRADING query relies on.

   Verify, with `FIDES_TEST_DB_DSN` exported:
   `go test -p 1 ./pkg/api -run '^TestIntegrationReservedTypes$' -count=1 -v`
   → `--- PASS: TestIntegrationReservedTypes`, not `SKIP`.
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
   - Persistence test: `TestIntegrationLLMAssessmentRecordsModel`, in
     `pkg/api/reserved_types_integration_test.go` next to step 2's
     fixtures.
     - Set `s.LLM` to a fake whose `EvaluateAttestation` returns a fixed
       assessment and score. It is not an Ollama, llama.cpp or Gemini
       type, so `Describe` returns `unknown`, `""`.
     - Post a valid attestation (`junit`) → `201`.
     - Poll `llm_assessments` for that attestation ID, with a 10 s
       deadline.
     - Assert `model_provider = 'unknown'` and
       `model_name = 'unspecified'`.

   Verify:
   - `go test ./pkg/ai -run Describe -count=1` passes;
   - `go test -p 1 ./pkg/api -run '^TestIntegrationLLMAssessmentRecordsModel$' -count=1 -v`
     → PASS, not SKIP;
   - `grep -n '"llama3"' pkg/api/ingest_handlers.go` finds nothing.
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
   - `docs/cli-reference.md` and `web/cli-reference.md`, near line 149
     where attestation types are described: one note naming all five
     reserved types and the 403, identical in both copies.
   - `.claude/skills/fides/reference/commands.md`, after the
     `change-gate`/`approve` SoD bullet (~line 223): the same five-name
     note.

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

- Step 4: the `cli-reference.md` note is on the generic `fides attest --type <t>` row (line 27, `docs/` and `web/`), not near line 149. That row is where a user picks a type; line 149 is the framework catalog list.
- Step 1: `servicenow_handlers.go` also uses `ServiceNowChangeAttestationType` in its compliance lookup (line 220) and its event payload (line 243), not only the `TypeName` field. The plan's "replace every non-test use" covers this; recorded for clarity.

- Diff review r1 F1: the reserved check uses `effectiveAttestationType(type_name, name)` (the name when the type is empty), because the ServiceNow GRC sink (`pkg/servicenow/grc.go:98-102`) matches controls on the name when the type is empty. The check stays at the ingest boundary rather than changing `pkg/servicenow`, which keeps it in the plan's files.
- Diff review r1 F2: the model name is cut to 100 characters (`assessmentModel` in `reserved_types.go`) to fit `llm_assessments.model_name VARCHAR(100)`.
- Diff review r1 F3: the principal label is logged with `%q`.
- The goroutine uses a captured `llm := s.LLM`, as the plan's "read once" intended.

## Evidence

- 1: pkg/api/reserved_types.go
- 1: pkg/api/reserved_types_test.go
- 1: pkg/api/ingest_handlers.go
- 1: pkg/auth/auth.go
- 1: pkg/api/service_accounts.go
- 1 red: `go test ./pkg/api -run 'Reserved|PrincipalLabel' -count=1` (constants and set present, check absent) → FAIL: `TestReportAttestationRejectsReservedTypes` panicked on the nil DB in `requireTrailInOrg` (`ingest_handlers.go:109`), so a reserved type reached the database
- 1: `go test ./pkg/api -run 'Reserved|PrincipalLabel' -count=1 -v` → PASS: RejectsReservedTypes, ReservedCheckIsExact, ReservedNeedsAuthFirst, ReservedRejectionLog, PrincipalLabel, ReservedConstantsMatchWriters
- 2: pkg/api/reserved_types_integration_test.go
- 2: `go test -p 1 ./pkg/api -run '^TestIntegrationReservedTypes$' -count=1 -v` (postgres:15-alpine) → `--- PASS: TestIntegrationReservedTypes` (Writer key 403 with no row written; server SoD row recorded with content_hash; slsa-provenance 201; signed_by JSON null for server, string for ingest)
- 3: pkg/ai/ai.go
- 3: pkg/ai/describe_test.go
- 3: `go test ./pkg/ai -run Describe -count=1` → ok
- 3: `go test -p 1 ./pkg/api -run '^TestIntegrationLLMAssessmentRecordsModel$' -count=1 -v` → `--- PASS` (unknown/unspecified recorded)
- 3: `grep -n '"llama3"' pkg/api/ingest_handlers.go` → no match (exit 1)
- 4: pkg/api/swagger.go
- 4: docs/UPGRADING.md
- 4: `go test ./pkg/api -run 'OpenAPI|Documented|Swagger' -count=1` → ok (TestOpenAPIDocumentIsValidJSON, TestEveryDocumentedPathIsRegistered, TestEveryRouteIsDocumented, TestSwaggerJSONValid)
- 4: `bash scripts/check-docs-web-parity.sh` → "docs/ and web/ document the same sections.", exit 0
- review fixes: `go test ./pkg/api -run 'Reserved|PrincipalLabel|AssessmentModel' -count=1 -v` → PASS incl. TestReportAttestationReservedNameWithEmptyType, TestReservedRejectionLogQuotesPrincipal, TestAssessmentModelFitsColumn; `go test -p 1 ./pkg/api -run '^(TestIntegrationReservedTypes|TestIntegrationLLMAssessmentRecordsModel)$' -count=1 -v` → both PASS (ledger v2 pinned; total trail count unchanged after the 403; exactly one SoD row)
- all: `go build ./... && go vet ./...` → ok; `go test -p 1 -count=1 ./...` → all ok; CI integration command (`go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -v`) → all ok, no FAIL/SKIP; `gosec -severity medium -confidence high -exclude-dir=.devenv ./...` → 0 issues

## Review triage

- codex r1: 5 findings
- codex r1 F1 [blocker] the rejection log cannot identify the service key (service principals carry no email or user ID) => fixed (plan: `auth.Principal.KeyID` set at `service_accounts.go:90`, `key:<id>` label, two-key log test)
- codex r1 F2 [blocker] step 3 lacked the spec's persistence test for the assessment insert => fixed (plan: `TestIntegrationLLMAssessmentRecordsModel` with a fake LLM, asserting `unknown`/`unspecified`)
- codex r1 F3 the allowed-type unit test relied on an unclear nil-DB failure => fixed (plan: assert exact `400 invalid trail_id`, plus a 401-before-403 test)
- codex r1 F4 step 2 used a name CI's `-run 'Integration|EndToEnd'` would not select and allowed the SLSA post to fail => fixed (plan: `TestIntegrationReservedTypes`, SLSA must be 201, `signed_by` JSON types asserted there)
- codex r1 F5 step 4 omitted the skill reference and cli-reference, which describe SoD recording => fixed (plan: five-name note in `commands.md` and `docs/`+`web/` `cli-reference.md`)
- codex-diff r1: 5 findings
- codex-diff r1 F1 [blocker] an empty type_name with a reserved name passes the check, and the ServiceNow GRC sink then matches controls on the name, filing a control test for a reserved type => fixed (effective-type check at ingest, TestReportAttestationReservedNameWithEmptyType, UPGRADING note)
- codex-diff r1 F2 a long AI_MODEL overflows llm_assessments.model_name VARCHAR(100) and loses the assessment => fixed (assessmentModel cuts to 100 characters, rune-safe; TestAssessmentModelFitsColumn)
- codex-diff r1 F3 a session email with a line break splits the rejection log line => fixed (principal logged with %q; TestReservedRejectionLogQuotesPrincipal)
- codex-diff r1 F4 the integration test fails under FIDES_LEDGER_EVIDENCE_V2=false => fixed (test pins it to true)
- codex-diff r1 F5 the integration test did not assert the total trail count or exactly one SoD row => fixed (countTrailAttestations before/after; SoD count == 1)
