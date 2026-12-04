---
status: approved
issue: 562
spec: spec/2026-12-04-562-admission-webhook-hardening.md
tiers:
  1: "heavy — security control: changes what the admission gate decides in enforce mode"
  2: "heavy — security: new authentication boundary on a public route, incl. middleware ordering"
  3: "heavy — security: stops the credential leaking through unauthenticated /metrics"
  4: "standard — startup log lines only, no control change; unit-tested helper"
  5: "light — two comments and one test rename, existing test"
  6: "light — docs and a reference manifest, YAML parse + readback"
reviewers:
  - codex   # plan reviewer under the agent-team policy; Claude manages and implements
files:
  - pkg/api/server.go
  - pkg/api/auth_middleware.go
  - pkg/api/admission_test.go
  - pkg/telemetry/telemetry.go
  - pkg/telemetry/telemetry_test.go
  - cmd/server/main.go
  - kubernetes/admission-webhook.example.yaml
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
  - plan/2026-12-04-562-admission-webhook-hardening.md
dependencies: []
---

# Plan: Admission webhook must not fail open or answer unauthenticated callers

Approved decisions from the spec, restated here:

- **Enforce mode with an invalid `FIDES_ADMISSION_ORG_ID` → explicit deny.** Not an HTTP error, because `failurePolicy: Ignore` would turn an error into "allow". Audit mode is unchanged.
- **Startup: warn, never refuse to start.**
- **Caller authentication:**
  - Optional `FIDES_ADMISSION_TOKEN`, minimum 32 characters, carried in the path: `POST /api/v1/admission/validate/{token}`.
  - The token is checked before the body is decoded or the database is touched. A mismatch returns `404` with an **empty body**.
  - Token set: the legacy tokenless path returns `404`.
  - Token unset: the legacy path works as today, with a startup warning.
  - Token too short: the token route refuses every request, with a startup warning.
- No request path or token appears in any log line **or metric label**.
- Correct the false "mTLS" comments. The reference manifest uses the in-cluster `service.path` with a token, drops the ingress option, and **includes a NetworkPolicy example**.
- No schema change and no new dependency.

Added after the plan review (codex r1), within the approved design:

- Telemetry labels admission requests with a fixed route.
- `authMiddleware` hands admission paths to the mux before portal Basic Auth.
- Unclean admission paths are refused before `ServeMux` cleaning.
- The token comparison runs over SHA-256 digests, so the token's length doesn't affect timing.

## Steps

1. `pkg/api/server.go:750-790` (`handleAdmissionValidate`): read and normalise `FIDES_ADMISSION_MODE` **before** parsing the tenant. If the tenant UUID is invalid:
   - `enforce`: `Allowed: false`, message `Fides admission: FIDES_ADMISSION_ORG_ID not configured; denying (enforce mode)`, plus `log.Printf` of the same text (no path);
   - otherwise: the current allow with a warning.

   Move the review body into `func (s *Server) reviewAdmission(w, r)`. `handleAdmissionValidate` becomes the legacy entry point (step 2).

   Tests: add `TestAdmissionEnforceDeniesWhenOrgUnconfigured` in `pkg/api/admission_test.go`. Keep `TestAdmissionAllowsWhenOrgUnconfigured`, pinned to `FIDES_ADMISSION_MODE=audit`.
   → verify by `go test ./pkg/api -run 'TestAdmission' -count=1`. The new test is red before the change (the current code allows), green after.
   Deps: none
   Traps: `newTestServer()` has a nil DB, so the deny path returns before any checker call. Echo `UID` in every response.

2. Token route and auth ordering:
   - `pkg/api/server.go`, beside the handler: `func admissionToken() (token string, set bool)` reads `FIDES_ADMISSION_TOKEN`. `set` is false when empty. A value under 32 characters returns `("", true)`, meaning set but unusable.
   - `pkg/api/server.go:285`: register `mux.HandleFunc("POST /api/v1/admission/validate/{token}", s.handleAdmissionValidateToken)` next to the legacy route.
   - `handleAdmissionValidateToken`: `tok, _ := admissionToken()`. If `tok == ""`, or the digests differ (`subtle.ConstantTimeCompare` over `sha256.Sum256([]byte(r.PathValue("token")))` and `sha256.Sum256([]byte(tok))`), then `w.WriteHeader(http.StatusNotFound); return` with **no body**. Otherwise call `s.reviewAdmission(w, r)` directly.
   - `handleAdmissionValidate` (legacy): `if _, set := admissionToken(); set { w.WriteHeader(http.StatusNotFound); return }`, then `s.reviewAdmission(w, r)`.
   - `pkg/api/auth_middleware.go:84` (system-path bypass, **before** portal Basic Auth at line 89): if `p == "/api/v1/admission/validate"` or `strings.HasPrefix(p, "/api/v1/admission/validate/")`, call `next.ServeHTTP`, so no principal lookup or database query happens first. Inside that branch, if `path.Clean(p) != p` or the path contains `//`, respond `404` with an empty body **before** the mux can issue a cleaning redirect that echoes the path.
   - `pkg/api/auth_middleware.go:38-56` (`isPublicPath`): add the same prefix check, so the classification stays consistent.

   Tests in `admission_test.go`, all routed through `s.Routes()` so `PathValue` and the middleware are real:
   - correct token → 200 with the echoed UID;
   - wrong token → 404 with **zero body bytes**, no DB access (a nil-DB server), and the same with valid portal Basic Auth set through `PORTAL_USERNAME`/`PORTAL_PASSWORD` plus `FIDES_API_ORG_ID`;
   - legacy path with the token set → 404, empty body;
   - token unset → legacy path works;
   - 31-character token → token route 404;
   - `/api/v1/admission/validate/` (empty segment), `…/validate/<tok>/` (trailing slash), `…/validate//<tok>` and `…/validate/./<tok>` → no review, and **no `Location` header**;
   - `isPublicPath` true for the legacy path and `…/validate/x`, false for `/api/v1/admission/other`.

   → verify by `go test ./pkg/api -run 'TestAdmission|TestIsPublic' -count=1`. The wrong-token test is red before the change (the route doesn't exist; the fallback answers 404 or 405 with a body), green after.
   Deps: 1
   Traps:
   - The `GET /` FileServer fallback means an unmatched POST can return 405. Assert the exact codes the routed handlers produce.
   - Never log `r.URL.Path` in these handlers.
   - The portal-auth path needs `FIDES_API_ORG_ID` set, or it returns 503 before our branch; set it in that test.

3. `pkg/telemetry/telemetry.go:64` (key built from `r.URL.Path`): before building the key, if the path has the prefix `/api/v1/admission/validate/`, label it `/api/v1/admission/validate/{token}`. Malformed paths are included, because the label is decided on the prefix and not on a mux match.

   Test: new `pkg/telemetry/telemetry_test.go`. Run a request for `/api/v1/admission/validate/SECRET123` through `Middleware`, then call `Instance.PrometheusExporter`: the output contains `{token}` and not `SECRET123`. Plus one end-to-end check in `admission_test.go`: after an accepted and a rejected token request through `s.Routes()`, `GET /metrics` contains neither token.
   → verify by `go test ./pkg/telemetry ./pkg/api -run 'Telemetry|Metrics|TestAdmission' -count=1`. Red before the change: the token appears in `/metrics`.
   Deps: 2
   Traps: `Instance` is a package global, so the test must not depend on other routes' counts. Search the output for the strings only.

4. `cmd/server/main.go`, before the `ListenAndServe` goroutine (about line 181): call `api.WarnAdmissionConfig()`, a new exported helper in `pkg/api/server.go`. It logs:
   - enforce mode with an invalid tenant;
   - token unset (endpoint unauthenticated);
   - token shorter than 32 characters.

   Test `TestWarnAdmissionConfig` captures `log` output with `log.SetOutput` (restored with `t.Cleanup`) and checks each message appears exactly when its condition holds, and that the token value never appears.
   → verify by `go test ./pkg/api -run TestWarnAdmissionConfig -count=1 && go build ./...`
   Deps: 2
   Traps: never print the token. #563 also adds a startup call here. Whichever branch merges second rebases and keeps both.

5. Comments:
   - `pkg/api/auth_middleware.go:49` and `pkg/api/server.go:283-284`: replace both "authenticated … via mTLS" comments with "public: optionally authenticated by a path token (FIDES_ADMISSION_TOKEN); restrict network access with a NetworkPolicy".
   - `admission_test.go:30-34`: rename `TestAdmissionPathIsPublic` to `TestAdmissionLegacyPathIsPublic` and fix its failure message.

   → verify by `go test ./pkg/api -run TestAdmission -count=1` and `grep -rn "via mTLS" pkg/api` → no output
   Deps: 2
   Traps: none

6. Docs and manifest:
   - `kubernetes/admission-webhook.example.yaml`:
     - prerequisite 1 drops the ingress option (line 8);
     - a new prerequisite: "set `FIDES_ADMISSION_TOKEN` (≥32 random chars, e.g. `openssl rand -hex 32`)";
     - `service.path` becomes `/api/v1/admission/validate/REPLACE_WITH_TOKEN`;
     - remove the "Option B — via the ingress" block;
     - append a second YAML document: a `NetworkPolicy` in namespace `fides` that selects the Fides server pods and allows ingress on the webhook port only from `ipBlock: REPLACE_WITH_CONTROL_PLANE_CIDR`, with a comment that the EKS control-plane range is cluster-specific;
     - a comment that ingress and load-balancer access logs would record the token.
   - `docs/UPGRADING.md`: new section "Admission webhook". It covers:
     - enforce mode now denies when `FIDES_ADMISSION_ORG_ID` is invalid;
     - the optional token, and that the legacy path returns 404 once the token is set;
     - **the cutover:** setting the token and repointing the webhook can't be atomic across a rolling update. Requests that reach a replica expecting the other path get 404, and `failurePolicy` decides them: `Ignore` admits without a verdict, `Fail` rejects and Kubernetes retries. Do it in a quiet window and watch for webhook errors. Roll back in the reverse order;
     - a later release will require the token.
   - `.claude/skills/fides/reference/configuration.md:116-117`: add a `FIDES_ADMISSION_TOKEN` row, and note the enforce-mode deny on the `ORG_ID` row.

   → verify by:
     - `python3 -c 'import yaml,sys;list(yaml.safe_load_all(open(sys.argv[1])))' kubernetes/admission-webhook.example.yaml` (two documents parse);
     - `grep -n "nip.io\|Option B" kubernetes/admission-webhook.example.yaml` → no output;
     - `scripts/check-docs-web-parity.sh` passes;
     - reading back the UPGRADING section and the config rows.
   Deps: 2
   Traps: don't add a `web/UPGRADING.md`. `web/` is build output plus served `*.md`, and UPGRADING has no twin.

## Post-merge

1. Before any deploy to `sarc-aws` (owner's go-ahead required), read the current `FIDES_ADMISSION_MODE`, `FIDES_ADMISSION_ORG_ID` and webhook configuration in namespace `fides`, so the enforce-mode deny can't surprise the cluster. Follow the UPGRADING cutover for the token.

## Tests

```bash
go build ./... && go vet ./... && go test ./... -count=1
gosec -severity medium -confidence high ./...
# Postgres integration tests (postgres:15-alpine), same command as CI (.github/workflows/go-build.yml:219)
FIDES_TEST_DB_DSN=... go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ ./cmd/mcp/ -run 'Integration|EndToEnd' -count=1
scripts/check-docs-web-parity.sh
```

All pass. The new tests for steps 1–3 are red before their step.

## Rollback

Revert the merge commit. There is no schema or data change. Deployments that set `FIDES_ADMISSION_TOKEN` must point the webhook back at the tokenless path in the same rollback, with the same cutover window as in UPGRADING.

## Deviations

Three files outside `files:`, each forced by an existing repo check:

- `pkg/api/swagger.go`: `TestEveryRouteIsDocumented` fails for any registered route missing from the OpenAPI document, so the token route is documented (path parameter, 200, empty 404).
- `pkg/api/auth_routes_test.go`: `TestMutationRouteInventory` requires every new POST route to be classified, so the token route joins the legacy one as `admissionTLS` (public, own credential check).
- `pkg/api/auth_routes_integration_test.go`: `checkAdmission` encoded the fail-open being fixed (`enforce` with no tenant expected **allowed**). It now expects the deny, adds an unconfigured-audit case, and sets a token and substitutes it for the `{token}` route.

- Owner decision on codex-diff r1 F1: keep the path token and document that Kubernetes webhook errors can expose it, with rotation after an outage (`docs/UPGRADING.md`, manifest comment). Docs only; the design is unchanged.

Also: the manifest's YAML parse ran under `nix shell` (python3 with pyyaml), because the host python has no `yaml` module. gosec ran with `-exclude-dir=.devenv` (the local Go module cache; CI has none).

## Evidence

- 1 red: `go test ./pkg/api -run TestAdmissionEnforceDenies -count=1` → FAIL: enforce mode with no tenant must deny and echo uid u3, got &{UID:u3 Allowed:true ... Warnings:[Fides admission: FIDES_ADMISSION_ORG_ID not configured; allowing]}
- 1: `go test ./pkg/api -run TestAdmission -count=1` → ok
- 2 red: `go test ./pkg/api -run 'TestAdmission|TestIsPublic' -count=1` → FAIL: correct token: got 503 API authentication is not configured on the server; token route with token unset: got 503, 51 body bytes; isPublicPath("/api/v1/admission/validate/x") = false
- 2: `go test ./pkg/api -run 'TestAdmission|TestIsPublic' -count=1` → ok (TestAdmissionTokenRoute, TestAdmissionTokenUnsetAndShort, TestIsPublicAdmissionPaths PASS)
- 3 red: `go test ./pkg/telemetry ./pkg/api -run 'Telemetry|Metrics' -count=1` → FAIL: metrics must label the admission token route, not the token; /metrics (HTTP 200) exposes an admission token
- 3: `go test ./pkg/telemetry ./pkg/api -run 'Telemetry|Metrics|TestAdmission' -count=1` → ok
- 3: pkg/telemetry/telemetry_test.go
- 4: `go test ./pkg/api -run TestWarnAdmissionConfig -count=1 && go build ./...` → ok
- 5: `go test ./pkg/api -run TestAdmission -count=1` → ok; `grep -rn "via mTLS" pkg/api` → no output
- 6: manifest parse → ['ValidatingWebhookConfiguration', 'NetworkPolicy']; `grep -n "nip.io\|Option B" kubernetes/admission-webhook.example.yaml` → no output; `scripts/check-docs-web-parity.sh` → docs/ and web/ document the same sections
- all (after codex-diff r1 fixes): `go build ./... && go vet ./... && go test ./... -count=1` → ok; CI integration command → ok (pkg/api 303.0s); manifest parse and parity → ok
- all: `go build ./... && go vet ./... && go test ./... -count=1` → ok; CI integration command → ok (pkg/api 173.2s); `gosec -severity medium -confidence high -exclude-dir=.devenv ./...` → 0 issues

## Review triage

- codex r1: 8 findings
- codex r1 F1 [blocker] Token would be published via unauthenticated /metrics (telemetry labels raw r.URL.Path) => fixed (new step 3; pkg/telemetry in files)
- codex r1 F2 [blocker] Wrong token with valid portal Basic Auth triggers a DB principal lookup before the token check => fixed (step 2: admission bypass before portal auth, plus a test)
- codex r1 F3 [blocker] http.NotFound writes a body; a correct token was routed to the legacy handler => fixed (step 2: WriteHeader(404) with no body; token handler calls reviewAdmission directly)
- codex r1 F4 ServeMux path-cleaning redirect can echo the token in Location; trailing slash and empty segment untested => fixed (step 2: reject unclean admission paths before the mux; tests assert no Location)
- codex r1 F5 NetworkPolicy example missing; ingress recommendation at manifest line 8 and a second mTLS comment at server.go:283 left => fixed (steps 5 and 6)
- codex r1 F6 Rollout can't switch server and webhook path atomically => fixed (step 6: documented cutover window and failurePolicy behaviour)
- codex r1 F7 ConstantTimeCompare leaks length mismatch => fixed (step 2: compare SHA-256 digests)
- codex r1 F8 Integration command differs from CI (-p 1, EndToEnd) => fixed (Tests use the CI command)
- codex-diff r1: 8 findings
- codex-diff r1 F1 [blocker] Kubernetes webhook transport errors include the URL, so the path token reaches API server logs and, under failurePolicy: Fail, the Pod creator => rejected: owner accepted the residual risk (option 1, keep the path token); exposure and rotation documented in docs/UPGRADING.md and the reference manifest
- codex-diff r1 F2 [blocker] A malformed prefix (/api//v1/admission/...) skipped the unclean-path guard and the telemetry label => fixed (classify on raw and cleaned path in auth_middleware.go and telemetry.go; two new unclean-path test cases)
- codex-diff r1 F3 NetworkPolicy allowed 8080, the plain-HTTP port, not the TLS listener => fixed (REPLACE_WITH_TLS_TARGET_PORT with comment)
- codex-diff r1 F4 Auth-order test passed even with the order reversed (nil DB skips the lookup) => fixed (portal tenant unset, so the portal branch would answer 503)
- codex-diff r1 F5 Token minimum counted bytes, not characters => fixed (utf8.RuneCountInString; multibyte test case)
- codex-diff r1 F6 UPGRADING promised Kubernetes retries rejected creates => fixed (reworded: resubmit failed creates)
- codex-diff r1 F7 Legacy admission tests broke when FIDES_ADMISSION_TOKEN is set in the environment => fixed (tests clear it)
- codex-diff r1 F8 UPGRADING said audit mode also warns at startup => fixed (reworded)
