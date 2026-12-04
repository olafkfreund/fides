---
status: draft
issue: 562
spec: spec/2026-12-04-562-admission-webhook-hardening.md
tiers:
  1: "heavy — security control: changes what the admission gate decides in enforce mode"
  2: "heavy — security: new authentication boundary on a public route"
  3: "standard — startup log lines only, no control change; covered by a unit test of the helper"
  4: "light — one comment and one test rename, existing test"
  5: "light — docs and a reference manifest, checked by the parity script"
reviewers:
  - codex   # plan reviewer under the agent-team policy; Claude manages and implements
files:
  - pkg/api/server.go
  - pkg/api/auth_middleware.go
  - pkg/api/admission_test.go
  - cmd/server/main.go
  - kubernetes/admission-webhook.example.yaml
  - docs/UPGRADING.md
  - .claude/skills/fides/reference/configuration.md
  - plan/2026-12-04-562-admission-webhook-hardening.md
dependencies: []
---

# Plan: Admission webhook must not fail open or answer unauthenticated callers

Approved decisions from the spec, restated here:

- **Enforce mode with an invalid `FIDES_ADMISSION_ORG_ID` → explicit deny.** Not an HTTP error, because `failurePolicy: Ignore` in the reference manifest would turn an error into "allow". Audit mode is unchanged.
- **Startup: warn, never refuse to start.**
- **Caller authentication:**
  - Optional `FIDES_ADMISSION_TOKEN`, minimum 32 characters, carried in the path: `POST /api/v1/admission/validate/{token}`.
  - The token is compared with `crypto/subtle.ConstantTimeCompare` before the body is decoded or the database is touched. A mismatch returns `404` with no body.
  - Token set: the legacy tokenless path returns `404`.
  - Token unset: the legacy path works as today, with a startup warning.
  - Token too short: the token route refuses every request, with a startup warning.
- No request path or token appears in any log line.
- Correct the false "mTLS" comment. The reference manifest uses the in-cluster `service.path` with a token, drops the ingress `url:` option, and gets a NetworkPolicy note.
- No schema change and no new dependency.

## Steps

1. `pkg/api/server.go:750-790` (`handleAdmissionValidate`): read and normalise `FIDES_ADMISSION_MODE` **before** parsing the tenant. If the tenant UUID is invalid:
   - `enforce`: `Allowed: false`, message `Fides admission: FIDES_ADMISSION_ORG_ID not configured; denying (enforce mode)`, plus `log.Printf` of the same text (no path);
   - otherwise: the current allow with a warning.

   Add `TestAdmissionEnforceDeniesWhenOrgUnconfigured` in `pkg/api/admission_test.go`. Keep `TestAdmissionAllowsWhenOrgUnconfigured`, and pin it to audit mode explicitly with `t.Setenv("FIDES_ADMISSION_MODE", "audit")`.
   → verify by `go test ./pkg/api -run 'TestAdmission' -count=1`. The new test fails before the change (red) and passes after.
   Deps: none
   Traps: `newTestServer()` has a nil DB, so the deny path must return before any checker call. Keep `UID` echoed in every response.

2. Token route:
   - `pkg/api/server.go:285`: register `mux.HandleFunc("POST /api/v1/admission/validate/{token}", s.handleAdmissionValidateToken)` next to the legacy route.
   - New small helper `admissionToken() (token string, ok bool)` in `pkg/api/server.go` beside the handler: reads `FIDES_ADMISSION_TOKEN`. `ok` is false when unset. A value under 32 characters returns `("", true)`, meaning set but unusable.
   - `handleAdmissionValidateToken`: if no usable token is configured, or `subtle.ConstantTimeCompare([]byte(r.PathValue("token")), []byte(token)) != 1`, respond `http.NotFound`. Otherwise call `s.handleAdmissionValidate`.
   - At the top of `handleAdmissionValidate`, but only when it is reached through the legacy path, return `http.NotFound` if a token is set. Split it so the token handler calls an inner `s.reviewAdmission(w, r)`, and the legacy handler is `if set { 404 } else { s.reviewAdmission }`.
   - `pkg/api/auth_middleware.go:38-56` (`isPublicPath`): add `strings.HasPrefix(path, "/api/v1/admission/validate/")` next to the webhooks prefix.

   Tests in `admission_test.go` cover:
   - correct token → review response;
   - wrong token → 404 with a nil-DB server (proves no DB access);
   - legacy path with the token set → 404;
   - token unset → legacy path works;
   - 31-character token → token route 404;
   - `isPublicPath` true for `/api/v1/admission/validate/x` and false for `/api/v1/admission/other`.

   Drive the routed cases through `s.Routes()` (or the server's mux), not by calling the handler directly, so `r.PathValue` is populated.
   → verify by `go test ./pkg/api -run 'TestAdmission|TestIsPublic' -count=1`. The wrong-token test fails before the change (red).
   Deps: 1
   Traps: Go `ServeMux` does not route an empty `{token}` segment; a test confirms `/api/v1/admission/validate/` is not served as a review. Never log `r.URL.Path` in these handlers.

3. `cmd/server/main.go`, before the `ListenAndServe` goroutine (about line 180): one helper `warnAdmissionConfig()` in `pkg/api`, exported as `api.WarnAdmissionConfig()` and called from main, logs:
   - enforce mode with an invalid tenant;
   - token unset (endpoint unauthenticated);
   - token shorter than 32 characters.

   Unit-test the helper by capturing `log` output (`log.SetOutput` to a buffer within the test).
   → verify by `go test ./pkg/api -run TestWarnAdmissionConfig -count=1 && go build ./...`
   Deps: 2
   Traps: never print the token value.

4. `pkg/api/auth_middleware.go:49`: replace the comment "authenticated by the API server via mTLS, not a token" with "public: optionally authenticated by a path token (FIDES_ADMISSION_TOKEN); see handleAdmissionValidateToken". In `admission_test.go:30-34`, rename `TestAdmissionPathIsPublic` to `TestAdmissionLegacyPathIsPublic` and fix its failure message.
   → verify by `go test ./pkg/api -run TestAdmission -count=1`
   Deps: 2
   Traps: none

5. Docs and manifest:
   - `kubernetes/admission-webhook.example.yaml`: prerequisites gain step "set `FIDES_ADMISSION_TOKEN` (≥32 random chars, e.g. `openssl rand -hex 32`)". `service.path` becomes `/api/v1/admission/validate/REPLACE_WITH_TOKEN`. Remove the "Option B — via the ingress" block. Add a comment recommending a NetworkPolicy that allows only the control plane to reach the webhook port, and warning that ingress or load-balancer logs record the path.
   - `docs/UPGRADING.md`: a new section "Admission webhook". It covers:
     - enforce mode now denies when `FIDES_ADMISSION_ORG_ID` is invalid;
     - the new optional token, and that the legacy path returns 404 once the token is set;
     - that a later release will require the token.
   - `.claude/skills/fides/reference/configuration.md:116-117`: add a `FIDES_ADMISSION_TOKEN` row, and note the enforce-mode deny on the `ORG_ID` row.
   → verify by `scripts/check-docs-web-parity.sh` (UPGRADING.md has no `web/` twin, so this must still pass unchanged) and `kubectl apply --dry-run=client -f kubernetes/admission-webhook.example.yaml` if `kubectl` is available; otherwise a YAML parse with `python3 -c 'import yaml,sys;yaml.safe_load(open(sys.argv[1]))' kubernetes/admission-webhook.example.yaml`.
   Deps: 2
   Traps: `web/` holds build output plus served `*.md`. Don't add a `web/UPGRADING.md`.

## Post-merge

1. Before any deploy to `sarc-aws` (owner's go-ahead required), read the current `FIDES_ADMISSION_MODE`, `FIDES_ADMISSION_ORG_ID` and webhook configuration in namespace `fides`, so the enforce-mode deny can't surprise the cluster. Then set `FIDES_ADMISSION_TOKEN` and update the webhook path in one change.

## Tests

```bash
go build ./... && go vet ./... && go test ./... -count=1
gosec -severity medium -confidence high ./...
# Postgres integration tests (postgres:15-alpine), per repo workflow
FIDES_TEST_DB_DSN=... go test ./... -run Integration -count=1
scripts/check-docs-web-parity.sh
```

All pass. The new admission tests are red before steps 1 and 2.

## Rollback

Revert the merge commit. There is no schema or data change. Deployments that set `FIDES_ADMISSION_TOKEN` must point the webhook back at the tokenless path in the same rollback, otherwise the old server returns 404 for the token path and `failurePolicy` decides.

## Deviations

None yet.

## Evidence

## Review triage
