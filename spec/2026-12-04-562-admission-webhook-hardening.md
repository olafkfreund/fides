---
status: approved
issue: 562
intent: intent/2026-12-04-562-admission-webhook-hardening.md
---

# Spec: Admission webhook must not fail open or answer unauthenticated callers

## Design

Two independent changes in `handleAdmissionValidate` (`pkg/api/server.go:747`) and the public route list (`pkg/api/auth_middleware.go:38`). There is no schema change and no new dependency.

### 1. Fail closed in enforce mode (intent open question 2: explicit deny)

Read `FIDES_ADMISSION_MODE` **before** parsing the tenant. If `FIDES_ADMISSION_ORG_ID` is not a valid UUID:

| Mode | Response |
|---|---|
| `enforce` | `Allowed: false` with the message `Fides admission: FIDES_ADMISSION_ORG_ID not configured; denying (enforce mode)`, and one `log.Printf` line per request |
| `audit` (default, or unset) | Unchanged: `Allowed: true` with the existing warning |

**Why deny rather than an HTTP error:** the reference manifest ships `failurePolicy: Ignore` (`kubernetes/admission-webhook.example.yaml:21`), so an error would be turned back into "allow". That is the same fail-open. Pods are only affected in namespaces the operator has opted in through the `fides-admission=enforce` label, and only when the operator chose `enforce`.

**Startup (intent open question 3: warn, don't refuse to start).** `cmd/server/main.go` logs one line at startup when the mode is `enforce` and the tenant is invalid. The server still starts. Fides serves the portal, the API and evidence ingest, so refusing to start would turn one admission typo into a full outage.

### 2. Authenticate the caller with a path token (intent open question 1)

EKS does not let customers configure the API server's webhook client credentials (`AdmissionConfiguration`). The API server also sends no custom headers. The only secret it can carry is in the URL **path**, set through `clientConfig.service.path` or `clientConfig.url`. Query strings are not allowed there.

- New optional env var `FIDES_ADMISSION_TOKEN`, minimum 32 characters.
- New route `POST /api/v1/admission/validate/{token}`. It compares the path value with `crypto/subtle.ConstantTimeCompare` **before** decoding the body or touching the database. A mismatch returns `404` with no body, so the endpoint's existence isn't confirmed. Only one prefix is public: `/api/v1/admission/validate/`, plus the exact legacy path.
- **Token set:** the legacy tokenless path returns `404`. Only the token route works.
- **Token unset (legacy):** the tokenless path keeps working as today, so existing deployments don't break. A startup warning says it is unauthenticated, and `docs/UPGRADING.md` announces that a later release will require the token.
- A token under 32 characters is treated as misconfiguration: startup warning, and the token route refuses every request.

**Defence in depth, documented rather than coded:** the reference manifest switches to the in-cluster `service` client config with `path: /api/v1/admission/validate/<token>`. The ingress option (`url:`) is removed. Docs add a NetworkPolicy example that allows ingress to the webhook port only from the cluster's control-plane range, and a warning that an ingress or load-balancer access log records the token.

### 3. Fix the false comment

Replace "authenticated by the API server via mTLS" (`auth_middleware.go:49`) with what is actually true. Rename and reword `TestAdmissionPathIsPublic` accordingly.

## Alternatives rejected

| Alternative | Why rejected |
|---|---|
| Fides verifies a TLS client certificate | The EKS API server presents no client certificate to webhooks unless `AdmissionConfiguration` is set, which EKS doesn't allow. TLS also terminates in front of Fides today (plain HTTP, per the manifest's prerequisites) |
| NetworkPolicy only | Not enforceable from Fides. Many clusters run no policy-enforcing CNI, and it does nothing when the webhook is routed through an ingress |
| HTTP error instead of deny in enforce mode | `failurePolicy: Ignore` in the reference manifest turns it back into "allow" |
| Refuse to start on misconfiguration | Takes down the whole product for a misconfigured single feature |
| Require the token immediately | Breaks every existing webhook on upgrade (404 → `failurePolicy`). Done in a later release, announced in UPGRADING |
| Token in a request header | The API server cannot send custom headers to webhooks |

## Risks

- **Enforce plus a misconfigured tenant now blocks pods** in opted-in namespaces. This is intended, documented in `docs/UPGRADING.md`, and shows a clear deny message. On `sarc-aws`, check the current env before deploying (owner approval needed for the deploy).
- **The token leaks through logs** if someone routes via an ingress. Mitigated by documentation and by the manifest dropping the ingress option. Fides itself logs no request paths (checked in `pkg/api`). The new deny log line must not include the path.
- **Legacy mode stays unauthenticated** until the token is set. The exposure is verdict disclosure and database load, not an admission bypass. A startup warning makes it visible.
- **Route registration:** Go 1.22+ `ServeMux` pattern `POST /api/v1/admission/validate/{token}` next to the exact legacy pattern. A test must confirm that `/api/v1/admission/validate/` with an empty token does not reach the handler.

## Verification

Unit tests in `pkg/api/admission_test.go` (no DB needed for these paths):

1. Enforce mode, no tenant → `Allowed: false`, the message names the variable. *Red today*: the current code allows.
2. Audit mode, no tenant → allowed with a warning (the existing test, kept).
3. Token set, correct token → reaches review. Wrong token → 404 with no DB call (nil-DB server). Legacy path → 404.
4. Token unset → legacy path works as today.
5. Token shorter than 32 characters → the token route refuses.
6. `isPublicPath` is true for the legacy path and `/api/v1/admission/validate/<x>`, false for `/api/v1/admission/other`.

Gates: `go build ./...`, `go vet ./...`, `go test ./...`, gosec (`-severity medium -confidence high`), and the Postgres integration tests. Docs parity: `scripts/check-docs-web-parity.sh` for the `docs/` and `web/` copies.
