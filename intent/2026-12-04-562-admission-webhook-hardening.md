---
status: approved
issue: 562
author: olafkfreund
---

# Intent: Admission webhook must not fail open or answer unauthenticated callers

## Problem

The Kubernetes admission webhook is the last gate before an image runs. It has two weaknesses.

**It fails open when misconfigured.** If `FIDES_ADMISSION_ORG_ID` is unset or not a valid UUID, the webhook allows every pod and returns only a warning (`pkg/api/server.go:771`). This happens even when the operator set `FIDES_ADMISSION_MODE=enforce`. An operator who believes enforcement is on gets no enforcement and no error, and a typo in a Helm value silently disables the control.

**It answers anyone.** `/api/v1/admission/validate` is on the public route list (`pkg/api/auth_middleware.go:50`). The comment there says the Kubernetes API server authenticates it "via mTLS". In fact Fides serves plain HTTP and checks no client certificate. The reference manifest (`kubernetes/admission-webhook.example.yaml`) offers routing the webhook through the public ingress. Anyone who can reach the endpoint can:

- send an `AdmissionReview` for any image digest and learn whether it is registered and compliant in the configured tenant;
- generate database load.

This does not bypass admission, because the API server only acts on its own calls. But it is an unauthenticated information and load surface on a security control, and the code comment misstates the protection.

## Proposed outcome

- With enforcement requested, a webhook that cannot determine its tenant **does not admit pods**. The operator sees a clear error in the webhook response and the server log.
- Audit mode keeps its current behaviour: warn, never block.
- Only the Kubernetes API server, or a caller the operator has deliberately authorised, gets a verdict from the admission endpoint. Other callers are refused, before any database query.
- The code comment, the reference manifest and the docs describe the protection that actually exists, and how to deploy it safely on EKS.
- An existing correctly configured deployment keeps admitting and denying exactly as before.

## Affected users and systems

- `pkg/api/server.go` (`handleAdmissionValidate`), `pkg/api/auth_middleware.go` (public route list), `pkg/admission`.
- `kubernetes/admission-webhook.example.yaml`; docs (`docs/` and the `web/` copies), `docs/UPGRADING.md`.
- Operators running the webhook, notably the `sarc-aws` EKS cluster (namespace `fides`), if it is deployed there.

## Constraints

- **Must not take a cluster down by surprise.** Changing a fail-open to a fail-closed is a behaviour change, so it goes in `docs/UPGRADING.md`. The rollout keeps the webhook's own `failurePolicy` as the operator's availability lever.
- **Must work on EKS**, where the API server's flags and its `AdmissionConfiguration` (webhook client credentials) cannot be set by the customer.
- Must not add a new external dependency.
- Small, non-breaking PR, per the repo workflow: build, vet, test, gosec and the Postgres integration tests pass before merge.
- No deploy to `sarc-aws` without the owner's go-ahead.

## Open questions

1. **How should the caller be authenticated, given EKS's limits?** Candidates for the spec to weigh:
   - a secret path segment or token in `clientConfig.url`;
   - Fides terminating TLS and checking a client certificate;
   - restricting the endpoint to the in-cluster Service with a NetworkPolicy and never exposing it through the ingress;
   - a combination.
2. **What should fail-closed return in enforce mode:** an explicit deny, or an HTTP error so that the webhook's `failurePolicy` decides? An error respects the operator's `Ignore`/`Fail` choice. A deny is unconditional.
3. Should the server refuse to **start** with `FIDES_ADMISSION_MODE=enforce` and no valid tenant, in addition to failing at request time?
