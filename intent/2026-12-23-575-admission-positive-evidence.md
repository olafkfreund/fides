---
status: approved
issue: 575
author: olafkfreund
---

# Intent: Admission requires positive evidence and digest pinning

## Problem

The Fides admission webhook is meant to keep unproven images out of a
cluster. Two gaps from the trust-gap review (2026-12-04) let them in:

- **No evidence counts as compliant.** `DBChecker.CheckImage`
  (`pkg/admission/checker.go:44-56`) marks an image compliant when its
  trail has no attestations (`total == 0 || compliant == total`) and when
  the artifact has no trail at all. A registered image with zero evidence
  is admitted in enforce mode.
- **Unpinned images pass enforce mode.** `Reviewer.Evaluate`
  (`pkg/admission/admission.go:139-143`) only warns on an image reference
  without `@sha256:` and moves on, even with `FIDES_ADMISSION_MODE=enforce`.
  Any `repo:tag` image, which Fides cannot verify, is admitted.

So enforce mode today means "nothing known to be bad", not "proven good".

Both fixes change verdicts. A cluster that runs enforce mode today would
start rejecting Pods on upgrade, so the change needs a staged rollout.

## Proposed outcome

- **O1.** With enforce mode and the new strict checks enforced, a
  registered image whose trail has no attestations, or that has no trail,
  is denied; a registered image with at least one attestation, all
  passing, is admitted.
- **O2.** With enforce mode and the new strict checks enforced, a Pod
  that references any image without a `@sha256:` digest is denied.
- **O3.** Upgrading changes no verdict: with the new setting unset, every
  Pod that was admitted before is still admitted, and audit mode never
  denies whatever the setting says.
- **O4.** Each would-be denial (a check that fails but does not deny
  because of the mode or the setting) writes one log line naming the
  check, the namespace and the image, and increments a `/metrics`
  counter per check; the docs give the query that counts them per
  namespace.
- **O5.** `docs/UPGRADING.md` has a top section for this change, the
  admission webhook is documented in `docs/features.md` and
  `web/features.md`, and the reference manifest names the new setting.
- **O6.** After the deploy, an operator can read would-be denials per
  namespace from a running Fides server before switching enforcement on.

## Affected users and systems

- `pkg/admission` (reviewer and DB checker) and the webhook handler in
  `pkg/api/server.go`.
- `pkg/telemetry` (`/metrics`).
- Operators running the webhook (`kubernetes/admission-webhook.example.yaml`),
  in audit or enforce mode, and the namespaces they opt in.
- EKS `sarc-aws`, namespace `fides`, only through the normal CI deploy.

## Constraints

- Upgrading must not start denying anything: the new checks default to
  report-only.
- Audit mode keeps its contract: it never denies.
- The existing checks (shadow, non-compliant, check error, missing tenant)
  keep their current behaviour in both modes.
- No schema migration; no change to the AdmissionReview wire format.
- `/metrics` must not gain unbounded labels (the webhook can be
  unauthenticated while `FIDES_ADMISSION_TOKEN` is unset).
- Do not depend on PR #598 (#570, artifact trail binding); base on
  `origin/main`.

## Open questions

None. The owner pre-approved the design (lead's decisions D1-D5).
