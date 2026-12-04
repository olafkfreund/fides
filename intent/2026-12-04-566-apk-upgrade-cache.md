---
status: approved
issue: 566
author: olafkfreund
---

# Intent: Take Alpine security fixes on every image publish

## Problem

`Dockerfile.server` and `Dockerfile.reporter` run `apk upgrade --no-cache` in
the runtime stage, so the image picks up Alpine package fixes published after
the `alpine:3.23` tag was last rebuilt. The publish workflow
(`.github/workflows/publish-ghcr.yml`) builds with `cache-from: type=gha`.
While the base digest and the `RUN` line are unchanged, BuildKit reuses the
cached `apk upgrade` layer, so the upgrade does not run again. A fix published
after the cache entry was written never reaches the image.

On 2026-12-04 this blocked publishing for both main merges (`0e27962`,
`c63b66d`):

- The Trivy gate found 7 fixable HIGH CVEs: busybox `1.37.0-r30` (fixed in
  `r31`), and libcrypto3/libssl3 `3.5.9-r1` (fixed in `3.5.10-r0`).
- Both fixes were already in the v3.23 repository.
- The build log shows the layer as `CACHED`.
- The block was cleared by deleting the buildkit cache by hand.

## Proposed outcome

- Every publish gets the Alpine packages current at build time, and the gate
  only fails on CVEs that Alpine itself has not fixed yet.
- The portal and Go builder stages keep their cache, so publishing stays
  about as fast as now.
- No one has to clear the Actions cache by hand.

## Affected users and systems

- `.github/workflows/publish-ghcr.yml`: the `fides-server` and
  `fides-k8s-reporter` images on GHCR.
- `Dockerfile.server`, `Dockerfile.reporter`.
- Deploys that take the GHCR image: factory-gitops / p510 k3d, via the
  workflow's bump step.

`Dockerfile.aws-reporter` is not built by this workflow; it is out of scope
unless the spec finds it has the same issue elsewhere.

## Constraints

- Keep the Trivy gate as it is (fixable HIGH/CRITICAL, exit code 1). Do not
  weaken it to make builds pass.
- Keep the version build arg and digest-pinned scanning as they are.
- No deploy to sarc-aws or p510 without the owner's OK; this change only
  affects how images are built.

## Open questions

- Should the `apk upgrade` layer refresh every build (always current, a few
  seconds slower) or once a day (cache-friendly, up to a day stale)? I lean
  every build.
- Does the ECR build path in the deploy workflow have the same cached-layer
  issue? The spec should check it and include it if so.
