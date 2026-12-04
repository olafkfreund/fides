---
status: draft
issue: 566
spec: spec/2026-12-04-566-apk-upgrade-cache.md
tiers:
  1: "light — two Dockerfiles, two added lines each, checked by a local cache build"
  2: "heavy — changes how the shipped GHCR images are built (deployment path), though only one line"
reviewers:
  - codex   # plan reviewer under the agent-team policy (step 2 is heavy); Claude manages and implements
  - codex-diff   # diff reviewer: a provider other than the implementer (Claude)
files:
  - Dockerfile.server
  - Dockerfile.reporter
  - .github/workflows/publish-ghcr.yml
  - plan/2026-12-04-566-apk-upgrade-cache.md
dependencies: []
---

# Plan: Take Alpine security fixes on every image publish

Approved decisions from the spec:

- Declare `ARG APK_REFRESH` in the runtime stage of `Dockerfile.server` and
  `Dockerfile.reporter`, directly before `RUN apk upgrade …`. BuildKit puts a
  declared arg in the cache key of every later `RUN` in that stage. A new
  value re-runs `apk upgrade`; earlier stages (portal, Go builder) stay
  cached.
- `publish-ghcr.yml` passes
  `APK_REFRESH=${{ github.run_id }}-${{ github.run_attempt }}`, so each run
  and each re-run refreshes the packages.
- The arg is not set by anything else: local builds and the ECR build in
  `go-build.yml` (a fresh runner with no layer cache) are unchanged.
  `Dockerfile.aws-reporter` is unchanged.
- The refresh runs on every build, not once a day.
- The Trivy gate is unchanged.

All steps are sequential and small, so the manager does them; there is no
`coders:` entry.

## Steps

1. Add `ARG APK_REFRESH` before the `apk upgrade` line in both
   Dockerfiles.
   - `Dockerfile.server:83`: insert two lines immediately above
     `RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata`:

     ```dockerfile
     # Set per publish by publish-ghcr.yml so the gha layer cache cannot pin stale packages (#566).
     ARG APK_REFRESH
     ```

   - `Dockerfile.reporter:25`: the same two lines immediately above
     `RUN apk upgrade --no-cache && apk add --no-cache ca-certificates`.

   Verify: build `Dockerfile.reporter` (the smaller one) three times with
   `docker buildx build --progress=plain --build-arg APK_REFRESH=<v>`,
   using `v` = `a`, `a`, `b`. The second build shows the `apk upgrade` step
   `CACHED`. The third re-runs it, and the builder stage's `go build`
   stays `CACHED`.

   Then run `docker build -f Dockerfile.server .` once with no arg, to show
   that an unset arg still builds.

   Deps: none.
   Traps:
   - Put the `ARG` after `FROM alpine:3.23`, never before the first
     `FROM`. An arg declared before `FROM` is not in scope for the stage
     and would not bust the cache.
   - Do not touch the existing comment block. It explains `apk upgrade`
     and is referenced by #399.

2. In `.github/workflows/publish-ghcr.yml:132-133`, extend `build-args`
   with a second line under `FIDES_VERSION=${{ github.sha }}`, at the same
   indentation:

   ```text
   APK_REFRESH=${{ github.run_id }}-${{ github.run_attempt }}
   ```

   Add one line to the comment above `build-args`: APK_REFRESH forces the
   runtime stage's `apk upgrade` to run on every publish (#566).

   Verify:
   - `actionlint .github/workflows/publish-ghcr.yml` → no output;
   - a YAML parse of the file (`python3 -I -c 'import yaml…'` through the
     nix-shell pyyaml) → OK;
   - `git diff` shows only these lines changed in the workflow.

   Deps: 1, because without the `ARG` the build arg has no effect. BuildKit
   warns about an unused arg; it does not fail.
   Traps:
   - `build-args` is a newline-separated block scalar (`|`). Keep the same
     indentation, or the arg is silently dropped.
   - Do not change `cache-from`/`cache-to`, the Trivy step or the signing
     step.

## Post-merge

1. On main, the `Publish images to GHCR` run for the merge commit:
   - shows `RUN apk upgrade` executing (not `CACHED`) for both images;
   - passes Trivy.
2. Re-run that workflow once. `apk upgrade` executes again, and the
   portal/builder steps are `CACHED`, which shows the cache is still in use.
3. No deploy action is needed. The sarc-aws deploy builds from scratch and
   is unaffected.

## Tests

```bash
docker buildx build --progress=plain -f Dockerfile.reporter --build-arg APK_REFRESH=a .   # apk upgrade runs (or cached from a prior a)
docker buildx build --progress=plain -f Dockerfile.reporter --build-arg APK_REFRESH=a .   # apk upgrade CACHED
docker buildx build --progress=plain -f Dockerfile.reporter --build-arg APK_REFRESH=b .   # apk upgrade runs; go build CACHED
docker build -f Dockerfile.server .                                                        # builds with the arg unset
actionlint .github/workflows/publish-ghcr.yml                                              # no output
```

No Go code changes, so the Go gates (build, vet, test, gosec) are not
affected. CI runs them on the PR anyway.

## Rollback

Revert the PR. The images go back to fully cached builds. If a stale layer
blocks publishing again before a fix lands, delete the `buildkit*` entries
in the Actions cache and re-run, as done on 2026-12-04.

## Deviations

None yet.

## Evidence

None yet.

## Review triage

None yet.
