---
status: approved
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

   Verify, for each Dockerfile (server first, then reporter), on the same
   builder with unchanged source: run
   `docker buildx build --progress=plain -f <file> --build-arg APK_REFRESH=<v> .`
   three times with fresh values `A`, `A`, `B` (use values unique to this
   session, e.g. `566-<epoch>-1`, `566-<epoch>-1`, `566-<epoch>-2`).
   - The second build shows the `apk upgrade` step `CACHED`.
   - The third re-runs it.
   - In the third build, the earlier-stage steps (the server's portal
     `npm ci`/`npm run build` and Go `go build`; the reporter's `go build`)
     stay `CACHED`.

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
   - passes Trivy on the pushed digest for both images.
2. Re-run that workflow once. `apk upgrade` executes again for both images,
   and Trivy passes. Earlier-stage cache hits are not required here: both
   matrix images share the default GHA cache scope and can evict each
   other's entries. The local step-1 check is the proof that earlier stages
   stay cached.
3. No deploy action is needed. The sarc-aws deploy builds from scratch and
   is unaffected.

## Tests

```bash
e=$(date +%s)
for f in Dockerfile.server Dockerfile.reporter; do
  docker buildx build --progress=plain -f $f --build-arg APK_REFRESH=566-$e-1 .  # apk upgrade runs
  docker buildx build --progress=plain -f $f --build-arg APK_REFRESH=566-$e-1 .  # apk upgrade CACHED
  docker buildx build --progress=plain -f $f --build-arg APK_REFRESH=566-$e-2 .  # apk upgrade runs; npm/go build CACHED
done
docker build -f Dockerfile.server .                                               # builds with the arg unset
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

- 1: Dockerfile.server
- 1: Dockerfile.reporter
- 1: `docker buildx build --progress=plain -f Dockerfile.server --build-arg APK_REFRESH=566-1796404783-1 -t t566 .` (build 1) → exit 0; `[stage-2 2/7] RUN apk upgrade`, `[portal 4/7] RUN npm ci`, `[portal 6/7]`/`[portal 7/7] RUN npm run build` and `[builder 11-13/13] RUN … go build` all ran
- 1: `docker buildx build --progress=plain -f Dockerfile.server --build-arg APK_REFRESH=566-1796404783-1 -t t566 .` (build 2, same value) → exit 0; `[stage-2 2/7] RUN apk upgrade` `CACHED`, and every npm and go build step `CACHED`
- 1: `docker buildx build --progress=plain -f Dockerfile.server --build-arg APK_REFRESH=566-1796404783-2 -t t566 .` (build 3, new value) → exit 0; `[stage-2 2/7] RUN apk upgrade` ran; `[portal 4/7]`, `[portal 6/7]`, `[portal 7/7]` and `[builder 11/13]`, `[builder 12/13]`, `[builder 13/13]` `CACHED`
- 1: `docker buildx build --progress=plain -f Dockerfile.reporter --build-arg APK_REFRESH=566-1796404783-1 -t t566 .` (build 1) → exit 0; `[stage-1 2/3] RUN apk upgrade` and `[builder 5/5] RUN … go build` ran
- 1: `docker buildx build --progress=plain -f Dockerfile.reporter --build-arg APK_REFRESH=566-1796404783-1 -t t566 .` (build 2, same value) → exit 0; `[stage-1 2/3] RUN apk upgrade` `CACHED`, `[builder 5/5]` `CACHED`
- 1: `docker buildx build --progress=plain -f Dockerfile.reporter --build-arg APK_REFRESH=566-1796404783-2 -t t566 .` (build 3, new value) → exit 0; `[stage-1 2/3] RUN apk upgrade` ran, `[builder 5/5] RUN … go build` `CACHED`
- 1: `docker build -q -f Dockerfile.server -t t566 .` (arg unset) → exit 0
- 2: .github/workflows/publish-ghcr.yml
- 2 red: `gh run view 47375631323 --attempt 1` (Publish images to GHCR, c63b66d) → failure: `apk upgrade` layer `CACHED`, Trivy found 7 fixable HIGH (busybox 1.37.0-r30, libcrypto3/libssl3 3.5.9-r1)
- 2: `actionlint .github/workflows/publish-ghcr.yml` → no output, exit 0
- 2: `python3 -I -c 'yaml.safe_load(...)'` (nix pyyaml) → build-args parses to `FIDES_VERSION=${{ github.sha }}\nAPK_REFRESH=${{ github.run_id }}-${{ github.run_attempt }}\n`

## Review triage

- codex r1: 2 findings
- codex r1 F1 [blocker] plan omits the spec's three-build cache check on Dockerfile.server (only reporter tested) => fixed (step 1 verify and Tests now run the A/A/B sequence on both Dockerfiles, server first)
- codex r1 F2 post-merge step 2 required CI earlier-stage cache hits that the shared default GHA cache scope cannot guarantee => fixed (post-merge now requires apk upgrade to execute and Trivy to pass on both attempts; earlier-stage reuse is proven locally)
- codex-diff r1: 1 finding
- codex-diff r1 F1 step 1 evidence wrote the three builds as one brace-expanded command (`{1,1,2}`), which bash expands into one invocation, so the A/A/B sequence was not shown => fixed (Evidence lists each of the six builds as its own command with its per-build result)
