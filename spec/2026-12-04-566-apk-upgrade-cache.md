---
status: approved
issue: 566
intent: intent/2026-12-04-566-apk-upgrade-cache.md
---

# Spec: Take Alpine security fixes on every image publish

## Design

Re-run the runtime stage's `apk upgrade` on every publish, and leave the
portal and Go builder stages cached.

1. In `Dockerfile.server` and `Dockerfile.reporter`, add `ARG APK_REFRESH`
   on the line before `RUN apk upgrade --no-cache && apk add …`. That line
   is in the runtime stage (`FROM alpine:3.23`).
   - BuildKit includes a declared build arg in the cache key of every later
     `RUN` in the same stage, even when the command does not use it. A new
     value therefore re-runs `apk upgrade`.
   - Earlier stages and earlier layers keep their cache.
   - The `COPY --from=builder` layers after it are rebuilt too, but they
     are copies, not builds.
   - Keep the existing comment and add one line on why the arg exists.
2. In `.github/workflows/publish-ghcr.yml`, add
   `APK_REFRESH=${{ github.run_id }}-${{ github.run_attempt }}` to
   `build-args`, next to `FIDES_VERSION`.
   - The value is unique for every run and every re-run, so a re-run after
     Alpine publishes a fix also picks it up.
   - The arg is not set anywhere else, so local builds and the ECR build
     behave as today.
3. Leave the ECR deploy build (`.github/workflows/go-build.yml`) unchanged.
   - It is a plain `docker build` on a fresh `ubuntu-latest` runner with no
     layer cache, so `apk upgrade` already runs each time.
   - The `c63b66d` deploy log shows `busybox-1.37.0-r31` installed.

Decisions the owner left open when approving the intent, taken at my
recommendation (change them here at review):

- **Refresh frequency:** every build, not daily. It costs a few seconds per
  image, and a daily key could still ship a fix that is up to a day stale.
- **ECR path:** checked and not affected, as above. It stays out of scope.

`Dockerfile.aws-reporter` is not built by any workflow that uses a layer
cache, so it is unchanged.

## Alternatives rejected

- **`no-cache: true` on the build step:** this rebuilds the portal
  (`npm ci` and `next build`) and the Go binaries on every publish, which
  takes several minutes, to refresh one layer.
- **A scheduled job that clears the Actions cache:** a fix published after
  the clear still waits for the next clear. It also needs a token with cache
  write access.
- **A daily cache key (`date +%F`):** cheaper on rebuilds, but up to a day
  stale, and a re-run on the same day would still fail.
- **Pinning `alpine:3.23` by digest and bumping it with Renovate or
  Dependabot:** this depends on the upstream tag rebuild cadence, which is
  exactly what `apk upgrade` exists to avoid.
- **Weakening the Trivy gate (dropping `--exit-code 1` or raising the
  severity):** not allowed by the intent.

## Risks

- **Every publish downloads the Alpine index** (`apk upgrade` against
  `dl-cdn.alpinelinux.org`). If the CDN is down, the publish fails where a
  cached build would have passed. That is acceptable: it is the same
  dependency the ECR deploy build already has on every run.
- **The image digest changes on every publish,** even for the same commit,
  because the upgrade layer is rebuilt. Images are already tagged and
  scanned by digest per commit SHA, so nothing relies on stable digests
  across re-runs.
- **Hosts:** this changes only how GHCR images are built. There is no
  runtime change on sarc-aws or p510, and the factory-gitops bump step is
  unchanged.

## Verification

- **Local:** build `Dockerfile.server` twice with the same `APK_REFRESH`
  (the second build shows `apk upgrade` as `CACHED`), then with a new value
  (`apk upgrade` runs again and the builder stages stay `CACHED`). The
  prototype run on 2026-12-04 with a minimal two-stage Dockerfile gave
  exactly this.
- **Workflow:** run `actionlint` on `publish-ghcr.yml`, and parse the YAML.
- **After merge:**
  - The `Publish images to GHCR` run on main shows `apk upgrade` executing
    (not `CACHED`) for both images.
  - Trivy passes.
  - A second run (re-run) also shows it executing.
