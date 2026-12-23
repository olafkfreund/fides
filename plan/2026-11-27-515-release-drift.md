---
status: approved
issue: 515
spec: spec/2026-11-27-515-release-drift.md
---

# Plan: Publish the unreleased CLI fixes

## Approved design

Propose patch release v0.8.4 from a7f0738a98c185cecd42c647045c8beade1643ac. Confirm that SHA and version at release approval and verify the tag is still unused. Use the existing tag-triggered `.github/workflows/release.yml`; keep the version in its existing tag-based build metadata. Review the change list against v0.8.3 and use the repository's pre-release checks. Require an explicit release-owner decision before publishing.

### Alternatives rejected

Changing the installer or release workflow would leave the existing binary gap open and is unnecessary for producing the patch.

## Steps

Line references are from the reviewed base. Refresh them after dependent changes land.

1. **.github/workflows/release.yml:3–12, 43–77** — Confirm upstream candidate `a7f0738a98c185cecd42c647045c8beade1643ac`, patch scope and unused `v0.8.4` tag. Check the exact candidate's required build, test, vet, gosec and PostgreSQL results. Review the four target archives, binary version injection and checksums configured in the workflow. Obtain the release owner's explicit approval of that tag and SHA. Check outside local Git history as well because tag availability may change.
2. **.github/actions/setup-fides/action.yml:54–55 and .github/workflows/release-drift.yml:91–126, 197–209** — After that authorization, use the existing tag workflow. Observe the resulting release, verify its platform archives and sidecars, and exercise latest and exact-version installer resolution. Check drift against the published tag and account for any intervening main commits.

## Current release preflight

The latest full wave candidate is
`8b1b102362533d353df8ebda30548cce48b58b64`. Its tree matches tested audit
pack revision `a1b7b6e2295c0036352b708686b3a7c91778ed89`. The Linux and
macOS archives for both amd64 and arm64 passed the local v0.8.4 build and
checksum preflight. The Linux amd64 binary reports v0.8.4 and includes
`verify-pack`.

Release approval remains tied to an exact version and commit. The candidate's
main checks run in [GitHub Actions](https://github.com/olafkfreund/fides/actions/runs/46079653302).

## Risks

A pushed tag triggers publication, and a failed matrix build can leave a tag without a release. Inspect the workflow before any recovery and avoid silently moving a published tag.

## Tests

Check workflow results for the exact candidate. Inspect the published manifest and verify checksums and executable version using the existing installation path. Confirm the release is visible as latest.

Preflight the existing build matrix's linux/darwin and amd64/arm64 artifacts before tagging.

For code changes, run `go build ./...`, `go vet ./...`, `go test ./...` and `gosec -severity medium -confidence high ./...`. With the repository CI PostgreSQL 15 fixture and `FIDES_TEST_DB_DSN` set, run `go test -p 1 ./pkg/db/ ./pkg/api/ ./pkg/events/ ./pkg/servicenow/ -run "Integration|EndToEnd" -v`. Confirm relevant cases ran and record the result.

Verify Go build, vet, tests, gosec and the PostgreSQL CI job for the exact SHA. After authorized publication, confirm the release job, four archives and their four checksums, and the installer at `.github/actions/setup-fides/action.yml` resolving and reporting v0.8.4. Confirm the existing drift workflow continues to report only any real remaining drift if main has advanced.

## Rollback

Use the prior explicit installer version while a failed release is corrected. Preserve immutable published tag history and use a new patch release for a published defect. Before retrying a failed publication, inspect whether the tag or artifacts already exist.
