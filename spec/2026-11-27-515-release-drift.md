---
status: approved
issue: 515
intent: intent/2026-11-27-515-release-drift.md
---

# Spec: Publish the unreleased CLI fixes

## Design

Propose patch release v0.8.4 from a7f0738a98c185cecd42c647045c8beade1643ac. Confirm that SHA and version at release approval and verify the tag is still unused. Use the existing tag-triggered `.github/workflows/release.yml`; keep the version in its existing tag-based build metadata. Review the change list against v0.8.3 and use the repository's pre-release checks. Require an explicit release-owner decision before publishing.

## Alternatives rejected

Changing the installer or release workflow would leave the existing binary gap open and is unnecessary for producing the patch.

## Risks

A pushed tag triggers publication, and a failed matrix build can leave a tag without a release. Inspect the workflow before any recovery and avoid silently moving a published tag.

## Verification

Verify Go build, vet, tests, gosec and the PostgreSQL CI job for the exact SHA. After authorized publication, confirm the release job, four archives and their four checksums, and the installer at `.github/actions/setup-fides/action.yml` resolving and reporting v0.8.4. Confirm the existing drift workflow continues to report only any real remaining drift if main has advanced.
