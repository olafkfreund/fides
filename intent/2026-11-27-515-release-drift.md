---
status: approved
issue: 515
author: olafkfreund
---

# Intent: Publish the unreleased CLI fixes

## Problem

GitHub still serves v0.8.3 as the latest release. The patch that rejects incomplete Kubernetes pod lists and its supporting changes are on main. The release-drift workflow tracks the gap.

## Proposed outcome

After the release owner approves a tag and commit, GitHub Releases and setup-fides resolve a published release containing the fixes. The release workflow publishes its expected archives and checksums, and the drift workflow recognizes the release.

## Affected users and systems

CLI users, setup-fides, and the GitHub release and release-drift workflows.

## Constraints

Use the existing tag-triggered release workflow. Confirm the candidate and required checks before creating or pushing a release tag.

## Open questions

Which version and commit should be released?
