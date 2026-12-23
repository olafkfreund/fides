---
status: approved
issue: 592
---

# Intent: Exposure ledger trail (vuln-exposure)

## Problem

The exposure job (#585) keeps the current state in `exposure_state` and sends
events. State rows are updated in place and events are consumed. Neither is
evidence: a tenant cannot show an auditor or a CRA regulator when it learned
of a vulnerability in running software, how long it ran and what ended it.

## Outcome

- Every exposure transition (opened, KEV-listed, closed) is a server-written,
  hash-chained attestation of the reserved type `vuln-exposure`, committed in
  the same transaction as the state change.
- The records sit on a dedicated per-organisation exposure trail, never on a
  build trail, and export through the existing signed audit pack.
- The export keeps working however long the ledger grows.

## Affected

- Tenants that turned on `FIDES_EXPOSURE_MATCH_ENABLED` (#585): a new flow
  `fides-exposure` with its trails appears.
- Auditors, who verify the pack offline with `fides verify-pack`.
- Writer keys: they cannot post the type, or any record onto the ledger trail.
- Compliance percentages, which must not move because of these records.

## Constraints

- Follows the design rules in issue #592 (part of #580): transitions only, a
  dedicated trail, `is_compliant = true`, clients can never write the type.
- Depends on #569 (merged) and #585 (approved, being implemented).
- No tenant package name or purl leaves the server for this feature.
- No new switch: records exist only while the #585 job runs, default off.

## Open questions

None blocking. Follow-up for the owner: anchoring the ledger trail to a
timestamp authority automatically. Today an operator anchors it with
`POST /api/v1/trails/{id}/anchor`.
