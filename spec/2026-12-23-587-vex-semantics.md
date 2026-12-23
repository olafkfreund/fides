---
status: approved
issue: 587
intent: intent/2026-12-23-587-vex-semantics.md
---

# Spec: Correct VEX semantics and OpenVEX import

## Design

A migration adds `subcomponent` and `source` to `vex_statements` and moves
purl products into `subcomponent`. One new file, `pkg/api/vex.go`, holds the
suppression predicates that every reader uses, the switch, and the OpenVEX
import handler. There is no view, no cache and no new dependency.

### Decisions

- **D1, migration.** `0042_vex_subcomponent.sql`: add
  `subcomponent VARCHAR(512) NOT NULL DEFAULT ''` and
  `source VARCHAR(20) NOT NULL DEFAULT 'api'`; move `product LIKE 'pkg:%'`
  into `subcomponent` with forced RLS lifted for the statement; add
  `idx_vex_latest`.
- **D2, winner rule.** Of all statements that apply to a finding, one wins:
  order by product set, then subcomponent set, then `created_at` (newest),
  then non-suppressing status first, then `id`. The finding is suppressed when
  the winner is `not_affected` or `fixed`. This is the issue's "latest per
  key, most specific wins" without a `DISTINCT ON` pass. The status
  tie-break is added so that equal timestamps show the finding.
- **D3, applicability.** Same org; `cve_id` is the finding's id or one of its
  aliases; `product` is `''` or the artifact digest; `subcomponent` is `''`,
  or matches the finding's purl, or, for a finding without a purl, matches a
  purl in the artifact's SBOM.
- **D4, purl match.** A statement subcomponent matches a purl when it equals
  the purl, the purl without qualifiers and subpath, or that without
  `@version`. The same rule applies to finding purls and SBOM purls.
- **D5, legacy rows.** `impact` and the CRA report read
  `artifact_vulnerabilities`, which has no package. Such a row is suppressed
  by the legacy rule (D2, D3, id `av.cve_id`, no aliases) **and** only if no
  open finding with a purl, for the same artifact and id or alias, is left
  unsuppressed. So a statement on `lodash` no longer hides an image where
  `minimist` carries the same CVE. This goes beyond the issue text and can
  only show more.
- **D6, switch.** `FIDES_VEX_V2_ENABLED`, default off (`"true"` turns it on).
  Off: today's rules, rewritten only to read `subcomponent`, and `impact` and
  the CRA report add `vex_v2_preview: {would_hide, would_show}`. On: D2-D5,
  and no preview field. Writes (`subcomponent`, import) do not depend on it.
- **D7, `POST /api/v1/vex`.** New optional `subcomponent` (at most 512
  bytes). A purl in `product` moves to `subcomponent` with a warning. A purl
  in `product` together with a `subcomponent` is 400, as is a `cve` over 64
  bytes.
- **D8, OpenVEX product.** `@id`, else `identifiers.purl`. With
  `@sha256:<64 hex>` (or `%3A`), `product` is the lower-cased hex. Without a digest the
  statement is skipped and the response warns (lead decision on 2026-12-23,
  safer than the issue's org-wide rule: one vendor statement never widens to
  every artifact of the tenant).
- **D9, import refuses, never widens.** 400 and no rows for: no statements,
  an empty or over-long vulnerability name, an unknown status, a statement
  with no products, a product or subcomponent with no identifier, an
  over-long subcomponent, or more than 10000 rows.
- **D10, import time.** `created_at` is the statement timestamp, else the
  document timestamp, else now. A future time is replaced by now, with a
  warning, so a document cannot outrank all later statements.
- **D11, scope of readers.** `impact`, the CRA report and CRA case impact
  links use the switch. `vexSuppressesFinding` (alias `vf`) is exported to the
  package for #585 and #588. No `// #587:` marker exists on this branch.

### Worked examples (switch on)

The image `A` has `lodash` and `minimist`, both with `CVE-X`. Times rise down
each cell.

| Statements on `CVE-X` | lodash | minimist |
| --------------------- | ------ | -------- |
| org `not_affected`, then org `affected` | shown | shown |
| org `affected`, then org `fixed` | hidden | hidden |
| org, `lodash`, `not_affected` | hidden | shown |
| org `not_affected`; product `A` `affected` | shown | shown |
| product `A` `affected`; later org `not_affected` | shown | shown |
| org `not_affected`; org, `lodash`, `affected` | shown | hidden |
| product `A`, `lodash`, `not_affected`; product `A` `affected` | hidden | shown |
| product `B` `not_affected` | shown | shown |

For the legacy row (`A`, `CVE-X`) the image is listed when either column says
"shown". A finding `GHSA-Y` with alias `CVE-X` behaves like the column for its
package.

## Alternatives rejected

- A view or materialized table of effective statements: one correlated
  `ORDER BY ... LIMIT 1` over an indexed table is enough.
- Changing `impact` and the CRA report to read `vulnerability_findings`: that
  changes their source of truth and belongs to the exposure issues.
- Matching the legacy rows through aliases: it could hide more.
- Keeping purls in `product` and normalising on read: the issue asks for the
  move, and every reader would carry both shapes for ever.
- An OpenVEX library: the importer needs six fields; `encoding/json` does it.
- A per-tenant switch: the repo's switches for this kind of change are env
  variables.

## Risks

- **Old binary after the migration.** A moved row has `product = ''`, which
  the old code reads as org-wide. This lasts for the rolling update, and for
  as long as a rollback runs without the restore SQL in the plan.
- **Old pods writing a purl product** during the rollout leave it in
  `product`; the new code does not match it, so the finding shows.
- **D8** skips product statements without a digest, so a vendor document
  keyed only on purls imports fewer rows than it lists; the warnings name
  each skipped product.
- **Legacy rows without findings** keep the #310 behaviour: one package
  statement hides the image.
- **Cost.** The predicates are correlated subqueries, one or two per candidate
  row, served by `idx_vex_latest` and `idx_vuln_findings_org_artifact`.
- **Re-import** adds duplicate rows. The result does not change, unless the
  document has no timestamp: then it counts as new.

## Verification

- Integration tests for each row of the table, for aliases, legacy rows, the
  switch off and on, the data move under forced RLS, and the import's accept
  and refuse cases. Each new test has a red run.
- `impact` and the CRA report agree on the same data.
- Full gates of #580.
