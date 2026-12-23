---
status: draft
issue: 581
tiers:
  1: "standard — new fixtures and a golden guard test; green on the unchanged parsers is its check"
  2: "standard — new pure helpers with table tests"
  3: "standard — local parser logic in one file, guarded by the step 1 golden and the existing tests"
  4: "standard — new parser plus two one-word registrations, unit and fuzz tested"
  5: "light — documentation only, checked by markdownlint and the docs/web parity script"
  6: "light — gates only, no edits"
reviewers:
  - codex        # plan review (agent-team on)
  - codex-diff   # diff review (agent-team on)
files:
  - plan/2026-12-23-581-structured-findings.md
  - pkg/evidence/evidence.go
  - pkg/evidence/evidence_test.go
  - pkg/evidence/fuzz_test.go
  - pkg/evidence/testdata/trivy.json
  - pkg/evidence/testdata/snyk.json
  - pkg/evidence/testdata/sarif.json
  - pkg/evidence/testdata/grype.json
  - pkg/api/impact.go
  - .github/workflows/go-build.yml
  - docs/scanner-integration.md
  - docs/cli-reference.md
  - web/cli-reference.md
dependencies: []
---

# Plan: Structured findings in scanner parsers, plus Grype

## Why

The scanner parsers in `pkg/evidence/evidence.go` keep only a verdict, a
count per severity and a `findings[]` list of strings for critical and high
issues. The package name, the installed and fixed versions, the CVSS score,
the aliases (CVE/GHSA) and every medium and low finding are thrown away
before the payload is stored. The Exposure roadmap (#580, Stage 1) needs
that data: #582 indexes it per artifact. Grype, a common scanner, is only
accepted today through SARIF, which loses the package data.

## Proposed outcome

- **O1.** A Trivy, Snyk, SARIF or Grype report recorded with
  `fides attest <format>` carries a `vulnerabilities[]` payload key with
  every finding at every severity, each with `id`, `aliases`, `package`,
  `purl`, `installed`, `fixed`, `severity`, `cvss` and `rule` where the
  scanner gives them.
- **O2.** The `format`, `compliant`, `summary` and `findings` keys of the
  existing parsers are byte-identical to what `origin/main` produces for
  the same report, so no jq gate, `persistVulnerabilities` or `fides vuln
  diff` moves.
- **O3.** `fides attest grype --file report.json` (from `grype -o json`)
  is accepted, records type `grype` with Trivy-shaped `summary`,
  `findings` and `compliant`, and its CVEs reach the impact index on
  ingest and on `fides impact --backfill`.
- **O4.** `FuzzParseGrype` runs clean and runs in CI with the other
  parser fuzz targets.
- **O5.** The scanner and CLI docs show the Grype JSON path and the new
  `vulnerabilities[]` key.

## Design

Decisions D1–D4 are owner-approved (Exposure roadmap Stage 1); D5–D12
are the planner's, each the smallest safe option.

- **D1:** `evidence.Result` (`pkg/evidence/evidence.go:19-25`) gains
  `Vulnerabilities []Vulnerability` with JSON key `vulnerabilities` and
  `omitempty`, added last. `findings[]`, `summary` and `compliant` stay
  byte-identical, proven by a golden test on new fixtures written against
  the unchanged parsers (step 1) plus the untouched existing tests.
- **D2:** fields `id`, `aliases`, `package`, `purl`, `installed`, `fixed`,
  `severity`, `cvss`, `rule` (struct below). Parsers keep **all**
  severities in the new key:
  - Trivy: one entry per item; CVSS = max `V3Score` over the `CVSS` map;
    no aliases.
  - Snyk: `ID` = Snyk `id`; `Aliases` = `identifiers.CVE` ∪
    `identifiers.GHSA`; `Fixed` = `fixedIn` joined with `,`; no PURL.
  - SARIF: one entry per result; `Rule` = `ruleId`; `ID` = first
    `CVE-\d{4}-\d{4,}` in `ruleId` then `message.text`, else `ruleId`;
    severity from the rule's `properties["security-severity"]` via
    `severityFromScore` when it parses as a float, else
    `NormalizeSeverity(level)` with empty level = `warning`; `CVSS` = the
    parsed score. No package or PURL: these are code findings.
  - Grype (new `ParseGrype`): `ID` = `vulnerability.id`; `Aliases` =
    `relatedVulnerabilities[].id`; `Fixed` = `fix.versions` joined; CVSS =
    max `vulnerability.cvss[].metrics.baseScore`; package, version and
    PURL from `artifact`.
- **D3:** real-shaped fixtures, one per scanner, in a new
  `pkg/evidence/testdata/` (no such directory exists yet; this follows the
  Go `testdata` convention). Each covers: two packages with the same CVE
  (SARIF: two results of one rule), a non-CVE id (GHSA, SNYK-…, a rule id),
  and CRITICAL, MEDIUM and LOW all kept. Invented package names.
- **D4:** no database change; server ingestion of the new key is #582.
- **D5:** `ParseGrype` returns `(Result, error)` like every other parser
  and the `Parse` switch, not `*Result` as the issue sketch wrote.
- **D6:** `grype` is **not** added to `pkg/api/framework_catalogs.go`. A
  control's `required_types` is an all-of list (`c.required_types <@
  p.required_types`, `pkg/api/controls.go:153`), so adding `grype` next to
  `trivy` would make every vulnerability control demand a Grype scan as
  well. `pkg/api/attestation_schema.go` registers no scanner type, so
  there is nothing to mirror there. A Grype-only org gets no control
  credit until scanner equivalence exists; that is out of scope here.
- **D7:** in `pkg/api/impact.go`, `grype` joins `vulnScanTypes` (`:19`,
  the ingest gate used at `pkg/api/ingest_handlers.go:274`) **and** the
  backfill query's `type_name IN ('trivy','snyk','sarif')` (`:252`), so
  O3 holds for backfill too.
- **D8:** `Vulnerabilities` is sorted with a **stable** sort by `ID`, then
  `PURL`, then `Package`, so ties keep report order and payloads are
  deterministic. No dedupe: Snyk repeats an issue per dependency path,
  matching `summary.total`; dedupe on `(id, purl|package)` belongs to
  #582's ingest.
- **D9:** a report with no findings omits the key (`omitempty`), so a
  clean scan's payload is byte-identical to today's.
- **D10:** not a breaking change: an added key, existing keys unchanged.
  No switch, no `docs/UPGRADING.md` entry. Payloads grow by about 200 B
  per finding; the raw report is already uploaded in the same request,
  so this stays well inside the 64 MiB body limit
  (`pkg/api/server.go:363`).
- **D11:** known shortcuts, each with a `shortcut:` code comment:
  - SARIF rules are read from `tool.driver.rules` only (not
    `tool.extensions[].rules`) and matched by `ruleId` only (not
    `ruleIndex`).
  - Grype CVSS comes from `vulnerability.cvss` only.
  - Grype `findings` use `vulnerability.id`, as the issue specifies. A
    GHSA-primary match therefore puts no CVE in `findings`, and
    `persistVulnerabilities` does not index it. #582, which reads
    `aliases`, closes that.
- **D12:** not touched, to avoid other in-flight branches and cosmetic
  churn: `cmd/cli/main.go` help text (#572 edits that file) and the
  `pkg/api/swagger.go:91` backfill summary text.

Struct (`pkg/evidence/evidence.go`, after `Result`):

```go
// Vulnerability is one scanner finding, any severity (#580 #581).
type Vulnerability struct {
    ID        string   `json:"id"`
    Aliases   []string `json:"aliases,omitempty"`   // sorted, deduped, never ID
    Package   string   `json:"package,omitempty"`
    PURL      string   `json:"purl,omitempty"`
    Installed string   `json:"installed,omitempty"`
    Fixed     string   `json:"fixed,omitempty"`     // comma-joined if several
    Severity  string   `json:"severity"`            // NormalizeSeverity output
    CVSS      float64  `json:"cvss,omitempty"`      // highest base score, 0 if none
    Rule      string   `json:"rule,omitempty"`      // SARIF rule id
}
```

Alternatives rejected:

- **Widen `findings[]` to all severities or richer strings:** moves every
  jq gate, `persistVulnerabilities` and `fides vuln diff`.
- **A separate `vulnerability-scan` attestation type:** two attestations
  per scan and a second `type_name` for controls and gates to learn.
- **Parse raw reports on the server:** that is #582's job and needs a
  migration; this issue keeps to the CLI-side parsers.

Risks:

- A parser edit leaks into the legacy keys. Guarded by the step 1 golden
  test and the untouched existing tests.
- Larger payloads for big scans (D10).
- A third-party consumer that rejects unknown payload keys. None in this
  repo: `pkg/api/attest_fetch.go:37` embeds `evidence.Result` and leaves
  the new field empty, so `omitempty` drops it.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 every finding of every severity is in `vulnerabilities[]` with its fields | `go test ./pkg/evidence/ -count=1 -v` running the three `…Vulnerabilities` tests and `TestParseGrype` green | pre-merge |
| O2 legacy keys byte-identical to origin/main | `go test ./pkg/evidence/ -run 'TestLegacyFieldsGolden' -count=1` green before and after step 3, and `git diff origin/main -- pkg/evidence/evidence_test.go` shows only added lines | pre-merge |
| O3 `fides attest grype` accepted, indexed on ingest and backfill | `go test ./pkg/evidence/ -run 'TestParseGrype' -count=1` plus `grep -n grype pkg/api/impact.go` showing `:19` and `:252` | pre-merge |
| O4 `FuzzParseGrype` clean and in CI | `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x` and `grep -n FuzzParseGrype .github/workflows/go-build.yml` | pre-merge |
| O5 docs show the Grype JSON path and the new key | `markdownlint-cli2 docs/scanner-integration.md docs/cli-reference.md web/cli-reference.md` 0 issues and `scripts/check-docs-web-parity.sh` exit 0 | pre-merge |

## Steps

1. **Fixtures and golden guard (before any parser edit).** Add
   `pkg/evidence/testdata/{trivy,snyk,sarif,grype}.json` per D3, copying
   the structure of real `trivy image -f json`, `snyk test --json`,
   CodeQL/Semgrep SARIF 2.1.0 and `grype -o json` output (keep the real
   wrapper keys such as `SchemaVersion`, `ArtifactName`, `Target`,
   `runs[].tool.driver.rules`, `descriptor`). In
   `pkg/evidence/evidence_test.go` (append only) add
   `TestLegacyFieldsGolden`: for trivy, snyk and sarif, parse the fixture,
   marshal only `format`, `compliant`, `summary` and `findings` (a local
   struct with the same JSON tags), and compare with a string literal
   holding the expected JSON. Write the literals from the output of the
   **unchanged** parsers.
   → verify by `go test ./pkg/evidence/ -run TestLegacyFieldsGolden -count=1`
   green on unchanged `evidence.go`.
   Deps: none
   Traps:
   - The test must pass on `origin/main`'s `evidence.go`; that is the
     whole proof of O2. Do not touch `evidence.go` in this step.
   - `summary` is `map[string]any`; `encoding/json` sorts map keys, so the
     marshalled form is stable.
   - Use `os.ReadFile("testdata/…")`: tests run with the package directory
     as the working directory.
   - Never edit existing test bodies; append only.
   Skills: none

2. **Types and helpers.** In `pkg/evidence/evidence.go`: add
   `Vulnerabilities []Vulnerability` last in `Result` (`:19-25`), the
   `Vulnerability` struct from Design, and:
   - `NormalizeSeverity(s string) string`: lowercase and trim, then
     `critical`→`CRITICAL`; `high`, `error`→`HIGH`; `medium`, `moderate`,
     `warning`→`MEDIUM`; `low`, `note`, `negligible`→`LOW`; else
     `UNKNOWN`.
   - `severityFromScore(score float64) string`: ≥9.0 `CRITICAL`, ≥7.0
     `HIGH`, ≥4.0 `MEDIUM`, >0 `LOW`, else `UNKNOWN`.
   - `aliasesOf(id string, ids ...string) []string`: drop empty strings
     and `id`, sort, dedupe; nil when empty.
   - `sortVulnerabilities(v []Vulnerability)`: `slices.SortStableFunc` with
     `cmp.Or(strings.Compare(ID), strings.Compare(PURL),
     strings.Compare(Package))` (D8).
   Add table tests `TestNormalizeSeverity` and `TestSeverityFromScore`
   (boundaries 9.0, 8.9, 7.0, 6.9, 4.0, 3.9, 0.1, 0, a negative value) and
   `TestAliasesOf`.
   → verify by `go test ./pkg/evidence/ -run 'Severity|AliasesOf|TestLegacyFieldsGolden' -count=1`
   Deps: 1
   Traps:
   - Add `cmp` to the imports; `slices` is already imported (`:12`).
   - `omitempty` on `Vulnerabilities` is what keeps clean-scan payloads
     unchanged (D9).
   Skills: none

3. **Trivy, Snyk and SARIF emit `vulnerabilities`.** In
   `pkg/evidence/evidence.go`:
   - Trivy: extend the item struct (`:158-161`) with `PkgName`,
     `PkgIdentifier struct{ PURL string }`, `InstalledVersion`,
     `FixedVersion`, `CVSS map[string]struct{ V3Score float64 }` (JSON
     tags as in Trivy). In `ParseTrivy` (`:167-193`) append one entry per
     item inside the existing loop.
   - Snyk: extend the item struct (`:121-125`) with `packageName`,
     `version`, `fixedIn []string`, `identifiers struct{ CVE, GHSA
     []string }` (keys `CVE`, `GHSA`), `cvssScore float64`. In
     `ParseSnyk` (`:130-152`) append one entry per item.
   - SARIF: extend `sarifReport` (`:197-212`) with
     `tool.driver.rules[] {id, properties map[string]any}`. In
     `ParseSARIF` (`:219-256`) build a per-run `ruleID → score` map
     (the property is a string per the GitHub convention; accept a JSON
     number too) and append one entry per result per D2. Reuse a
     package-level `cveRe` (`CVE-\d{4}-\d{4,}`, same pattern as
     `pkg/api/impact.go:16`).
   - Call `sortVulnerabilities` before each `return`.
   - Add `TestParseTrivyVulnerabilities`, `TestParseSnykVulnerabilities`,
     `TestParseSARIFVulnerabilities` on the fixtures: every severity
     present, the expected `Package`, `PURL`, `Installed`, `Fixed`,
     `CVSS`, `Aliases`; Snyk ID stays `SNYK-…` with the CVE in `Aliases`;
     SARIF `security-severity` "9.8" → CRITICAL, `note` without the
     property → LOW, a CVE in the message → `ID` is the CVE and `Rule` the
     rule id; two same-CVE packages give two entries in sorted order.
   → verify by `go test ./pkg/evidence/ -count=1` (golden, existing and new
   tests green) and `git diff origin/main -- pkg/evidence/evidence_test.go | grep '^-[^-]'`
   printing nothing.
   Deps: 2
   Traps:
   - Do not touch the existing counts, `findings` or `compliant` lines.
     Only append inside the loops.
   - SARIF `level` handling for the legacy counts stays as is. The new
     severity uses its own copy of the level with the same `""`→`warning`
     default.
   - `shortcut:` comments per D11 at the SARIF rule lookup.
   Skills: none

4. **Grype parser and registrations.** In `pkg/evidence/evidence.go`:
   add `grypeReport` and `ParseGrype(data []byte) (Result, error)` with
   `Format: "grype"`, `vulnerabilities` per D2, and `summary`, `findings`
   (`"SEV: ID"`, critical and high only, sorted) and `compliant` exactly
   as `ParseTrivy` computes them. Add `"grype"` to `SupportedFormats`
   (`:28`) and a `case "grype"` to `Parse` (`:31-48`). In
   `pkg/api/impact.go` add `"grype": true` to `vulnScanTypes` (`:19`) and
   `'grype'` to the backfill `IN` list (`:252`). In
   `pkg/evidence/fuzz_test.go` add `FuzzParseGrype` after `FuzzParseTrivy`
   (`:44-53`) with the same seed shapes. In `.github/workflows/go-build.yml`
   add `fuzz ./pkg/evidence FuzzParseGrype` after `FuzzParseTrivy`
   (`:56`). Tests: `TestParseGrype` compares the whole `Result` from
   `grype.json` with an expected value (`reflect.DeepEqual`), and
   `Parse("grype", …)` dispatches.
   → verify by `go test ./pkg/evidence/ -count=1`,
   `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x`
   and `go build ./... && go vet ./pkg/api/ ./pkg/evidence/`
   Deps: 3
   Traps:
   - `cmd/cli/attest.go` needs no edit: `isEvidenceFormat` reads
     `SupportedFormats` (`:131`), and `evidenceTypeName` maps `grype` 1:1
     (`:139-144`).
   - Grype severities include `Negligible` and `Unknown`. The Trivy-shaped
     `summary` reports only critical, high, medium, low and total, like
     Trivy does with `UNKNOWN`.
   - Do not add `grype` to `framework_catalogs.go` (D6).
   - `shortcut:` comment for the Grype CVSS and findings limits (D11).
   Skills: none

5. **Docs.** `docs/scanner-integration.md`: add `grype` to the format list
   (`:14-15`), change the Grype row (`:21`) to `grype -o json` →
   `fides attest grype --file report.json`, and add a short note under the
   table that Trivy, Snyk, SARIF and Grype payloads now carry
   `vulnerabilities[]` with every severity, while `findings[]` and
   `summary` are unchanged. `docs/cli-reference.md` and
   `web/cli-reference.md` (identical today): add `grype` (and the missing
   `sarif`) to the attest row (`:32`) and `grype` to the impact rows
   (`:189-190`).
   → verify by `markdownlint-cli2 docs/scanner-integration.md docs/cli-reference.md web/cli-reference.md`
   (0 issues) and `scripts/check-docs-web-parity.sh` (exit 0)
   Deps: 4
   Traps:
   - `web/scanner-integration.md` does not exist; only `docs/` gets the
     scanner note. Keep the two `cli-reference.md` copies in sync.
   - #572 also edits both `cli-reference.md` copies; keep the edit to
     those rows so the lead's merge stays small.
   - Escape `|` inside table cells as `\|`, as the existing rows do.
   Skills: none

6. **Gates.** No edits.
   → verify by `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`,
   gosec (`GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`),
   and the impact integration test on a throwaway Postgres on port 55476:
   `FIDES_TEST_DB_DSN='host=localhost port=55476 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 -timeout 30m ./pkg/api/ -run Integration`
   Deps: 5
   Traps:
   - gosec needs `GOTOOLCHAIN=go1.26.0`; integration Postgres needs
     `-c fsync=off`. Remove the container afterwards.
   Skills: none

## Post-merge

1. Optional manual check: `fides attest grype --file
   pkg/evidence/testdata/grype.json --trail <id>` against a local server
   records a `grype` attestation whose payload has `vulnerabilities[]`.

## Tests

- `go test ./pkg/evidence/ -count=1 -v`: all green, including
  `TestLegacyFieldsGolden`, the three `…Vulnerabilities` tests,
  `TestParseGrype`, `TestNormalizeSeverity`, `TestSeverityFromScore`,
  `TestAliasesOf`.
- `git diff origin/main -- pkg/evidence/evidence_test.go | grep '^-[^-]'`:
  no output.
- `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x`:
  `PASS`.
- Step 6 gates: all green.

## Rollback

Revert the PR. No data or schema change: attestations already recorded
keep their extra `vulnerabilities` key, which nothing in this repo reads
until #582, and `grype` attestations stay readable as ordinary
attestations.

## Deviations

None yet.

## Evidence

## Review triage
