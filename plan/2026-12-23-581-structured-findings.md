---
status: approved
issue: 581
tiers:
  1: "standard — new fixtures and a golden guard test; green on the unchanged parsers is its check"
  2: "standard — new pure helpers with table tests"
  3: "standard — local parser logic in one file; wire tests written red first, plus the step 1 golden"
  4: "standard — new parser that fails closed, unit and fuzz tested"
  5: "standard — two one-word registrations, each with a red-then-green integration test"
  6: "light — documentation only, checked by markdownlint, the parity script and content greps"
  7: "light — gates only, no edits"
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
  - pkg/api/impact_integration_test.go
  - pkg/api/backfill_integration_test.go
  - .github/workflows/go-build.yml
  - docs/scanner-integration.md
  - docs/cli-reference.md
  - web/cli-reference.md
  - docs/UPGRADING.md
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
  scanner gives them; a supplied CVSS of 0 is kept, a missing or invalid
  one is left out.
- **O2.** The `format`, `compliant`, `summary` and `findings` keys of the
  existing parsers' serialized payload are byte-identical to what
  `origin/main` produces for the same report. (The payload as a whole
  does change; O6 covers who that affects.)
- **O3.** `fides attest grype --file report.json --trail <id>` (from
  `grype -o json`) is accepted, records type `grype` with Trivy-shaped
  `summary`, `findings` and `compliant`, and fails on a document that is
  not a Grype report. With `--artifact-sha`, its CVEs reach the impact
  index exactly as Trivy's do, on ingest and on `fides impact --backfill`:
  critical and high matches whose primary id is a CVE. Medium and low
  matches, and CVEs that are only an alias of a GHSA, are in
  `vulnerabilities[]` only, until #582.
- **O4.** `FuzzParseGrype` runs clean and runs in CI with the other
  parser fuzz targets.
- **O5.** `docs/scanner-integration.md` shows the Grype JSON path and the
  new `vulnerabilities[]` key; both `cli-reference.md` copies list `grype`
  for `fides attest` and `fides impact`.
- **O6.** A tenant whose strict attestation JSON Schema (or its 1 MiB
  validation limit) would reject the new key finds the rollout steps in
  `docs/UPGRADING.md`: update the schema first, or pin the previous CLI
  until it is updated.

## Design

Decisions D1–D4 are owner-approved (Exposure roadmap Stage 1); D5–D14
are the planner's, each the smallest safe option. D5–D12 were accepted by
the lead; D10 was rewritten and D13–D14 added after codex r1.

- **D1:** `evidence.Result` (`pkg/evidence/evidence.go:19-25`) gains
  `Vulnerabilities []Vulnerability` with JSON key `vulnerabilities` and
  `omitempty`, added last. `findings[]`, `summary` and `compliant` stay
  byte-identical, proven by a golden test that marshals the **real**
  `Result` and compares its legacy keys, written against the unchanged
  parsers (step 1), plus the untouched existing tests.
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
    `severityFromScore` when it is a valid score (D14), else
    `NormalizeSeverity(level)` with empty level = `warning`; `CVSS` = that
    score. No package or PURL: these are code findings.
  - Grype (new `ParseGrype`): `ID` = `vulnerability.id`; `Aliases` =
    `relatedVulnerabilities[].id`; `Fixed` = `fix.versions` joined; CVSS =
    max `vulnerability.cvss[].metrics.baseScore`; package, version and
    PURL from `artifact`.
- **D3:** real-shaped fixtures, one per scanner, in a new
  `pkg/evidence/testdata/` (Go `testdata` convention). Each covers: two
  packages with the same CVE (SARIF: two results of one rule), a non-CVE
  id (GHSA, SNYK-…, a rule id), and CRITICAL, MEDIUM and LOW all kept.
  Invented package names.
- **D4:** no database change; server ingestion of the new key is #582.
- **D5:** `ParseGrype` returns `(Result, error)` like every other parser.
- **D6:** `grype` is **not** added to `pkg/api/framework_catalogs.go`: a
  control's `required_types` is all-of (`c.required_types <@
  p.required_types`, `pkg/api/controls.go:153`), so it would make every
  vulnerability control demand a Grype scan too.
  `pkg/api/attestation_schema.go` registers no scanner type.
- **D7:** in `pkg/api/impact.go`, `grype` joins `vulnScanTypes` (`:19`,
  the ingest gate at `pkg/api/ingest_handlers.go:274`, which also needs an
  artifact SHA) **and** the backfill `type_name IN (…)` list (`:252`).
- **D8:** `Vulnerabilities` is sorted stably by `ID`, then `PURL`, then
  `Package`. No dedupe (Snyk repeats per dependency path); #582 dedupes.
- **D9:** a report with no findings omits the key (`omitempty`).
- **D10 (rewritten after codex r1 F1):** the change is additive for the
  four legacy keys, but **not** for the payload as a whole. The server
  validates a tenant's attestation JSON Schema against the entire payload
  (`pkg/api/attestation_schema.go:330-335`), and a payload over 1 MiB
  fails schema validation with `schema_work_limit`
  (`attestation_schema.go:29`, `:57-59`, `:152-153`). So:
  - a tenant schema for `trivy`/`snyk`/`sarif` with
    `additionalProperties: false` turns a clean scan non-compliant;
  - a large scan whose payload crosses 1 MiB fails on a type that has a
    schema;
  - jq rules that read the existing keys are unaffected; one that tests
    the whole object (`keys`, `length`) changes.
  Smallest honest handling (lead's choice): a `docs/UPGRADING.md`
  section only. Update a strict schema first, or pin the previous CLI
  until it is updated. The CLI is the only writer of the key, so pinning
  it restores today's payload; no switch in code. A step's tier does not
  rise: this is not security, money, migration or concurrency.
- **D11:** known shortcuts, each with a `shortcut:` code comment:
  - SARIF rules are read from `tool.driver.rules` only and matched by
    `ruleId` only (not `ruleIndex`).
  - Grype CVSS comes from `vulnerability.cvss` only.
  - Grype `findings` use `vulnerability.id`, so a GHSA-primary match puts
    no CVE in `findings` and is not indexed (O3 states this subset).
- **D12:** not touched: `cmd/cli/main.go` help text (#572 edits that
  file) and the `pkg/api/swagger.go:91` backfill summary text.
- **D13 (codex r1 F3):** `ParseGrype` fails closed. The top-level
  `matches` key must be present and a JSON array (decode into
  `*[]grypeMatch`; nil → `evidence: parse grype: missing matches array`).
  `{"matches":[]}` is a clean, compliant report; `{}`, `{"Results":[]}`,
  `{"matches":null}` and `{"matches":{}}` are errors, so the CLI exits
  non-zero and records nothing.
- **D14 (codex r1 F4):** `CVSS` is `*float64` with `omitempty`: absent
  when the scanner gives no score, `0` when it gives 0. A score counts only
  if it is finite and within 0–10; otherwise it is treated as absent, and
  SARIF falls back to the level. Every float in the payload is then
  finite, so `json.Marshal` cannot fail on it; the CLI's ignored marshal
  error (`cmd/cli/attest.go:165`) is left as is.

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
    CVSS      *float64 `json:"cvss,omitempty"`      // highest valid base score; nil if none
    Rule      string   `json:"rule,omitempty"`      // SARIF rule id
}
```

Alternatives rejected:

- **Widen `findings[]` to all severities or richer strings:** moves every
  jq gate, `persistVulnerabilities` and `fides vuln diff`.
- **A separate `vulnerability-scan` attestation type:** two attestations
  per scan and a second `type_name` for controls and gates to learn.
- **Parse raw reports on the server:** #582's job, and it needs a
  migration.
- **A switch for the new key (default-off or opt-out):** default-off
  collects nothing until every pipeline opts in; an opt-out is code the
  previous CLI already provides by pinning. The affected tenants (strict
  schemas) are few and get an UPGRADING section instead.
- **Index alias CVEs and medium/low in `persistVulnerabilities` now:**
  changes the server's ingest, which is #582.

Risks:

- A parser edit leaks into the legacy keys: guarded by the step 1 golden
  and the untouched existing tests.
- Strict tenant schemas and the 1 MiB schema limit (D10): documented;
  pin the previous CLI until the schema is updated.
- A third-party consumer outside this repo that rejects unknown payload
  keys: pin the previous CLI. In-repo, `pkg/api/attest_fetch.go:37` embeds
  `evidence.Result` and leaves the new field empty.
- Pre-existing gap, not fixed here: CI's integration step
  (`.github/workflows/go-build.yml:219`, `-run 'Integration|EndToEnd'`)
  does not select `TestCVEImpactIndexWithVEX` or
  `TestBackfillVulnerabilities`. The new tests in step 5 are named so it
  selects them.

## Done when

| Outcome | Proven by | When |
|---|---|---|
| O1 every finding of every severity is in `vulnerabilities[]` with its wire fields | step 3 wire tests and step 4 `TestParseGrype`, red before step 3 and green after | pre-merge |
| O2 the four legacy keys are byte-identical to origin/main | `TestLegacyFieldsGolden` green on unchanged parsers (step 1) and after steps 3-4, and `git diff origin/main -- pkg/evidence/evidence_test.go` with no removed lines | pre-merge |
| O3 grype accepted, fails closed, indexed on ingest and backfill | step 4 paired tests and step 5 `TestGrypeImpactIngestIntegration` and `TestGrypeBackfillIntegration`, each red without its registration | pre-merge |
| O4 `FuzzParseGrype` clean and in CI | `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x` and `grep -n FuzzParseGrype .github/workflows/go-build.yml` | pre-merge |
| O5 docs show the Grype JSON path and the new key | step 6 markdownlint, parity script and content greps | pre-merge |
| O6 strict-schema tenants have rollout steps | the step 6 UPGRADING greps | pre-merge |

## Steps

1. **Fixtures and golden guard (before any parser edit).** Add
   `pkg/evidence/testdata/{trivy,snyk,sarif,grype}.json` per D3, copying
   the structure of real `trivy image -f json`, `snyk test --json`,
   CodeQL/Semgrep SARIF 2.1.0 and `grype -o json` output (keep the real
   wrapper keys such as `SchemaVersion`, `ArtifactName`, `Target`,
   `runs[].tool.driver.rules`, `descriptor`). In
   `pkg/evidence/evidence_test.go` (append only) add
   `TestLegacyFieldsGolden`. For the trivy, snyk and sarif fixtures and a
   clean report per format, parse, `json.Marshal` the **real** `Result`,
   unmarshal into `map[string]json.RawMessage`, delete `vulnerabilities`,
   re-marshal, and compare with a string literal. Write the literals from
   the output of the **unchanged** parsers.
   → verify by `go test ./pkg/evidence/ -run TestLegacyFieldsGolden -count=1`
   green on unchanged `evidence.go`.
   Deps: none
   Traps:
   - Must pass on `origin/main`'s `evidence.go`; that is the proof of O2.
     Do not touch `evidence.go` in this step.
   - Marshalling the real `Result` (not a test-local struct) means a
     changed production tag on a legacy field fails the golden.
   - `encoding/json` sorts map keys, so the re-marshalled form is stable.
   - `os.ReadFile("testdata/…")`: tests run in the package directory.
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
   - `validScore(f float64) bool`: `!math.IsNaN(f) && !math.IsInf(f, 0)
     && f >= 0 && f <= 10` (D14).
   - `aliasesOf(id string, ids ...string) []string`: drop empty strings
     and `id`, sort, dedupe; nil when empty.
   - `sortVulnerabilities(v []Vulnerability)`: `slices.SortStableFunc` with
     `cmp.Or` over `strings.Compare` of `ID`, `PURL`, `Package` (D8).
   Add table tests `TestNormalizeSeverity`, `TestSeverityFromScore`
   (9.0, 8.9, 7.0, 6.9, 4.0, 3.9, 0.1, 0, a negative value), `TestValidScore`
   (0, 10, 10.1, -0.1, NaN, +Inf) and `TestAliasesOf`.
   → verify by `go test ./pkg/evidence/ -run 'Severity|Score|AliasesOf|TestLegacyFieldsGolden' -count=1`
   Deps: 1
   Traps:
   - Add `cmp` and `math` to the imports; `slices` is already imported
     (`:12`).
   Skills: none

3. **Trivy, Snyk and SARIF emit `vulnerabilities`; wire tests first.**
   First add, in `pkg/evidence/evidence_test.go` (append only),
   `TestParseTrivyVulnerabilities`, `TestParseSnykVulnerabilities` and
   `TestParseSARIFVulnerabilities`. Each parses its fixture,
   `json.Marshal`s the real `Result`, and decodes the `vulnerabilities`
   key into `[]map[string]any`, so it asserts the **wire** keys:
   - every severity present; the expected `package`, `purl`,
     `installed`, `fixed`, `cvss`, `aliases`, `severity`, `rule`;
   - two same-CVE packages give two entries in sorted order;
   - Snyk `id` stays `SNYK-…` with the CVE in `aliases`; Snyk
     `cvssScore: 0` → `"cvss": 0` present; no `cvssScore` → no `cvss`
     key;
   - SARIF `security-severity` "9.8" → CRITICAL with `cvss` 9.8; level
     `note` without the property → LOW, no `cvss`; values "NaN", "11" and
     "-1" → no `cvss` and severity from the level, and `json.Marshal`
     succeeds; a CVE in the message → `id` is the CVE and `rule` the rule
     id;
   - a clean report has no `vulnerabilities` key at all.
   Run them: red (the key is missing). Then, in `pkg/evidence/evidence.go`:
   - Trivy: extend the item struct (`:158-161`) with `PkgName`,
     `PkgIdentifier struct{ PURL string }`, `InstalledVersion`,
     `FixedVersion`, `CVSS map[string]struct{ V3Score *float64 }` (JSON
     tags as in Trivy). In `ParseTrivy` (`:167-193`) append one entry per
     item inside the existing loop.
   - Snyk: extend the item struct (`:121-125`) with `packageName`,
     `version`, `fixedIn []string`, `identifiers struct{ CVE, GHSA
     []string }` (keys `CVE`, `GHSA`), `cvssScore *float64`. In
     `ParseSnyk` (`:130-152`) append one entry per item.
   - SARIF: extend `sarifReport` (`:197-212`) with
     `tool.driver.rules[] {id, properties map[string]any}`. In
     `ParseSARIF` (`:219-256`) build a per-run `ruleID → score` map (the
     property is a string per the GitHub convention; accept a JSON number
     too; keep it only if `validScore`) and append one entry per result
     per D2. Use a package-level `cveRe` (`CVE-\d{4}-\d{4,}`, as at
     `pkg/api/impact.go:16`).
   - Call `sortVulnerabilities` before each `return`.
   → verify by `go test ./pkg/evidence/ -count=1` (golden, existing and new
   tests green) and `git diff origin/main -- pkg/evidence/evidence_test.go | grep '^-[^-]'`
   printing nothing. Record the red run in Evidence as `- 3 red:`.
   Deps: 2
   Traps:
   - Do not touch the existing counts, `findings` or `compliant` lines.
     Only append inside the loops.
   - SARIF legacy `level` counting stays as is; the new severity uses its
     own copy of the level with the same `""`→`warning` default.
   - Input score fields are pointers so a supplied 0 is told apart from a
     missing one (D14).
   - `shortcut:` comments per D11 at the SARIF rule lookup.
   Skills: none

4. **Grype parser, failing closed.** In `pkg/evidence/evidence.go`: add
   `grypeReport` (`Matches *[]grypeMatch` with JSON key `matches`) and
   `ParseGrype(data []byte) (Result, error)` with `Format: "grype"`.
   Return an error when `Matches` is nil (D13). Fill `vulnerabilities`
   per D2, and `summary`, `findings` (`"SEV: ID"`, critical and high only,
   sorted) and `compliant` exactly as `ParseTrivy` computes them. Add
   `"grype"` to `SupportedFormats` (`:28`) and a `case "grype"` to `Parse`
   (`:31-48`). In `pkg/evidence/fuzz_test.go` add `FuzzParseGrype` after
   `FuzzParseTrivy` (`:44-53`) with the same seed shapes. In
   `.github/workflows/go-build.yml` add `fuzz ./pkg/evidence FuzzParseGrype`
   after `FuzzParseTrivy` (`:56`). Tests:
   - `TestParseGrype`: the whole `Result` from `grype.json` equals an
     expected value, and its marshalled `vulnerabilities` wire keys match
     as in step 3;
   - `TestParseGrypeFailsClosed`: `{"matches":[]}` → no error, compliant,
     total 0, no `vulnerabilities` key; `{}`, `{"Results":[]}`,
     `{"matches":null}`, `{"matches":{}}` → error;
   - `Parse("grype", …)` dispatches.
   → verify by `go test ./pkg/evidence/ -count=1` and
   `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x`
   Deps: 3
   Traps:
   - `cmd/cli/attest.go` needs no dispatch edit: `isEvidenceFormat` reads
     `SupportedFormats` (`:131`), and `evidenceTypeName` maps `grype` 1:1
     (`:139-144`).
   - Grype severities include `Negligible` and `Unknown`; the Trivy-shaped
     `summary` reports only critical, high, medium, low and total.
   - The fuzz helper ignores the result and error (`fuzz_test.go:22-31`),
     so fail-closed is proven by `TestParseGrypeFailsClosed`, not the fuzz.
   - Do not add `grype` to `framework_catalogs.go` (D6).
   - `shortcut:` comments for the Grype CVSS and findings limits (D11).
   Skills: none

5. **Impact registrations, red then green.** First add two integration
   tests:
   - `TestGrypeImpactIngestIntegration` in
     `pkg/api/impact_integration_test.go`: through the real router, record
     a `grype` attestation with `artifact_sha256` set and a payload from
     `evidence.Parse("grype", …)` on a small report with one HIGH
     `CVE-…` match, then assert one `artifact_vulnerabilities` row for
     that CVE and artifact. Copy the setup and request shape of
     `TestSBOMIngestionIntegration` (`pkg/api/sbom_integration_test.go:27`),
     which proves the same path for SBOM components.
   - `TestGrypeBackfillIntegration` in
     `pkg/api/backfill_integration_test.go`: insert a `grype` attestation
     directly, as the existing test does for `trivy` (`:50-53`), call
     `POST /api/v1/vulnerabilities/backfill`, and assert its row.
   Run both: red (ingest skips non-registered types at
   `ingest_handlers.go:274`; backfill selects only `trivy`, `snyk`,
   `sarif` at `impact.go:252`). Then add `"grype": true` to
   `vulnScanTypes` (`pkg/api/impact.go:19`) and `'grype'` to the `IN`
   list (`:252`), and run both green.
   → verify by `FIDES_TEST_DB_DSN='host=localhost port=55476 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 -timeout 30m ./pkg/api/ -run 'TestGrype(ImpactIngest|Backfill)Integration' -v`
   Record both reds in Evidence as `- 5 red:`.
   Deps: 4
   Traps:
   - Each test must fail with only its own registration missing: run the
     red once with neither edit; if the lead wants per-registration
     proof, add one edit at a time and re-run.
   - Names contain `Integration` so CI's `-run 'Integration|EndToEnd'`
     (`go-build.yml:219`) selects them; the existing impact/backfill tests
     are not selected (pre-existing gap, Risks).
   - Postgres: `postgres:15-alpine -c fsync=off`, keyword DSN only. Remove
     the container afterwards.
   - Don't change the expectations of the existing backfill test; add a
     new function.
   Skills: none

6. **Docs.**
   - `docs/scanner-integration.md`: add `grype` to the format list
     (`:14-15`); change the Grype row (`:21`) to `grype -o json` →
     `fides attest grype --file report.json`; under the table, a short note
     that Trivy, Snyk, SARIF and Grype payloads now carry
     `vulnerabilities[]` with every severity, while `findings[]` and
     `summary` are unchanged, and that only critical/high primary CVEs
     reach `fides impact` until #582.
   - `docs/cli-reference.md` and `web/cli-reference.md` (identical
     today): add `grype` (and the missing `sarif`) to the attest row
     (`:32`) and `grype` to the impact rows (`:189-190`).
   - `docs/UPGRADING.md`: a new top section "Scanner payloads carry
     `vulnerabilities[]`": tenants with an attestation JSON Schema on
     `trivy`, `snyk` or `sarif` that sets `additionalProperties: false`
     must allow `vulnerabilities` **before** upgrading the CLI; a scan
     whose payload exceeds 1 MiB fails schema validation on a type with a
     schema; jq rules that read `keys` or `length` of the whole payload
     change; to keep today's payload until the schema is updated, pin
     the previous CLI.
   → verify by
   `markdownlint-cli2 docs/scanner-integration.md docs/cli-reference.md web/cli-reference.md docs/UPGRADING.md`
   (0 issues), `scripts/check-docs-web-parity.sh` (exit 0), and these
   greps, each printing a non-zero count per file:
   `grep -c 'fides attest grype' docs/scanner-integration.md`,
   `grep -c 'vulnerabilities\[\]' docs/scanner-integration.md docs/UPGRADING.md`,
   `grep -c 'grype' docs/cli-reference.md web/cli-reference.md`,
   `grep -c 'pin the previous CLI' docs/UPGRADING.md`,
   and `diff docs/cli-reference.md web/cli-reference.md` printing nothing.
   Deps: 5
   Traps:
   - `web/scanner-integration.md` and `web/UPGRADING.md` do not exist;
     only `docs/` gets those. The parity script skips guides without a
     web twin, which is why the greps exist.
   - #572, #573 and #574 also add top sections to `docs/UPGRADING.md`, and
     #572 edits both `cli-reference.md` copies; keep the edits small so
     the lead's merge stays easy.
   - Escape `|` inside table cells as `\|`, as the existing rows do.
   Skills: none

7. **Gates.** No edits.
   → verify by `go build ./... && go vet ./... && go test -p 1 -count=1 ./...`,
   gosec (`GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...`),
   and on a throwaway Postgres on port 55476:
   `FIDES_TEST_DB_DSN='host=localhost port=55476 user=postgres password=pg dbname=fides sslmode=disable' go test -p 1 -count=1 -timeout 30m ./pkg/api/ -run 'Integration|EndToEnd|TestCVEImpactIndexWithVEX|TestBackfillVulnerabilities'`
   Deps: 6
   Traps:
   - gosec needs `GOTOOLCHAIN=go1.26.0`; integration Postgres needs
     `-c fsync=off`. Remove the container afterwards.
   Skills: none

## Post-merge

1. Optional manual check: `fides attest grype --file
   pkg/evidence/testdata/grype.json --trail <id> --artifact-sha <sha>`
   against a local server records a `grype` attestation whose payload has
   `vulnerabilities[]`, and `fides impact --cve <a HIGH CVE from it>`
   lists the artifact.

## Tests

- `go test ./pkg/evidence/ -count=1 -v`: all green, including
  `TestLegacyFieldsGolden`, the three `…Vulnerabilities` tests,
  `TestParseGrype`, `TestParseGrypeFailsClosed`, `TestNormalizeSeverity`,
  `TestSeverityFromScore`, `TestValidScore`, `TestAliasesOf`.
- `git diff origin/main -- pkg/evidence/evidence_test.go | grep '^-[^-]'`:
  no output.
- `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x`:
  `PASS`.
- Step 5 integration tests: red before the registrations, green after.
- Step 6 greps and lint; step 7 gates: all green.

## Rollback

Revert the PR. No data or schema change: attestations already recorded
keep their extra `vulnerabilities` key, which nothing in this repo reads
until #582, and `grype` attestations stay readable as ordinary
attestations. Without a revert, a single pipeline can pin the previous
CLI.

## Deviations

- Step 1: `evidence_test.go` had a one-line `import "testing"`; the new tests
  need `encoding/json`, `math`, `os`, `slices` and `strings`, so that line
  became an import block. It is the only removed line in the test diff
  (`git diff origin/main -- pkg/evidence/evidence_test.go | grep '^-[^-]'`
  prints `-import "testing"`); no existing test body or expectation changed.
- Step 4: `TestParseGrype` compares the serialized `Result` (legacy keys via
  `legacyJSON` plus the `vulnerabilities` wire JSON) instead of
  `reflect.DeepEqual` on the struct. That covers every field the payload
  carries and also tests the JSON tags.
- Step 5: like `TestSBOMIngestionIntegration`, the ingest test calls
  `handleReportAttestation` directly rather than going through the router.
  The red was taken per registration: with neither edit both tests failed,
  with only `vulnScanTypes` the ingest test passed and backfill still
  failed, and with both edits both passed.
- Step 4 (codex-diff r1 F1): `ParseGrype` also rejects a match with no
  `vulnerability.id` or `severity` (a null or empty entry); D13 had checked
  only the `matches` container. `Unknown` severity is still accepted.
- Steps 3-4 (codex-diff r1 F2): score inputs are an `optScore` type whose
  decoder never fails, instead of `*float64`. A string, null, object,
  1e400 or out-of-range value leaves `cvss` absent and no longer rejects
  the report; 0 is kept.
- Step 6 (codex-diff r1 F3): the `docs/scanner-integration.md` note now
  says the impact index is unchanged and limits the primary-id caveat to
  Grype.
- Step 5: the two `impact.go` comments that list the scan types (`:22`,
  `:227`) now say `trivy/snyk/sarif/grype` too.

## Evidence

- 1: `go test ./pkg/evidence/ -run TestLegacyFieldsGolden -count=1` → ok on unchanged evidence.go (goldens captured from origin/main parsers)
- 2 red: `go test ./pkg/evidence/ -run 'Severity|Score|AliasesOf|TestLegacyFieldsGolden' -count=1` → build failed: undefined: aliasesOf (and the other helpers)
- 2: `go test ./pkg/evidence/ -run 'Severity|Score|AliasesOf|TestLegacyFieldsGolden' -count=1` → ok
- 3 red: `go test ./pkg/evidence/ -run Vulnerabilities -count=1` → FAIL: TestParseTrivyVulnerabilities, TestParseSnykVulnerabilities, TestParseSARIFVulnerabilities (vulnerabilities key absent)
- 3: `go test ./pkg/evidence/ -count=1` → ok (golden, existing and new tests)
- 3: `git diff origin/main -- pkg/evidence/evidence_test.go | grep '^-[^-]'` → only `-import "testing"` (see Deviations)
- 4 red: `go test ./pkg/evidence/ -count=1` → build failed: undefined: ParseGrype
- 4: `go test ./pkg/evidence/ -count=1` → ok (TestParseGrype, TestParseGrypeFailsClosed)
- 4: `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x` → PASS, 20026 execs
- 5 red: `go test -p 1 -count=1 ./pkg/api/ -run 'TestGrype(ImpactIngest|Backfill)Integration' -v` with FIDES_TEST_DB_DSN on port 55476 → both FAIL: artifact_vulnerabilities rows for the grype CVE = 0, want 1
- 5 red: same command with only the vulnScanTypes edit → TestGrypeImpactIngestIntegration PASS, TestGrypeBackfillIntegration FAIL
- 5: same command with both edits → ok, both PASS
- 6 red: `git show origin/main:docs/scanner-integration.md | grep -c 'fides attest grype'` → 0
- 6: `markdownlint-cli2 docs/scanner-integration.md docs/cli-reference.md web/cli-reference.md docs/UPGRADING.md` → 0 error(s)
- 6: `scripts/check-docs-web-parity.sh` → exit 0
- 6: `grep -c 'fides attest grype' docs/scanner-integration.md` → 1; vulnerabilities[] in docs/scanner-integration.md 1 and docs/UPGRADING.md 2; grype in each cli-reference.md 3; 'pin the previous CLI' in docs/UPGRADING.md 2; `diff docs/cli-reference.md web/cli-reference.md` → no output
- 7: `go build ./... && go vet ./... && go test -p 1 -count=1 ./...` → exit 0, 32 packages ok
- 7: `GOTOOLCHAIN=go1.26.0 GOFLAGS= go run github.com/securego/gosec/v2/cmd/gosec@v2.28.0 -exclude-dir=.devenv -exclude-dir=portal -severity medium -confidence high ./...` → Issues: 0
- 7: `go test -p 1 -count=1 -timeout 30m ./pkg/api/ -run 'Integration|EndToEnd|TestCVEImpactIndexWithVEX|TestBackfillVulnerabilities' -v` with FIDES_TEST_DB_DSN on port 55476 → ok, 46 PASS, 0 FAIL
- 4 red: `go test ./pkg/evidence/ -run 'RejectsMalformed|InvalidScores' -count=1` → FAIL (codex-diff r1): ParseGrype accepted [null], [{}], an id-only and a severity-only match; snyk, trivy and grype rejected the whole report for score "N/A", 1e400 or {}
- 4: `go test ./pkg/evidence/ -count=1` → ok (TestParseGrypeRejectsMalformedMatches, TestInvalidScoresOmitOnlyCVSS and all earlier tests)
- 4: `go test ./pkg/evidence/ -run '^$' -fuzz '^FuzzParseGrype$' -fuzztime 20000x` → PASS after the codex-diff fixes; FuzzParseTrivy, FuzzParseSnyk, FuzzParseSARIF at 20000x → ok
- 4: `go vet ./... && go test -count=1 ./pkg/evidence/ ./pkg/api/ ./cmd/cli/` → ok; `gosec -severity medium -confidence high ./pkg/evidence/...` → Issues: 0
- 6: `markdownlint-cli2 docs/scanner-integration.md` → 0 error(s) after the codex-diff F3 rewording
- O1: `go test ./pkg/evidence/ -count=1 -v` → TestParseTrivyVulnerabilities, TestParseSnykVulnerabilities, TestParseSARIFVulnerabilities, TestParseGrype PASS
- O2: `go test ./pkg/evidence/ -run TestLegacyFieldsGolden -count=1` → ok before step 2 and after step 4
- O3: `go test -p 1 -count=1 ./pkg/api/ -run 'TestGrype(ImpactIngest|Backfill)Integration' -v` → both PASS, each red without its registration
- O4: `grep -n FuzzParseGrype .github/workflows/go-build.yml` → 57:          fuzz ./pkg/evidence FuzzParseGrype
- O5: `scripts/check-docs-web-parity.sh` → exit 0, plus the step 6 greps
- O6: `grep -c 'pin the previous CLI' docs/UPGRADING.md` → 2

## Review triage

- codex r1: 6 findings
- codex r1 F1 [blocker] O2/D10 overstate compatibility: tenant JSON Schemas (additionalProperties false, 1 MiB validation limit) and jq rules see the whole payload => fixed (plan: O2 narrowed to the four keys, D10 rewritten from attestation_schema.go:29/57/152/330, new O6, step 6 UPGRADING section: update a strict schema first or pin the previous CLI (lead chose this over a CLI opt-out switch); no live tenant-policy check, the schema path is cited instead)
- codex r1 F2 [blocker] O3 over-promises CVE coverage and its grep checks neither indexing path; Integration filter misses the existing impact tests => fixed (plan: O3 states the indexed subset and --trail/--artifact-sha, new step 5 adds TestGrypeImpactIngestIntegration and TestGrypeBackfillIntegration red before each registration, step 7 runs the two existing tests by name, CI gap noted in Risks)
- codex r1 F3 [blocker] malformed Grype input has no verdict and could look like a clean scan => fixed (plan: D13 requires a matches array, step 4 TestParseGrypeFailsClosed pairs empty-array success with four wrong-shape errors)
- codex r1 F4 CVSS omitempty drops a supplied 0 and SARIF NaN/Inf cannot be marshalled; CLI discards the marshal error => fixed (plan: D14 CVSS *float64, validScore finite 0-10 with level fallback, step 3 wire tests for 0/missing/NaN/11/-1; with only finite floats the CLI marshal cannot fail, so attest.go is unchanged)
- codex r1 F5 tests do not exercise the wire JSON tags; golden uses a test-local struct => fixed (plan: step 1 golden marshals the real Result and projects the legacy keys, step 3/4 wire tests decode marshalled JSON and run red before the parser edits, clean report checks omission)
- codex r1 F6 O5 check can pass with the copy missing; parity script skips guides without a web twin => fixed (plan: O5 reworded per document, step 6 adds content greps and a cli-reference diff)
- codex-diff r1: 3 findings
- codex-diff r1 F1 [blocker] malformed Grype match entries ([null], [{}], missing id or severity) still produced a compliant verdict => fixed (pkg/evidence/evidence.go)
- codex-diff r1 F2 an invalid optional CVSS (string, 1e400, object) rejected the whole report instead of omitting cvss => fixed (pkg/evidence/evidence.go)
- codex-diff r1 F3 the primary-CVE indexing caveat in the scanner guide read as applying to every scanner, not just Grype => fixed (docs/scanner-integration.md)
