package evidence

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestParseJUnit(t *testing.T) {
	xml := []byte(`<testsuites>
	  <testsuite>
	    <testcase name="a" classname="pkg"/>
	    <testcase name="b" classname="pkg"><failure>boom</failure></testcase>
	    <testcase name="c" classname="pkg"><skipped/></testcase>
	  </testsuite>
	</testsuites>`)
	r, err := ParseJUnit(xml)
	if err != nil {
		t.Fatalf("ParseJUnit: %v", err)
	}
	if r.Compliant {
		t.Fatalf("a failing suite must not be compliant")
	}
	if r.Summary["total"] != 3 || r.Summary["passed"] != 1 || r.Summary["failed"] != 1 || r.Summary["skipped"] != 1 {
		t.Fatalf("summary wrong: %+v", r.Summary)
	}
	if len(r.Findings) != 1 || r.Findings[0] != "pkg.b" {
		t.Fatalf("findings wrong: %+v", r.Findings)
	}
}

func TestParseJUnitSingleSuiteAllPass(t *testing.T) {
	r, err := ParseJUnit([]byte(`<testsuite><testcase name="x"/><testcase name="y"/></testsuite>`))
	if err != nil || !r.Compliant || r.Summary["passed"] != 2 {
		t.Fatalf("expected compliant all-pass: %+v err=%v", r, err)
	}
}

func TestParseSnyk(t *testing.T) {
	clean, _ := ParseSnyk([]byte(`{"ok":true,"vulnerabilities":[]}`))
	if !clean.Compliant {
		t.Fatalf("no vulns should be compliant")
	}
	bad, _ := ParseSnyk([]byte(`{"ok":false,"vulnerabilities":[{"id":"SNYK-1","title":"RCE","severity":"high"},{"id":"SNYK-2","title":"x","severity":"low"}]}`))
	if bad.Compliant {
		t.Fatalf("a high vuln must fail")
	}
	if bad.Summary["high"] != 1 || bad.Summary["low"] != 1 || len(bad.Findings) != 1 {
		t.Fatalf("snyk summary wrong: %+v findings=%+v", bad.Summary, bad.Findings)
	}
}

func TestParseTrivy(t *testing.T) {
	r, _ := ParseTrivy([]byte(`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"CRITICAL"},{"VulnerabilityID":"CVE-2","Severity":"MEDIUM"}]}]}`))
	if r.Compliant {
		t.Fatalf("a critical must fail")
	}
	if r.Summary["critical"] != 1 || r.Summary["medium"] != 1 || r.Summary["total"] != 2 {
		t.Fatalf("trivy summary wrong: %+v", r.Summary)
	}
}

func TestParseSARIF(t *testing.T) {
	// One error, one warning, one note, plus a level-less result (defaults to warning).
	report := []byte(`{
		"version": "2.1.0",
		"runs": [{
			"tool": {"driver": {"name": "CodeQL"}},
			"results": [
				{"ruleId": "js/sql-injection", "level": "error", "message": {"text": "SQL injection"}},
				{"ruleId": "js/unused-var", "level": "warning", "message": {"text": "unused"}},
				{"ruleId": "js/style", "level": "note", "message": {"text": "style"}},
				{"ruleId": "js/no-level", "message": {"text": "defaults to warning"}}
			]
		}]
	}`)
	r, err := ParseSARIF(report)
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if r.Compliant {
		t.Fatalf("an error-level result must fail")
	}
	if r.Summary["total"] != 4 || r.Summary["error"] != 1 || r.Summary["warning"] != 2 || r.Summary["note"] != 1 {
		t.Fatalf("sarif summary wrong: %+v", r.Summary)
	}
	if len(r.Findings) != 1 || r.Findings[0] != "ERROR: js/sql-injection (SQL injection)" {
		t.Fatalf("sarif findings wrong: %+v", r.Findings)
	}
}

func TestParseSARIFClean(t *testing.T) {
	// Warnings and notes only, spanning multiple runs -> compliant.
	report := []byte(`{
		"runs": [
			{"tool": {"driver": {"name": "Semgrep"}}, "results": [{"ruleId": "a", "level": "warning", "message": {"text": "w"}}]},
			{"tool": {"driver": {"name": "Grype"}}, "results": [{"ruleId": "b", "level": "note", "message": {"text": "n"}}]}
		]
	}`)
	r, err := Parse("sarif", report)
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if !r.Compliant || r.Format != "sarif" {
		t.Fatalf("expected compliant sarif result: %+v", r)
	}
	if r.Summary["total"] != 2 || r.Summary["warning"] != 1 || r.Summary["note"] != 1 || len(r.Findings) != 0 {
		t.Fatalf("sarif summary/findings wrong: %+v findings=%+v", r.Summary, r.Findings)
	}
}

func TestParseSARIFEmptyAndInvalid(t *testing.T) {
	// No runs/results -> compliant with zero counts.
	r, err := ParseSARIF([]byte(`{"version":"2.1.0","runs":[]}`))
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if !r.Compliant || r.Summary["total"] != 0 {
		t.Fatalf("empty sarif must be compliant with total 0: %+v", r)
	}
	if _, err := Parse("sarif", []byte("not json")); err == nil {
		t.Fatalf("invalid json must error")
	}
}

func TestParseSARIFErrorNoRuleID(t *testing.T) {
	report := []byte(`{"runs":[{"results":[{"level":"error","message":{}}]}]}`)
	r, err := ParseSARIF(report)
	if err != nil {
		t.Fatalf("ParseSARIF: %v", err)
	}
	if r.Compliant || len(r.Findings) != 1 || r.Findings[0] != "ERROR: (no rule id)" {
		t.Fatalf("expected one ruleless error finding: %+v", r.Findings)
	}
}

func TestParseSBOMCycloneDX(t *testing.T) {
	doc := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.4",
		"components": [
			{"type": "library", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21", "licenses": [{"license": {"id": "MIT"}}]},
			{"type": "library", "name": "axios", "version": "1.6.0", "purl": "pkg:npm/axios@1.6.0"}
		]
	}`)
	r, err := ParseSBOM(doc)
	if err != nil {
		t.Fatalf("ParseSBOM: %v", err)
	}
	if r.Format != "cyclonedx" || !r.Compliant {
		t.Fatalf("expected compliant cyclonedx result: %+v", r)
	}
	if r.Summary["components"] != 2 || len(r.Components) != 2 {
		t.Fatalf("expected 2 components: %+v", r)
	}
	// sorted by name: axios, lodash
	if r.Components[0].Name != "axios" || r.Components[1].Name != "lodash" {
		t.Fatalf("components not sorted: %+v", r.Components)
	}
	if r.Components[1].PURL != "pkg:npm/lodash@4.17.21" || len(r.Components[1].Licenses) != 1 || r.Components[1].Licenses[0] != "MIT" {
		t.Fatalf("lodash component wrong: %+v", r.Components[1])
	}
}

func TestParseSBOMSPDX(t *testing.T) {
	doc := []byte(`{
		"spdxVersion": "SPDX-2.3",
		"packages": [
			{
				"name": "lodash",
				"versionInfo": "4.17.21",
				"licenseConcluded": "MIT",
				"externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21"}]
			},
			{"name": "unlicensed-pkg", "versionInfo": "1.0.0", "licenseConcluded": "NOASSERTION"}
		]
	}`)
	r, err := ParseSBOM(doc)
	if err != nil {
		t.Fatalf("ParseSBOM: %v", err)
	}
	if r.Format != "spdx" || !r.Compliant || len(r.Components) != 2 {
		t.Fatalf("expected compliant spdx result with 2 components: %+v", r)
	}
	// sorted by name: lodash, unlicensed-pkg
	if r.Components[0].Name != "lodash" || r.Components[0].PURL != "pkg:npm/lodash@4.17.21" {
		t.Fatalf("lodash component wrong: %+v", r.Components[0])
	}
	if len(r.Components[1].Licenses) != 0 {
		t.Fatalf("NOASSERTION license should not be recorded: %+v", r.Components[1])
	}
}

func TestParseSBOMUnrecognized(t *testing.T) {
	if _, err := ParseSBOM([]byte(`{"foo":"bar"}`)); err == nil {
		t.Fatalf("unrecognized sbom format must error")
	}
	if _, err := ParseSBOM([]byte(`not json`)); err == nil {
		t.Fatalf("invalid json must error")
	}
}

func TestParseDispatchAndErrors(t *testing.T) {
	if _, err := Parse("unknown", nil); err == nil {
		t.Fatalf("unknown format must error")
	}
	if _, err := Parse("snyk", []byte("not json")); err == nil {
		t.Fatalf("invalid json must error")
	}
	if _, err := Parse("junit", []byte("<bad")); err == nil {
		t.Fatalf("invalid xml must error")
	}
}

func TestParseSLSACompliant(t *testing.T) {
	stmt := `{
	  "_type": "https://in-toto.io/Statement/v1",
	  "predicateType": "https://slsa.dev/provenance/v1",
	  "subject": [{"name": "app", "digest": {"sha256": "abc123"}}],
	  "predicate": {
	    "buildDefinition": {
	      "buildType": "https://github.com/actions/runner/github-hosted",
	      "externalParameters": {"workflow": "build.yml"}
	    },
	    "runDetails": {
	      "builder": {"id": "https://github.com/actions/runner"},
	      "metadata": {"invocationId": "1234", "startedOn": "2026-07-01T00:00:00Z"}
	    }
	  }
	}`
	r, err := Parse("slsa", []byte(stmt))
	if err != nil {
		t.Fatalf("ParseSLSA: %v", err)
	}
	if !r.Compliant {
		t.Fatalf("expected compliant provenance, findings=%+v", r.Findings)
	}
	if r.Format != "slsa" {
		t.Fatalf("format wrong: %+v", r.Format)
	}
	if r.Summary["builder_id"] != "https://github.com/actions/runner" {
		t.Fatalf("summary builder_id wrong: %+v", r.Summary)
	}
	if r.Summary["build_type"] != "https://github.com/actions/runner/github-hosted" {
		t.Fatalf("summary build_type wrong: %+v", r.Summary)
	}
	if r.Summary["subjects"] != 1 {
		t.Fatalf("summary subjects wrong: %+v", r.Summary)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings: %+v", r.Findings)
	}
}

func TestParseSLSANonCompliantMissingFields(t *testing.T) {
	// Wrong predicateType, no subject, no builder.id.
	stmt := `{
	  "_type": "https://in-toto.io/Statement/v1",
	  "predicateType": "https://example.com/not-slsa",
	  "predicate": {
	    "buildDefinition": {"buildType": ""},
	    "runDetails": {"builder": {"id": ""}}
	  }
	}`
	r, err := ParseSLSA([]byte(stmt))
	if err != nil {
		t.Fatalf("ParseSLSA: %v", err)
	}
	if r.Compliant {
		t.Fatalf("malformed provenance must not be compliant: %+v", r)
	}
	wantFindings := []string{
		`missing predicate.buildDefinition.buildType`,
		`missing predicate.runDetails.builder.id`,
		`missing subject`,
		`unexpected predicateType "https://example.com/not-slsa" (want "https://slsa.dev/provenance/v1")`,
	}
	if len(r.Findings) != len(wantFindings) {
		t.Fatalf("findings wrong: got %+v want %+v", r.Findings, wantFindings)
	}
	for i, f := range wantFindings {
		if r.Findings[i] != f {
			t.Fatalf("finding %d wrong: got %q want %q", i, r.Findings[i], f)
		}
	}
}

func TestParseSLSAMissingRunDetailsAndBuildDefinition(t *testing.T) {
	r, err := ParseSLSA([]byte(`{"predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"x"}],"predicate":{}}`))
	if err != nil {
		t.Fatalf("ParseSLSA: %v", err)
	}
	if r.Compliant {
		t.Fatalf("missing buildDefinition/runDetails must not be compliant: %+v", r)
	}
	if len(r.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %+v", r.Findings)
	}
}

func TestParseSLSAInvalidJSON(t *testing.T) {
	if _, err := Parse("slsa", []byte("not json")); err == nil {
		t.Fatalf("invalid json must error")
	}
}

// legacyJSON marshals the real Result and drops the #581 key, leaving the
// legacy keys (format, compliant, summary, findings) exactly as serialized.
func legacyJSON(t *testing.T, r Result) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	delete(m, "vulnerabilities")
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	return string(out)
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

// TestLegacyFieldsGolden pins the legacy payload keys to their origin/main
// serialization (#581): the literals were captured from the parsers before
// the vulnerabilities key existed.
func TestLegacyFieldsGolden(t *testing.T) {
	cases := []struct {
		format string
		input  []byte
		want   string
	}{
		{"trivy", readFixture(t, "trivy.json"), `{"compliant":false,"findings":["CRITICAL: CVE-2024-11111","CRITICAL: CVE-2024-11111","HIGH: CVE-2024-33333"],"format":"trivy","summary":{"critical":2,"high":1,"low":1,"medium":1,"total":5}}`},
		{"snyk", readFixture(t, "snyk.json"), `{"compliant":false,"findings":["CRITICAL: Prototype Pollution (SNYK-JS-ACMELODASH-1111)","HIGH: Prototype Pollution (SNYK-JS-ACMEMINIMIST-2222)"],"format":"snyk","summary":{"critical":1,"high":1,"low":1,"medium":1,"total":4}}`},
		{"sarif", readFixture(t, "sarif.json"), `{"compliant":false,"findings":["ERROR: acme/sql-injection (Query built from user input)","ERROR: acme/sql-injection (Query built from user input)","ERROR: acme/too-high (Out-of-range score)"],"format":"sarif","summary":{"error":3,"none":0,"note":2,"total":7,"warning":2}}`},
		{"trivy", []byte(`{"Results":[]}`), `{"compliant":true,"format":"trivy","summary":{"critical":0,"high":0,"low":0,"medium":0,"total":0}}`},
		{"snyk", []byte(`{"ok":true,"vulnerabilities":[]}`), `{"compliant":true,"format":"snyk","summary":{"critical":0,"high":0,"low":0,"medium":0,"total":0}}`},
		{"sarif", []byte(`{"version":"2.1.0","runs":[]}`), `{"compliant":true,"format":"sarif","summary":{"error":0,"none":0,"note":0,"total":0,"warning":0}}`},
	}
	for i, c := range cases {
		r, err := Parse(c.format, c.input)
		if err != nil {
			t.Fatalf("case %d %s: %v", i, c.format, err)
		}
		if got := legacyJSON(t, r); got != c.want {
			t.Errorf("case %d %s legacy keys changed:\n got %s\nwant %s", i, c.format, got, c.want)
		}
	}
}

func TestNormalizeSeverity(t *testing.T) {
	for in, want := range map[string]string{
		"critical": "CRITICAL", " CRITICAL ": "CRITICAL",
		"high": "HIGH", "Error": "HIGH",
		"medium": "MEDIUM", "moderate": "MEDIUM", "warning": "MEDIUM",
		"low": "LOW", "note": "LOW", "Negligible": "LOW",
		"": "UNKNOWN", "none": "UNKNOWN", "unknown": "UNKNOWN", "bogus": "UNKNOWN",
	} {
		if got := NormalizeSeverity(in); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	for _, c := range []struct {
		score float64
		want  string
	}{
		{10, "CRITICAL"}, {9.0, "CRITICAL"}, {8.9, "HIGH"}, {7.0, "HIGH"}, {6.9, "MEDIUM"},
		{4.0, "MEDIUM"}, {3.9, "LOW"}, {0.1, "LOW"}, {0, "UNKNOWN"}, {-1, "UNKNOWN"},
	} {
		if got := severityFromScore(c.score); got != c.want {
			t.Errorf("severityFromScore(%v) = %q, want %q", c.score, got, c.want)
		}
	}
}

func TestValidScore(t *testing.T) {
	for _, c := range []struct {
		score float64
		want  bool
	}{
		{0, true}, {10, true}, {5.5, true}, {10.1, false}, {-0.1, false},
		{math.NaN(), false}, {math.Inf(1), false}, {math.Inf(-1), false},
	} {
		if got := validScore(c.score); got != c.want {
			t.Errorf("validScore(%v) = %v, want %v", c.score, got, c.want)
		}
	}
}

func TestAliasesOf(t *testing.T) {
	if got := aliasesOf("CVE-1", "GHSA-b", "", "CVE-1", "GHSA-a", "GHSA-b"); !slices.Equal(got, []string{"GHSA-a", "GHSA-b"}) {
		t.Errorf("aliasesOf = %v", got)
	}
	if got := aliasesOf("CVE-1", "CVE-1", ""); got != nil {
		t.Errorf("aliasesOf with nothing left = %#v, want nil", got)
	}
}

// vulnWire marshals the real Result and returns its "vulnerabilities" value
// as sent on the wire ("" when the key is absent), so JSON tags are tested.
func vulnWire(t *testing.T, r Result) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return string(m["vulnerabilities"])
}

func checkVulnWire(t *testing.T, format, fixture string, want []string) {
	t.Helper()
	r, err := Parse(format, readFixture(t, fixture))
	if err != nil {
		t.Fatalf("%s: %v", format, err)
	}
	if got, w := vulnWire(t, r), "["+strings.Join(want, ",")+"]"; got != w {
		t.Errorf("%s vulnerabilities wire JSON:\n got %s\nwant %s", format, got, w)
	}
}

func TestParseTrivyVulnerabilities(t *testing.T) {
	checkVulnWire(t, "trivy", "trivy.json", []string{
		`{"id":"CVE-2023-22222","package":"acme-tar","purl":"pkg:deb/debian/acme-tar@1.34-2?arch=amd64\u0026distro=debian-12.8","installed":"1.34-2","severity":"LOW"}`,
		// Two packages with the same CVE: two entries, ordered by PURL.
		`{"id":"CVE-2024-11111","package":"acme-zlib-dev","purl":"pkg:deb/debian/acme-zlib-dev@1.2.11-1?arch=amd64\u0026distro=debian-12.8","installed":"1.2.11-1","fixed":"1.2.12-1","severity":"CRITICAL","cvss":9.8}`,
		`{"id":"CVE-2024-11111","package":"acme-zlib","purl":"pkg:deb/debian/acme-zlib@1.2.11-1?arch=amd64\u0026distro=debian-12.8","installed":"1.2.11-1","fixed":"1.2.12-1","severity":"CRITICAL","cvss":9.8}`,
		`{"id":"CVE-2024-33333","package":"acme-yaml","purl":"pkg:npm/acme-yaml@2.2.0","installed":"2.2.0","fixed":"2.2.2","severity":"HIGH","cvss":7.5}`,
		`{"id":"GHSA-aaaa-bbbb-cccc","package":"acme-left-pad","purl":"pkg:npm/acme-left-pad@1.0.3","installed":"1.0.3","fixed":"1.0.4, 2.0.1","severity":"MEDIUM","cvss":5.3}`,
	})
}

func TestParseSnykVulnerabilities(t *testing.T) {
	checkVulnWire(t, "snyk", "snyk.json", []string{
		// No cvssScore: no cvss key.
		`{"id":"SNYK-JS-ACMEDEBUG-4444","package":"acme-debug","installed":"2.6.8","severity":"LOW"}`,
		// ID stays the SNYK id; CVE and GHSA become aliases.
		`{"id":"SNYK-JS-ACMELODASH-1111","aliases":["CVE-2024-44444","GHSA-dddd-eeee-ffff"],"package":"acme-lodash","installed":"4.17.20","fixed":"4.17.21","severity":"CRITICAL","cvss":9.1}`,
		`{"id":"SNYK-JS-ACMEMINIMIST-2222","aliases":["CVE-2024-44444"],"package":"acme-minimist","installed":"1.2.5","fixed":"1.2.6,0.2.4","severity":"HIGH","cvss":7.3}`,
		// A supplied cvssScore of 0 is kept.
		`{"id":"SNYK-JS-ACMEQS-3333","package":"acme-qs","installed":"6.5.2","fixed":"6.5.3","severity":"MEDIUM","cvss":0}`,
	})
}

func TestParseSARIFVulnerabilities(t *testing.T) {
	checkVulnWire(t, "sarif", "sarif.json", []string{
		// CVE in the message becomes the ID; "NaN" is no score, so the empty level (warning) decides.
		`{"id":"CVE-2024-55555","severity":"MEDIUM","rule":"acme/vulnerable-dep"}`,
		// -1 is out of range: level note decides.
		`{"id":"acme/negative","severity":"LOW","rule":"acme/negative"}`,
		// security-severity "9.8" decides over level error.
		`{"id":"acme/sql-injection","severity":"CRITICAL","cvss":9.8,"rule":"acme/sql-injection"}`,
		`{"id":"acme/sql-injection","severity":"CRITICAL","cvss":9.8,"rule":"acme/sql-injection"}`,
		// note without the property: LOW.
		`{"id":"acme/style","severity":"LOW","rule":"acme/style"}`,
		// "11" is out of range: level error decides.
		`{"id":"acme/too-high","severity":"HIGH","rule":"acme/too-high"}`,
		`{"id":"acme/xss","severity":"MEDIUM","cvss":6.1,"rule":"acme/xss"}`,
	})
}

func TestCleanReportsOmitVulnerabilities(t *testing.T) {
	for format, in := range map[string]string{
		"trivy": `{"Results":[]}`,
		"snyk":  `{"ok":true,"vulnerabilities":[]}`,
		"sarif": `{"version":"2.1.0","runs":[]}`,
	} {
		r, err := Parse(format, []byte(in))
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "vulnerabilities") {
			t.Errorf("%s clean payload has a vulnerabilities key: %s", format, b)
		}
	}
}

func TestParseGrype(t *testing.T) {
	r, err := Parse("grype", readFixture(t, "grype.json"))
	if err != nil {
		t.Fatalf("Parse grype: %v", err)
	}
	// Trivy-shaped legacy keys: CRITICAL/HIGH findings by primary id; Negligible counts in no bucket.
	wantLegacy := `{"compliant":false,"findings":["CRITICAL: CVE-2024-66666","CRITICAL: CVE-2024-66666","HIGH: GHSA-gggg-hhhh-iiii"],"format":"grype","summary":{"critical":2,"high":1,"low":1,"medium":1,"total":6}}`
	if got := legacyJSON(t, r); got != wantLegacy {
		t.Errorf("grype legacy keys:\n got %s\nwant %s", got, wantLegacy)
	}
	checkVulnWire(t, "grype", "grype.json", []string{
		`{"id":"CVE-2022-12345","package":"acme-busybox","purl":"pkg:apk/alpine/acme-busybox@1.36.1-r0","installed":"1.36.1-r0","severity":"LOW"}`,
		`{"id":"CVE-2023-99999","package":"acme-bash","installed":"5.2.26-r0","severity":"LOW"}`,
		// Same CVE in two packages; a related id equal to the ID is not an alias.
		`{"id":"CVE-2024-66666","package":"acme-openssl-libs","purl":"pkg:apk/alpine/acme-openssl-libs@3.0.1-r0?arch=x86_64\u0026distro=alpine-3.20","installed":"3.0.1-r0","fixed":"3.0.2-r0","severity":"CRITICAL","cvss":9.8}`,
		`{"id":"CVE-2024-66666","package":"acme-openssl","purl":"pkg:apk/alpine/acme-openssl@3.0.1-r0?arch=x86_64\u0026distro=alpine-3.20","installed":"3.0.1-r0","fixed":"3.0.2-r0","severity":"CRITICAL","cvss":9.8}`,
		`{"id":"CVE-2024-88888","package":"acme-curl","purl":"pkg:apk/alpine/acme-curl@8.9.0-r0","installed":"8.9.0-r0","severity":"MEDIUM"}`,
		`{"id":"GHSA-gggg-hhhh-iiii","aliases":["CVE-2024-77777"],"package":"acme-express","purl":"pkg:npm/acme-express@4.19.1","installed":"4.19.1","fixed":"4.19.2,5.0.1","severity":"HIGH","cvss":7.5}`,
	})
}

func TestParseGrypeFailsClosed(t *testing.T) {
	r, err := ParseGrype([]byte(`{"matches":[]}`))
	if err != nil {
		t.Fatalf("empty matches must parse: %v", err)
	}
	if b, _ := json.Marshal(r); !r.Compliant || r.Summary["total"] != 0 || strings.Contains(string(b), "vulnerabilities") {
		t.Fatalf("empty matches must be a clean report: %s", b)
	}
	for _, bad := range []string{`{}`, `{"Results":[]}`, `{"matches":null}`, `{"matches":{}}`, `[]`, `not json`} {
		if _, err := Parse("grype", []byte(bad)); err == nil {
			t.Errorf("Parse(grype, %s) must fail", bad)
		}
	}
}

// A matches entry without a vulnerability id or severity is not a scan result:
// reject it rather than count it into a compliant verdict (codex-diff r1 F1).
func TestParseGrypeRejectsMalformedMatches(t *testing.T) {
	for _, bad := range []string{
		`{"matches":[null]}`,
		`{"matches":[{}]}`,
		`{"matches":[{"vulnerability":{"id":"CVE-2024-1"}}]}`,
		`{"matches":[{"vulnerability":{"severity":"High"}}]}`,
	} {
		if r, err := ParseGrype([]byte(bad)); err == nil {
			t.Errorf("ParseGrype(%s) = compliant=%v, want an error", bad, r.Compliant)
		}
	}
	r, err := ParseGrype([]byte(`{"matches":[{"vulnerability":{"id":"CVE-2024-1","severity":"Unknown"}}]}`))
	if err != nil || !r.Compliant || len(r.Vulnerabilities) != 1 || r.Vulnerabilities[0].Severity != "UNKNOWN" {
		t.Fatalf("an Unknown-severity match must parse: %+v, %v", r, err)
	}
}

// An unusable optional score drops only "cvss": the report still parses and
// its legacy keys match the same report without the score (codex-diff r1 F2).
func TestInvalidScoresOmitOnlyCVSS(t *testing.T) {
	cases := []struct {
		format, tmpl string
	}{
		{"snyk", `{"vulnerabilities":[{"id":"SNYK-1","title":"t","severity":"high"%s}]}`},
		{"trivy", `{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"HIGH"%s}]}]}`},
		{"grype", `{"matches":[{"vulnerability":{"id":"CVE-1","severity":"High"%s}}]}`},
	}
	fields := map[string]func(v string) string{
		"snyk":  func(v string) string { return `,"cvssScore":` + v },
		"trivy": func(v string) string { return `,"CVSS":{"nvd":{"V3Score":` + v + `}}` },
		"grype": func(v string) string { return `,"cvss":[{"metrics":{"baseScore":` + v + `}}]` },
	}
	for _, c := range cases {
		base, err := Parse(c.format, []byte(fmt.Sprintf(c.tmpl, "")))
		if err != nil {
			t.Fatalf("%s base: %v", c.format, err)
		}
		for v, want := range map[string]string{`"N/A"`: "", `1e400`: "", `null`: "", `{}`: "", `11`: "", `0`: `"cvss":0`, `7.5`: `"cvss":7.5`} {
			r, err := Parse(c.format, []byte(fmt.Sprintf(c.tmpl, fields[c.format](v))))
			if err != nil {
				t.Errorf("%s score %s rejected the report: %v", c.format, v, err)
				continue
			}
			if got, w := legacyJSON(t, r), legacyJSON(t, base); got != w {
				t.Errorf("%s score %s changed legacy keys:\n got %s\nwant %s", c.format, v, got, w)
			}
			wire := vulnWire(t, r)
			if want == "" && strings.Contains(wire, `"cvss"`) || want != "" && !strings.Contains(wire, want) {
				t.Errorf("%s score %s: vulnerabilities %s, want cvss %q", c.format, v, wire, want)
			}
		}
	}
}
