package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"fides/pkg/auth"
	"fides/pkg/db"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

func readMigration(t *testing.T, glob string) string {
	t.Helper()
	files, err := filepath.Glob("../db/migrations/" + glob)
	if err != nil || len(files) != 1 {
		t.Fatalf("migration %s: %v %v", glob, files, err)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The data move must see rows under forced RLS when run by the table owner.
func TestIntegrationVEXSubcomponentBackfill(t *testing.T) {
	f := newRouteAuthFixture(t)
	migration := readMigration(t, "*_vex_subcomponent.sql")
	if err := db.ApplyRLS(t.Context(), f.pool); err != nil {
		t.Fatal(err)
	}
	org, sha := f.own["org"], f.own["sha"]
	const purl = "pkg:npm/lodash@4.17.20"
	const insert = `INSERT INTO vex_statements (org_id, cve_id, product, status) VALUES ($1,$2,$3,'not_affected')`
	mustExec(t, f.pool, insert, org, "CVE-BACKFILL-PURL", purl)
	mustExec(t, f.pool, insert, org, "CVE-BACKFILL-SHA", sha)

	var schema string
	if err := f.pool.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	role := pq.QuoteIdentifier("vex_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	mustExec(t, f.pool, "CREATE ROLE "+role+" NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() {
		for _, q := range []string{"REASSIGN OWNED BY " + role + " TO CURRENT_USER", "DROP OWNED BY " + role, "DROP ROLE " + role} {
			if _, err := f.pool.Exec(q); err != nil {
				t.Errorf("drop fixture role: %v", err)
			}
		}
	})
	mustExec(t, f.pool, "GRANT USAGE, CREATE ON SCHEMA "+pq.QuoteIdentifier(schema)+" TO "+role)
	mustExec(t, f.pool, "GRANT SELECT ON organizations TO "+role)
	mustExec(t, f.pool, "ALTER TABLE vex_statements OWNER TO "+role)
	tx, err := f.pool.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, q := range []string{"SET LOCAL ROLE " + role, migration, migration} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vex_statements
		WHERE cve_id = 'CVE-BACKFILL-PURL' AND product = '' AND subcomponent = '`+purl+`' AND source = 'api'`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vex_statements
		WHERE cve_id = 'CVE-BACKFILL-SHA' AND product = '`+sha+`' AND subcomponent = ''`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM pg_class
		WHERE oid = 'vex_statements'::regclass AND relforcerowsecurity`)
}

const (
	vexLodash   = "pkg:npm/lodash@4.17.20"
	vexMinimist = "pkg:npm/minimist@1.2.0"
)

type vexStmt struct{ product, sub, status string }

func newVEXFixture(t *testing.T) *routeAuthFixture {
	t.Helper()
	f := newRouteAuthFixture(t)
	mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1,$2,$3,'A','docker')`,
		f.own["sha"], f.own["org"], f.own["trail"])
	return f
}

func (f *routeAuthFixture) finding(t *testing.T, id, purl, name string, aliases ...string) {
	t.Helper()
	mustExec(t, f.pool, `INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id, aliases, package_name, package_purl, source)
		VALUES ($1,$2,$3,$4,$5,$6,'trivy')`, f.own["org"], f.own["sha"], id, pq.Array(append([]string{}, aliases...)), name, purl)
}

func (f *routeAuthFixture) legacy(t *testing.T, cve string) {
	t.Helper()
	mustExec(t, f.pool, `INSERT INTO artifact_vulnerabilities (org_id, artifact_sha256, cve_id, severity, source)
		VALUES ($1,$2,$3,'HIGH','trivy')`, f.own["org"], f.own["sha"], cve)
}

// vex inserts statements with rising created_at.
func (f *routeAuthFixture) vex(t *testing.T, org, cve string, stmts ...vexStmt) {
	t.Helper()
	base := time.Now().Add(-time.Hour)
	for i, s := range stmts {
		mustExec(t, f.pool, `INSERT INTO vex_statements (org_id, cve_id, product, subcomponent, status, created_at)
			VALUES ($1,$2,$3,$4,$5,$6)`, org, cve, s.product, s.sub, s.status, base.Add(time.Duration(i)*time.Minute))
	}
}

func (f *routeAuthFixture) shownFindings(t *testing.T, id string) []string {
	t.Helper()
	rows, err := f.pool.Query(`SELECT vf.package_name FROM vulnerability_findings vf
		WHERE vf.org_id = $1 AND vf.vuln_id = $2 AND NOT EXISTS (`+vexSuppressesFinding+`) ORDER BY 1`, f.own["org"], id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *routeAuthFixture) legacyShown(t *testing.T, cve string) bool {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(`SELECT count(*) FROM artifact_vulnerabilities av
		WHERE av.org_id = $1 AND av.cve_id = $2 AND NOT EXISTS (`+vexSuppresses()+`)`, f.own["org"], cve).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// The spec's worked examples, plus fixed, qualifiers and ties.
func TestIntegrationVEXWinner(t *testing.T) {
	t.Setenv("FIDES_VEX_V2_ENABLED", "true")
	f := newVEXFixture(t)
	org, a, b := f.own["org"], f.own["sha"], randSHA256()
	na, aff, fixed := "not_affected", "affected", "fixed"
	both := []string{"lodash", "minimist"}
	cases := []struct {
		name  string
		stmts []vexStmt
		shown []string
	}{
		{"org-superseded-by-affected", []vexStmt{{status: na}, {status: aff}}, both},
		{"org-superseded-by-fixed", []vexStmt{{status: aff}, {status: fixed}}, []string{}},
		{"component", []vexStmt{{sub: vexLodash, status: na}}, []string{"minimist"}},
		{"artifact-beats-org", []vexStmt{{status: na}, {product: a, status: aff}}, both},
		{"artifact-beats-later-org", []vexStmt{{product: a, status: aff}, {status: na}}, both},
		{"component-beats-org", []vexStmt{{status: na}, {sub: vexLodash, status: aff}}, []string{"lodash"}},
		{"artifact-component", []vexStmt{{product: a, sub: vexLodash, status: na}, {product: a, status: aff}}, []string{"minimist"}},
		{"other-artifact", []vexStmt{{product: b, status: na}}, both},
		{"versionless", []vexStmt{{sub: "pkg:npm/lodash", status: na}}, []string{"minimist"}},
		{"other-version", []vexStmt{{sub: "pkg:npm/lodash@1.0.0", status: na}}, both},
	}
	for _, c := range cases {
		cve := "CVE-" + c.name
		f.finding(t, cve, vexLodash, "lodash")
		f.finding(t, cve, vexMinimist+"?arch=x#sub", "minimist")
		f.legacy(t, cve)
		f.vex(t, org, cve, c.stmts...)
		if got := f.shownFindings(t, cve); !slices.Equal(got, c.shown) {
			t.Errorf("%s: shown findings = %v, want %v", c.name, got, c.shown)
		}
		if got := f.legacyShown(t, cve); got != (len(c.shown) > 0) {
			t.Errorf("%s: legacy shown = %v, want %v", c.name, got, len(c.shown) > 0)
		}
	}

	// Equal timestamps: the finding shows.
	f.finding(t, "CVE-tie", vexLodash, "lodash")
	at := time.Now()
	for _, status := range []string{aff, na, fixed} {
		mustExec(t, f.pool, `INSERT INTO vex_statements (org_id, cve_id, status, created_at) VALUES ($1,'CVE-tie',$2,$3)`, org, status, at)
	}
	if got := f.shownFindings(t, "CVE-tie"); len(got) != 1 {
		t.Errorf("tie: shown = %v", got)
	}

	// A finding purl with qualifiers matches a versionless statement.
	f.finding(t, "CVE-qual", "pkg:deb/debian/zlib@1.2?arch=amd64", "zlib")
	f.vex(t, org, "CVE-qual", vexStmt{sub: "pkg:deb/debian/zlib", status: na})
	if got := f.shownFindings(t, "CVE-qual"); len(got) != 0 {
		t.Errorf("qualifiers: shown = %v", got)
	}

	// A statement on an alias applies.
	f.finding(t, "GHSA-y", vexLodash, "lodash", "CVE-alias")
	f.vex(t, org, "CVE-alias", vexStmt{status: na})
	if got := f.shownFindings(t, "GHSA-y"); len(got) != 0 {
		t.Errorf("alias: shown = %v", got)
	}

	// Another tenant's statement changes nothing.
	f.finding(t, "CVE-tenant", vexLodash, "lodash")
	f.legacy(t, "CVE-tenant")
	f.vex(t, f.other["org"], "CVE-tenant", vexStmt{status: na}, vexStmt{product: a, status: na})
	if got := f.shownFindings(t, "CVE-tenant"); len(got) != 1 || !f.legacyShown(t, "CVE-tenant") {
		t.Errorf("tenant: shown = %v", got)
	}

	// Without findings, or with a purl-less finding, the SBOM decides (#310).
	mustExec(t, f.pool, `INSERT INTO sbom_components (org_id, artifact_sha256, name, version, purl) VALUES ($1,$2,'lodash','4.17.20',$3)`, org, a, vexLodash)
	f.legacy(t, "CVE-sbom")
	f.vex(t, org, "CVE-sbom", vexStmt{sub: vexLodash, status: na})
	if f.legacyShown(t, "CVE-sbom") {
		t.Error("sbom: legacy row without findings not suppressed")
	}
	f.finding(t, "CVE-nopurl", "", "lodash")
	f.vex(t, org, "CVE-nopurl", vexStmt{sub: "pkg:npm/lodash", status: na})
	if got := f.shownFindings(t, "CVE-nopurl"); len(got) != 0 {
		t.Errorf("purl-less finding: shown = %v", got)
	}
}

type vexReport struct {
	Affected   *int           `json:"affected_artifact_count"`
	Reportable *int           `json:"reportable_count"`
	Suppressed int            `json:"vex_suppressed_count"`
	Preview    map[string]int `json:"vex_v2_preview"`
}

func (f *routeAuthFixture) report(t *testing.T, h http.HandlerFunc, url string) vexReport {
	t.Helper()
	ctx := auth.WithPrincipal(t.Context(), &auth.Principal{OrgID: uuid.MustParse(f.own["org"]), Role: auth.RoleAdmin, Kind: "session"})
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, url, nil).WithContext(ctx))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", url, rec.Code, rec.Body.String())
	}
	var out vexReport
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Switch off keeps today's answers and previews v2; on, both reports agree.
func TestIntegrationVEXSwitchAndReports(t *testing.T) {
	f := newVEXFixture(t)
	org := f.own["org"]
	f.legacy(t, "CVE-old")
	f.vex(t, org, "CVE-old", vexStmt{status: "not_affected"}, vexStmt{status: "affected"})
	f.legacy(t, "CVE-fixed")
	f.vex(t, org, "CVE-fixed", vexStmt{status: "fixed"})

	check := func(cve string, affected, suppressed, hide, show int) {
		t.Helper()
		got := f.report(t, f.server.handleImpact, "/api/v1/impact?cve="+cve)
		if *got.Affected != affected || got.Suppressed != suppressed {
			t.Errorf("%s: impact = %d/%d, want %d/%d", cve, *got.Affected, got.Suppressed, affected, suppressed)
		}
		if hide < 0 {
			if got.Preview != nil {
				t.Errorf("%s: preview with the switch on: %v", cve, got.Preview)
			}
		} else if got.Preview["would_hide"] != hide || got.Preview["would_show"] != show {
			t.Errorf("%s: preview = %v, want %d/%d", cve, got.Preview, hide, show)
		}
	}
	cra := func(reportable, suppressed int, preview map[string]int) {
		t.Helper()
		got := f.report(t, f.server.handleCRAIncidents, "/api/v1/reports/cra-incidents")
		if *got.Reportable != reportable || got.Suppressed != suppressed || !maps.Equal(got.Preview, preview) {
			t.Errorf("cra = %d/%d %v, want %d/%d %v", *got.Reportable, got.Suppressed, got.Preview, reportable, suppressed, preview)
		}
	}
	t.Setenv("FIDES_VEX_V2_ENABLED", "")
	check("CVE-old", 0, 1, 0, 1)
	check("CVE-fixed", 1, 0, 1, 0)
	cra(1, 1, map[string]int{"would_hide": 1, "would_show": 1})
	t.Setenv("FIDES_VEX_V2_ENABLED", "true")
	check("CVE-old", 1, 0, -1, -1)
	check("CVE-fixed", 0, 1, -1, -1)
	cra(1, 1, nil)
}

func (f *routeAuthFixture) post(t *testing.T, path, body, role string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	f.sessions[role](req)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestIntegrationVEXRecordSubcomponent(t *testing.T) {
	f := newRouteAuthFixture(t)
	rec := f.post(t, "/api/v1/vex", `{"cve":"CVE-R1","product":" pkg:npm/lodash@4.17.20","status":"not_affected"}`, auth.RoleAdmin)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"warnings"`) {
		t.Fatalf("purl product: %d %s", rec.Code, rec.Body.String())
	}
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vex_statements
		WHERE cve_id = 'CVE-R1' AND product = '' AND subcomponent = $1 AND source = 'api'`, vexLodash)
	rec = f.post(t, "/api/v1/vex", `{"cve":"CVE-R2","product":"abc","subcomponent":"pkg:npm/lodash","status":"affected"}`, auth.RoleAdmin)
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), `"warnings"`) {
		t.Fatalf("subcomponent: %d %s", rec.Code, rec.Body.String())
	}
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vex_statements
		WHERE cve_id = 'CVE-R2' AND product = 'abc' AND subcomponent = 'pkg:npm/lodash'`)
	for name, body := range map[string]string{
		"both":              `{"cve":"CVE-BAD","product":"pkg:npm/a","subcomponent":"pkg:npm/b","status":"affected"}`,
		"long cve":          `{"cve":"` + strings.Repeat("C", 65) + `","status":"affected"}`,
		"long subcomponent": `{"cve":"CVE-BAD","subcomponent":"` + strings.Repeat("p", 513) + `","status":"affected"}`,
		"long purl product": `{"cve":"CVE-BAD","product":"pkg:` + strings.Repeat("p", 513) + `","status":"affected"}`,
	} {
		if rec := f.post(t, "/api/v1/vex", body, auth.RoleAdmin); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	assertRecordingCount(t, f, 0, `SELECT count(*) FROM vex_statements WHERE cve_id = 'CVE-BAD' OR length(cve_id) > 40`)
}

func TestIntegrationOpenVEXImport(t *testing.T) {
	f := newRouteAuthFixture(t)
	const path = "/api/v1/vex/openvex"
	hexA, hexB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-01-02T00:00:00Z","statements":[
	 {"vulnerability":{"name":"CVE-O1"},"status":"not_affected","impact_statement":"unused",
	  "products":[{"@id":"pkg:oci/a@sha256:` + hexA + `","subcomponents":[{"@id":"pkg:npm/x"},{"identifiers":{"purl":"pkg:npm/y"}}]},
	   {"identifiers":{"purl":"pkg:oci/b@sha256%3A` + strings.ToUpper(hexB) + `"}},
	   {"@id":"pkg:npm/nodigest@1"}]},
	 {"vulnerability":{"name":"CVE-O2"},"status":"fixed","justification":"patched","timestamp":"2026-02-03T00:00:00Z",
	  "products":[{"@id":"x@sha256:` + hexA + `"}]},
	 {"vulnerability":{"name":"CVE-O3"},"status":"affected","timestamp":"2999-01-01T00:00:00Z",
	  "products":[{"@id":"x@sha256:` + hexA + `"}]}]}`
	rec := f.post(t, path, doc, auth.RoleAdmin)
	var out struct {
		Imported int      `json:"imported"`
		Warnings []string `json:"warnings"`
	}
	if rec.Code != http.StatusCreated {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Imported != 5 || len(out.Warnings) != 2 {
		t.Fatalf("import = %+v %v, want 5 rows and 2 warnings", out, err)
	}
	const row = `SELECT count(*) FROM vex_statements WHERE org_id = $1 AND source = 'openvex'
		AND cve_id = $2 AND product = $3 AND subcomponent = $4 AND status = $5 AND justification = $6 AND `
	org := f.own["org"]
	for _, r := range [][]any{
		{"CVE-O1", hexA, "pkg:npm/x", "not_affected", "unused"},
		{"CVE-O1", hexA, "pkg:npm/y", "not_affected", "unused"},
		{"CVE-O1", hexB, "", "not_affected", "unused"},
	} {
		assertRecordingCount(t, f, 1, row+`created_at = '2026-01-02T00:00:00Z'`, append([]any{org}, r...)...)
	}
	assertRecordingCount(t, f, 1, row+`created_at = '2026-02-03T00:00:00Z'`, org, "CVE-O2", hexA, "", "fixed", "patched")
	assertRecordingCount(t, f, 1, row+`created_at <= now()`, org, "CVE-O3", hexA, "", "affected", "")

	// No timestamp anywhere means now; an empty warning list stays a list.
	rec = f.post(t, path, `{"statements":[{"vulnerability":{"name":"CVE-O4"},"status":"fixed","products":[{"@id":"x@sha256:`+hexA+`"}]}]}`, auth.RoleAdmin)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"warnings":[]`) {
		t.Fatalf("no warnings: %d %s", rec.Code, rec.Body.String())
	}
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vex_statements WHERE cve_id = 'CVE-O4' AND created_at > now() - interval '1 minute'`)
}

func TestIntegrationOpenVEXRefusals(t *testing.T) {
	f := newRouteAuthFixture(t)
	const path = "/api/v1/vex/openvex"
	product := `{"@id":"x@sha256:` + strings.Repeat("a", 64) + `"}`
	stmt := func(name, status, products string) string {
		return `{"vulnerability":{"name":"` + name + `"},"status":"` + status + `","products":[` + products + `]}`
	}
	good := stmt("CVE-BAD", "not_affected", product)
	doc := func(stmts ...string) string { return `{"statements":[` + strings.Join(stmts, ",") + `]}` }
	sub := func(s string) string {
		return stmt("CVE-BAD", "not_affected", strings.TrimSuffix(product, "}")+`,"subcomponents":[`+s+`]}`)
	}
	for name, body := range map[string]string{
		"not json":            `nope`,
		"trailing data":       doc(good) + `x`,
		"no statements":       `{"statements":[]}`,
		"empty name":          doc(good, stmt(" ", "fixed", product)),
		"long name":           doc(good, stmt(strings.Repeat("C", 65), "fixed", product)),
		"unknown status":      doc(good, stmt("CVE-BAD", "maybe", product)),
		"no products":         doc(good, stmt("CVE-BAD", "fixed", "")),
		"product without id":  doc(good, stmt("CVE-BAD", "fixed", `{}`)),
		"subcomponent no id":  doc(good, sub(`{}`)),
		"skipped product sub": doc(good, stmt("CVE-BAD", "fixed", `{"@id":"pkg:npm/a","subcomponents":[{}]}`)),
		"long subcomponent":   doc(good, sub(`{"@id":"`+strings.Repeat("p", 513)+`"}`)),
		"bad timestamp":       `{"timestamp":"yesterday","statements":[` + good + `]}`,
		"over 10000 rows":     doc(stmt("CVE-BAD", "fixed", strings.Repeat(product+",", 10000)+product)),
		"over 5 MiB":          doc(good) + strings.Repeat(" ", 5<<20),
	} {
		if rec := f.post(t, path, body, auth.RoleAdmin); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %.200s", name, rec.Code, rec.Body.String())
		}
	}
	if rec := f.post(t, path, doc(good), auth.RoleWriter); rec.Code != http.StatusForbidden {
		t.Errorf("non-admin: %d", rec.Code)
	}
	assertRecordingCount(t, f, 0, `SELECT count(*) FROM vex_statements WHERE source = 'openvex'`)
}
