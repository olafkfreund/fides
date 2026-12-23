package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fides/pkg/auth"
	"fides/pkg/db"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// The backfill must see rows under forced RLS when run by the table owner, as
// on a managed Postgres without a superuser.
func TestIntegrationFindingsBackfill(t *testing.T) {
	f := newRouteAuthFixture(t)
	files, err := filepath.Glob("../db/migrations/*_vulnerability_findings.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("findings migration: %v %v", files, err)
	}
	migration, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApplyRLS(t.Context(), f.pool); err != nil {
		t.Fatal(err)
	}
	org, sha := f.own["org"], f.own["sha"]
	mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1,$2,$3,'seed','file')`,
		sha, org, f.own["trail"])
	att1, att2 := uuid.NewString(), uuid.NewString()
	for _, id := range []string{att1, att2} {
		mustExec(t, f.pool, `INSERT INTO attestations (id, trail_id, name, type_name, payload) VALUES ($1,$2,'scan','trivy','{}')`,
			id, f.own["trail"])
	}
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := older.AddDate(0, 1, 0)
	const insert = `INSERT INTO artifact_vulnerabilities (org_id, artifact_sha256, attestation_id, cve_id, severity, source, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`
	mustExec(t, f.pool, insert, org, sha, att1, "CVE-2021-44228", "ERROR", "trivy", older)
	mustExec(t, f.pool, insert, org, sha, att2, "CVE-2021-44228", "CRITICAL", "trivy", newer)
	mustExec(t, f.pool, insert, org, sha, att1, "CVE-2022-0001", "", "", older)
	mustExec(t, f.pool, `DELETE FROM vulnerability_findings`)

	var schema string
	if err := f.pool.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	role := pq.QuoteIdentifier("findings_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	mustExec(t, f.pool, "CREATE ROLE "+role+" NOSUPERUSER NOBYPASSRLS")
	t.Cleanup(func() {
		for _, q := range []string{"REASSIGN OWNED BY " + role + " TO CURRENT_USER", "DROP OWNED BY " + role, "DROP ROLE " + role} {
			if _, err := f.pool.Exec(q); err != nil {
				t.Errorf("drop fixture role: %v", err)
			}
		}
	})
	qs := pq.QuoteIdentifier(schema)
	for _, q := range []string{
		"GRANT USAGE, CREATE ON SCHEMA " + qs + " TO " + role,
		"GRANT SELECT ON organizations, artifacts, attestations TO " + role,
		"GRANT SELECT, INSERT ON vuln_match_orgs TO " + role, // the 0043 register trigger
		"ALTER TABLE artifact_vulnerabilities OWNER TO " + role,
		"ALTER TABLE vulnerability_findings OWNER TO " + role,
	} {
		mustExec(t, f.pool, q)
	}
	tx, err := f.pool.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, q := range []string{"SET LOCAL ROLE " + role, string(migration), string(migration)} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	assertRecordingCount(t, f, 2, `SELECT count(*) FROM vulnerability_findings`)
	var severity, source, attestation string
	var first, last time.Time
	if err := f.pool.QueryRow(`SELECT severity, source, attestation_id, first_seen_at, last_seen_at
		FROM vulnerability_findings WHERE vuln_id = 'CVE-2021-44228'`).Scan(&severity, &source, &attestation, &first, &last); err != nil {
		t.Fatal(err)
	}
	if severity != "CRITICAL" || source != "trivy" || attestation != att2 || !first.Equal(older) || !last.Equal(newer) {
		t.Fatalf("merged row = %s %s %s %v %v", severity, source, attestation, first, last)
	}
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings
		WHERE vuln_id = 'CVE-2022-0001' AND source = 'unknown' AND severity = 'UNKNOWN'`)
	assertRecordingCount(t, f, 2, `SELECT count(*) FROM pg_class
		WHERE oid IN ('artifact_vulnerabilities'::regclass, 'vulnerability_findings'::regclass) AND relforcerowsecurity`)
}

// The chart's pre-upgrade seed job runs schema-rls.sql before the new server
// has migrated, so a listed table may not exist yet.
func TestIntegrationFindingsRLSBeforeMigration(t *testing.T) {
	f := newRouteAuthFixture(t)
	mustExec(t, f.pool, `DROP TABLE vulnerability_findings`)
	rls, err := os.ReadFile("../../schema-rls.sql")
	if err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := f.pool.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	conn, err := f.pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Without public, so a shared copy of the table cannot hide the case.
	if _, err := conn.ExecContext(t.Context(), "SET search_path TO "+pq.QuoteIdentifier(schema)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(t.Context(), string(rls)); err != nil {
		t.Fatal(err)
	}
}

// findingsFixture owns an artifact and posts trivy attestations for it.
func findingsFixture(t *testing.T) (*routeAuthFixture, func(key, payload string)) {
	t.Helper()
	f := newRouteAuthFixture(t)
	mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1,$2,$3,'seed','file')`,
		f.own["sha"], f.own["org"], f.own["trail"])
	return f, func(key, payload string) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"trail_id": f.own["trail"], "artifact_sha256": f.own["sha"],
			"name": "scan", "type_name": "trivy", "payload": payload})
		if err != nil {
			t.Fatal(err)
		}
		rec := postRecording(f.handler, "/api/v1/attestations", key,
			"application/json", strings.NewReader(string(body)), f.sessions[auth.RoleWriter])
		expectRecording(t, rec, http.StatusCreated)
	}
}

func TestIntegrationFindingsFromStructuredPayload(t *testing.T) {
	f, post := findingsFixture(t)
	post("", `{"vulnerabilities":[
		{"id":"CVE-2024-0001","aliases":["GHSA-x"],"package":"openssl","purl":"pkg:apk/openssl@1","installed":"1","fixed":"2","severity":"CRITICAL","cvss":9.8,"rule":"r"},
		{"id":"CVE-2024-0002","severity":"LOW","cvss":0}]}`)
	assertRecordingCount(t, f, 2, `SELECT count(*) FROM vulnerability_findings`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings WHERE org_id = $1 AND artifact_sha256 = $2
		AND vuln_id = 'CVE-2024-0001' AND aliases = ARRAY['GHSA-x'] AND package_name = 'openssl' AND package_purl = 'pkg:apk/openssl@1'
		AND installed_version = '1' AND fixed_version = '2' AND severity = 'CRITICAL' AND cvss = 9.8 AND rule_id = 'r'
		AND source = 'trivy' AND status = 'open' AND attestation_id IS NOT NULL`, f.own["org"], f.own["sha"])
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings WHERE vuln_id = 'CVE-2024-0002' AND cvss = 0`)
}

func TestIntegrationFindingsSameCVETwoPackages(t *testing.T) {
	f, post := findingsFixture(t)
	post("", `{"vulnerabilities":[{"id":"CVE-2024-0001","package":"a","severity":"HIGH"},{"id":"CVE-2024-0001","package":"b","severity":"HIGH"}]}`)
	assertRecordingCount(t, f, 2, `SELECT count(*) FROM vulnerability_findings WHERE vuln_id = 'CVE-2024-0001'`)
}

func TestIntegrationFindingsNonCVEId(t *testing.T) {
	f, post := findingsFixture(t)
	post("", `{"vulnerabilities":[{"id":"SNYK-JS-X-1","aliases":["CVE-2024-0001"],"severity":"high"}]}`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings
		WHERE vuln_id = 'SNYK-JS-X-1' AND aliases = ARRAY['CVE-2024-0001'] AND severity = 'HIGH' AND cvss IS NULL`)
}

func TestIntegrationFindingsLegacyPayload(t *testing.T) {
	f, post := findingsFixture(t)
	post("", `{"findings":["HIGH: CVE-2021-44228"]}`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings WHERE vuln_id = 'CVE-2021-44228' AND severity = 'HIGH'`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM artifact_vulnerabilities WHERE cve_id = 'CVE-2021-44228'`)
}

func TestIntegrationFindingsReplayIdempotent(t *testing.T) {
	f, post := findingsFixture(t)
	const payload = `{"vulnerabilities":[{"id":"CVE-2024-0001","severity":"HIGH"}]}`
	seen := func() (first, last time.Time) {
		t.Helper()
		if err := f.pool.QueryRow(`SELECT first_seen_at, last_seen_at FROM vulnerability_findings`).Scan(&first, &last); err != nil {
			t.Fatal(err)
		}
		return
	}
	post("", payload)
	first1, last1 := seen()
	post("", payload)
	first2, last2 := seen()
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings`)
	if !first2.Equal(first1) || !last2.After(last1) {
		t.Fatalf("first %v -> %v, last %v -> %v", first1, first2, last1, last2)
	}
}

func TestIntegrationFindingsOversizedValues(t *testing.T) {
	f, post := findingsFixture(t)
	long := strings.Repeat("é", 1000)
	post(uuid.NewString(), `{"vulnerabilities":[{"id":"`+long[:600]+`","aliases":["`+long+`"],"package":"`+long+`","purl":"`+long+
		`","installed":"`+long+`","fixed":"`+long+`","rule":"`+long+`","severity":"banana-severity","cvss":1000}]}`)
	assertRecordingCount(t, f, 1, `SELECT count(*) FROM vulnerability_findings WHERE octet_length(vuln_id) <= 128
		AND octet_length(package_purl) <= 512 AND severity = 'UNKNOWN' AND cvss IS NULL`)
}

func TestIntegrationFindingsTenantIsolation(t *testing.T) {
	f, post := findingsFixture(t)
	if err := db.ApplyRLS(t.Context(), f.pool); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIDES_RLS_ENABLED", "true")
	post(uuid.NewString(), `{"vulnerabilities":[{"id":"CVE-2024-0001","severity":"HIGH"}]}`)
	const insert = `INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id, source) VALUES ($1,$2,$3,'trivy')`
	mustExec(t, f.pool, insert, f.other["org"], f.own["sha"], "CVE-2024-0001")
	// One row per org, or the isolation assertions below prove nothing.
	assertRecordingCount(t, f, 2, `SELECT count(*) FROM vulnerability_findings`)

	var schema string
	if err := f.pool.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	role := pq.QuoteIdentifier("findings_" + strings.ReplaceAll(uuid.NewString(), "-", ""))
	tx, err := f.pool.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() // also drops the role
	for _, q := range []string{
		"CREATE ROLE " + role + " NOSUPERUSER NOBYPASSRLS",
		"GRANT USAGE ON SCHEMA " + pq.QuoteIdentifier(schema) + " TO " + role,
		"GRANT SELECT, INSERT ON vulnerability_findings TO " + role,
		"SET LOCAL ROLE " + role,
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(`SELECT set_config('app.current_org', $1, true)`, f.other["org"]); err != nil {
		t.Fatal(err)
	}
	var visible, foreign int
	if err := tx.QueryRow(`SELECT count(*), count(*) FILTER (WHERE org_id = $1) FROM vulnerability_findings`, f.own["org"]).
		Scan(&visible, &foreign); err != nil || visible != 1 || foreign != 0 {
		t.Fatalf("other tenant sees %d rows, %d foreign, err = %v", visible, foreign, err)
	}
	_, err = tx.Exec(insert, f.own["org"], f.own["sha"], "CVE-2024-0002")
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("cross-tenant insert: %v", err)
	}
}
