package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"fides/pkg/auth"
	"fides/pkg/evidence"
)

// TestCVEImpactIndexWithVEX exercises the full slice: extract CVEs from a
// vuln-scan payload -> query which environments run the affected artifact ->
// suppress with a VEX not_affected statement.
func TestCVEImpactIndexWithVEX(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the CVE impact integration test")
	}
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Closed via Cleanup, not defer: deferred calls run before any t.Cleanup,
	// so `defer pool.Close()` closed the pool before the cleanups below could
	// use it. Registered here so LIFO runs it last.
	t.Cleanup(func() { pool.Close() })
	schema, _ := os.ReadFile(filepath.Join("..", "..", "schema.sql"))
	if _, err := pool.Exec(string(schema)); err != nil {
		t.Fatalf("schema: %v", err)
	}
	for _, m := range []string{"0012_sbom_components.sql", "0018_vulnerabilities_vex.sql"} {
		mig, _ := os.ReadFile(filepath.Join("..", "db", "migrations", m))
		if _, err := pool.Exec(string(mig)); err != nil {
			t.Fatalf("migration %s: %v", m, err)
		}
	}
	applyVEXMigrations(t, pool)

	org, flow, trail := uuid.New(), uuid.New(), uuid.New()
	sha := "a1b2c3d4e5f6"
	envID, snapID, attID := uuid.New(), uuid.New(), uuid.New()
	cve := "CVE-2021-44228"

	mustExec(t, pool, `INSERT INTO organizations (id,name) VALUES ($1,$2)`, org, "o-"+org.String()[:8])
	mustExec(t, pool, `INSERT INTO flows (id,org_id,name,description) VALUES ($1,$2,'f','')`, flow, org)
	mustExec(t, pool, `INSERT INTO trails (id,flow_id,name,git_commit) VALUES ($1,$2,'t','abc')`, trail, flow)
	mustExec(t, pool, `INSERT INTO artifacts (sha256,org_id,trail_id,name,type) VALUES ($1,$2,$3,'app','docker')`, sha, org, trail)
	mustExec(t, pool, `INSERT INTO attestations (id,trail_id,artifact_sha256,name,type_name,payload) VALUES ($1,$2,$3,'scan','trivy','{}')`, attID, trail, sha)
	// Artifact is running in a prod environment.
	mustExec(t, pool, `INSERT INTO environments (id,org_id,name,type) VALUES ($1,$2,'prod','k8s')`, envID, org)
	mustExec(t, pool, `INSERT INTO environment_snapshots (id,environment_id) VALUES ($1,$2)`, snapID, envID)
	mustExec(t, pool, `INSERT INTO snapshot_artifacts (id,snapshot_id,artifact_sha256,service_name,runtime_digest) VALUES ($1,$2,$3,'app','sha256:xyz')`, uuid.New(), snapID, sha)
	t.Cleanup(func() { pool.Exec(`DELETE FROM organizations WHERE id=$1`, org) })

	// A DIFFERENT tenant runs the SAME (globally-keyed) artifact sha in its own
	// environment. Org A's impact query must never surface Org B's environment.
	orgB, envB, snapB := uuid.New(), uuid.New(), uuid.New()
	mustExec(t, pool, `INSERT INTO organizations (id,name) VALUES ($1,$2)`, orgB, "b-"+orgB.String()[:8])
	mustExec(t, pool, `INSERT INTO environments (id,org_id,name,type) VALUES ($1,$2,'other-tenant-prod','k8s')`, envB, orgB)
	mustExec(t, pool, `INSERT INTO environment_snapshots (id,environment_id) VALUES ($1,$2)`, snapB, envB)
	mustExec(t, pool, `INSERT INTO snapshot_artifacts (id,snapshot_id,artifact_sha256,service_name,runtime_digest) VALUES ($1,$2,$3,'app','sha256:xyz')`, uuid.New(), snapB, sha)
	t.Cleanup(func() { pool.Exec(`DELETE FROM organizations WHERE id=$1`, orgB) })

	s := &Server{DB: pool}
	ctx := auth.WithPrincipal(context.Background(), &auth.Principal{OrgID: org, Role: auth.RoleAdmin, Kind: "session"})

	// Extract CVEs from a trivy-style findings payload.
	payload := `{"findings":["CRITICAL: ` + cve + `","HIGH: CVE-2020-0001"]}`
	if err := s.persistVulnerabilities(ctx, org, sha, attID, "trivy", payload); err != nil {
		t.Fatalf("persistVulnerabilities: %v", err)
	}

	// Impact query: artifact affected, running in prod, nothing suppressed.
	got := impact(t, s, ctx, cve)
	if got.AffectedCount != 1 || got.DeployedCount != 1 || got.Suppressed != 0 {
		t.Fatalf("pre-VEX impact = %+v, want affected=1 deployed=1 suppressed=0", got)
	}
	if len(got.Artifacts) != 1 || len(got.Artifacts[0].Environments) != 1 ||
		got.Artifacts[0].Environments[0].Environment != "prod" || got.Artifacts[0].Severity != "CRITICAL" {
		t.Fatalf("impact artifacts = %+v, want prod/CRITICAL", got.Artifacts)
	}

	// Record an org-wide not_affected VEX statement for the CVE.
	body := `{"cve":"` + cve + `","status":"not_affected","justification":"not reachable"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/vex", strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	s.handleRecordVEX(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("record vex: %d %s", rec.Code, rec.Body.String())
	}

	// Now the CVE is suppressed: no affected artifacts, one suppressed.
	got = impact(t, s, ctx, cve)
	if got.AffectedCount != 0 || got.Suppressed != 1 {
		t.Fatalf("post-VEX impact = %+v, want affected=0 suppressed=1", got)
	}
}

type impactResp struct {
	AffectedCount int `json:"affected_artifact_count"`
	DeployedCount int `json:"deployed_artifact_count"`
	Suppressed    int `json:"vex_suppressed_count"`
	Artifacts     []struct {
		Severity     string `json:"severity"`
		Environments []struct {
			Environment string `json:"environment"`
		} `json:"environments"`
	} `json:"affected_artifacts"`
}

// TestImpactPurlVEXSuppression checks that a not_affected VEX scoped to a
// component purl suppresses the CVE for an artifact whose SBOM contains that
// component (#310).
func TestImpactPurlVEXSuppression(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the purl VEX test")
	}
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Closed via Cleanup, not defer: deferred calls run before any t.Cleanup,
	// so `defer pool.Close()` closed the pool before the cleanups below could
	// use it. Registered here so LIFO runs it last.
	t.Cleanup(func() { pool.Close() })
	schema, _ := os.ReadFile(filepath.Join("..", "..", "schema.sql"))
	if _, err := pool.Exec(string(schema)); err != nil {
		t.Fatalf("schema: %v", err)
	}
	for _, m := range []string{"0012_sbom_components.sql", "0018_vulnerabilities_vex.sql"} {
		mig, _ := os.ReadFile(filepath.Join("..", "db", "migrations", m))
		if _, err := pool.Exec(string(mig)); err != nil {
			t.Fatalf("migration %s: %v", m, err)
		}
	}
	applyVEXMigrations(t, pool)

	org, flow, trail := uuid.New(), uuid.New(), uuid.New()
	sha := "beadfeed1234"
	purl := "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
	cve := "CVE-2021-44228"
	mustExec(t, pool, `INSERT INTO organizations (id,name) VALUES ($1,$2)`, org, "o-"+org.String()[:8])
	mustExec(t, pool, `INSERT INTO flows (id,org_id,name,description) VALUES ($1,$2,'f','')`, flow, org)
	mustExec(t, pool, `INSERT INTO trails (id,flow_id,name,git_commit) VALUES ($1,$2,'t','abc')`, trail, flow)
	mustExec(t, pool, `INSERT INTO artifacts (sha256,org_id,trail_id,name,type) VALUES ($1,$2,$3,'app','docker')`, sha, org, trail)
	// The artifact's SBOM contains the vulnerable component.
	mustExec(t, pool, `INSERT INTO sbom_components (id,org_id,artifact_sha256,name,version,purl) VALUES ($1,$2,$3,'log4j-core','2.14.1',$4)`, uuid.New(), org, sha, purl)
	mustExec(t, pool, `INSERT INTO artifact_vulnerabilities (id,org_id,artifact_sha256,cve_id,severity,source) VALUES ($1,$2,$3,$4,'CRITICAL','trivy')`, uuid.New(), org, sha, cve)
	t.Cleanup(func() { pool.Exec(`DELETE FROM organizations WHERE id=$1`, org) })

	s := &Server{DB: pool}
	ctx := auth.WithPrincipal(context.Background(), &auth.Principal{OrgID: org, Role: auth.RoleAdmin, Kind: "session"})

	// Before VEX: the artifact is affected.
	if got := impact(t, s, ctx, cve); got.AffectedCount != 1 {
		t.Fatalf("pre-VEX affected = %d, want 1", got.AffectedCount)
	}

	// A purl-scoped not_affected VEX suppresses it (the artifact isn't named).
	// Stored as before #587; the migration moves it to subcomponent.
	mustExec(t, pool, `INSERT INTO vex_statements (id,org_id,cve_id,product,status,justification) VALUES ($1,$2,$3,$4,'not_affected','lookup disabled')`, uuid.New(), org, cve, purl)
	applyVEXMigrations(t, pool)
	for _, v2 := range []string{"", "true"} {
		t.Setenv("FIDES_VEX_V2_ENABLED", v2)
		got := impact(t, s, ctx, cve)
		if got.AffectedCount != 0 || got.Suppressed != 1 {
			t.Fatalf("post-purl-VEX impact (v2=%q) = %+v, want affected=0 suppressed=1", v2, got)
		}
	}
}

// applyVEXMigrations adds what the VEX readers need on top of schema.sql.
func applyVEXMigrations(t *testing.T, pool *sql.DB) {
	t.Helper()
	for _, glob := range []string{"*_vulnerability_findings.sql", "*_vex_subcomponent.sql"} {
		mustExec(t, pool, readMigration(t, glob))
	}
}

func impact(t *testing.T, s *Server, ctx context.Context, cve string) impactResp {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/impact?cve="+cve, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	s.handleImpact(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("impact: %d %s", rec.Code, rec.Body.String())
	}
	var out impactResp
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode impact: %v", err)
	}
	return out
}

// TestGrypeImpactIngestIntegration: a grype attestation recorded with an
// artifact SHA reaches the CVE impact index on ingest, like trivy (#581).
func TestGrypeImpactIngestIntegration(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the grype ingest integration test")
	}
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	schema, _ := os.ReadFile(filepath.Join("..", "..", "schema.sql"))
	if _, err := pool.Exec(string(schema)); err != nil {
		t.Fatalf("schema: %v", err)
	}
	applyAttestationValidationMigration(t, pool)
	for _, m := range []string{"0012_sbom_components.sql", "0018_vulnerabilities_vex.sql"} {
		mig, _ := os.ReadFile(filepath.Join("..", "db", "migrations", m))
		if _, err := pool.Exec(string(mig)); err != nil {
			t.Fatalf("migration %s: %v", m, err)
		}
	}
	applyVEXMigrations(t, pool)

	org, flow, trail := uuid.New(), uuid.New(), uuid.New()
	sha := strings.Repeat("ab", 32)
	mustExec(t, pool, `INSERT INTO organizations (id,name) VALUES ($1,$2)`, org, "o-"+org.String()[:8])
	mustExec(t, pool, `INSERT INTO flows (id,org_id,name,description) VALUES ($1,$2,'f','')`, flow, org)
	mustExec(t, pool, `INSERT INTO trails (id,flow_id,name) VALUES ($1,$2,'t')`, trail, flow)
	mustExec(t, pool, `INSERT INTO artifacts (sha256,org_id,trail_id,name,type) VALUES ($1,$2,$3,'app','docker')`, sha, org, trail)
	t.Cleanup(func() { pool.Exec(`DELETE FROM organizations WHERE id=$1`, org) })

	result, err := evidence.Parse("grype", []byte(`{"matches":[{"vulnerability":{"id":"CVE-2024-77001","severity":"High"},"artifact":{"name":"acme-lib","version":"1.0.0"}}]}`))
	if err != nil {
		t.Fatalf("parse grype: %v", err)
	}
	payload, _ := json.Marshal(result)
	body, _ := json.Marshal(reportAttestationReq{TrailID: trail.String(), ArtifactSHA256: sha, Name: "scan", TypeName: "grype", Payload: string(payload)})
	ctx := auth.WithPrincipal(context.Background(), &auth.Principal{OrgID: org, Role: auth.RoleAdmin, Kind: "session"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/attestations", bytes.NewReader(body)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	(&Server{DB: pool}).handleReportAttestation(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("record grype attestation: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := pool.QueryRow(`SELECT count(*) FROM artifact_vulnerabilities WHERE org_id=$1 AND artifact_sha256=$2 AND cve_id='CVE-2024-77001'`, org, sha).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("artifact_vulnerabilities rows for the grype CVE = %d, want 1", n)
	}
}
