package api

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// cveRe matches CVE identifiers (e.g. CVE-2021-44228) anywhere in a string.
var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// vulnScanTypes are the attestation type_names whose payloads carry CVE findings.
var vulnScanTypes = map[string]bool{"trivy": true, "snyk": true, "sarif": true, "grype": true}

// persistVulnerabilities extracts CVE IDs from a vulnerability-scan attestation
// payload (trivy/snyk/sarif/grype, see pkg/evidence) and stores them linked to the
// artifact, powering the CVE->environment impact query. CVEs otherwise live
// only as findings[] strings in the payload. Reports without that shape are
// still retained as attestations.
func (s *Server) persistVulnerabilities(ctx context.Context, orgID uuid.UUID, artifactSHA string, attestationID uuid.UUID, source, payload string) error {
	var parsed struct {
		Findings []string `json:"findings"`
	}
	if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
		log.Printf("parse vulnerability findings: %v", err)
		return nil
	}
	seen := map[string]bool{}
	for _, f := range parsed.Findings {
		cve := cveRe.FindString(f)
		if cve == "" || seen[cve] {
			continue
		}
		seen[cve] = true
		// Severity is the leading token before the first ':' (e.g. "CRITICAL: CVE-...").
		severity := ""
		if i := strings.IndexByte(f, ':'); i > 0 && i <= 12 {
			severity = strings.ToUpper(strings.TrimSpace(f[:i]))
		}
		if _, err := s.q(ctx).ExecContext(ctx,
			`INSERT INTO artifact_vulnerabilities (id, org_id, artifact_sha256, attestation_id, cve_id, severity, source, created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			 ON CONFLICT (artifact_sha256, cve_id, attestation_id) DO NOTHING`,
			uuid.New(), orgID, artifactSHA, attestationID, cve, severity, source, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

// handleRecordVEX stores a VEX statement; vex.go decides what it suppresses.
// Admin-scoped.
func (s *Server) handleRecordVEX(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		CVE           string `json:"cve"`
		Product       string `json:"product"`
		Subcomponent  string `json:"subcomponent"`
		Status        string `json:"status"`
		Justification string `json:"justification"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		badRequest(w, err)
		return
	}
	req.CVE = strings.TrimSpace(req.CVE)
	req.Status = strings.TrimSpace(req.Status)
	if req.CVE == "" || req.Status == "" {
		http.Error(w, "cve and status are required", http.StatusBadRequest)
		return
	}
	switch req.Status {
	case "not_affected", "affected", "fixed", "under_investigation":
	default:
		http.Error(w, "status must be one of: not_affected, affected, fixed, under_investigation", http.StatusBadRequest)
		return
	}
	req.Product = strings.TrimSpace(req.Product)
	req.Subcomponent = strings.TrimSpace(req.Subcomponent)
	var warnings []string
	if strings.HasPrefix(req.Product, "pkg:") {
		if req.Subcomponent != "" {
			http.Error(w, "product is a purl: send it as subcomponent only", http.StatusBadRequest)
			return
		}
		req.Product, req.Subcomponent = "", req.Product
		warnings = append(warnings, "product is a purl; stored as subcomponent")
	}
	if len(req.CVE) > 64 || len(req.Subcomponent) > 512 {
		http.Error(w, "cve must be at most 64 bytes and subcomponent at most 512", http.StatusBadRequest)
		return
	}
	id := uuid.New()
	if _, err := s.q(r.Context()).ExecContext(r.Context(),
		`INSERT INTO vex_statements (id, org_id, cve_id, product, subcomponent, status, justification, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, p.OrgID, req.CVE, req.Product, req.Subcomponent, req.Status, req.Justification, time.Now()); err != nil {
		internalError(w, err)
		return
	}
	out := map[string]any{"id": id, "cve": req.CVE, "status": req.Status}
	if warnings != nil {
		out["warnings"] = warnings
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, out)
}

// latestSnapshotsSQL selects each live (non-archived) environment's newest
// snapshot for the org in $1. "Running now" = present in this snapshot (#579).
// The org filter is the tenant scope for environments: artifacts.sha256 is a
// global key, so a shared digest can run in other tenants' environments, and
// there is no RLS backstop on this path.
const latestSnapshotsSQL = `SELECT DISTINCT ON (es.environment_id) es.environment_id, es.id AS snapshot_id, es.created_at AS snapshot_at
	FROM environment_snapshots es
	JOIN environments e ON e.id = es.environment_id
	WHERE e.org_id = $1 AND NOT e.archived
	ORDER BY es.environment_id, es.created_at DESC NULLS LAST, es.id DESC`

// handleImpact answers "which artifacts and running environments are affected by
// CVE-X?", applying VEX suppression so the result reflects
// exploitable exposure rather than raw scanner output.
// GET /api/v1/impact?cve=CVE-2021-44228
func (s *Server) handleImpact(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	cve := strings.TrimSpace(r.URL.Query().Get("cve"))
	if cve == "" {
		http.Error(w, "cve query parameter is required", http.StatusBadRequest)
		return
	}

	// Vulnerable artifacts for this CVE, minus any suppressed by VEX, joined
	// to the environments currently running each artifact.
	rows, err := s.q(r.Context()).QueryContext(r.Context(),
		`WITH latest AS (`+latestSnapshotsSQL+`)
		 SELECT av.artifact_sha256, a.name, av.severity,
		        e.name, e.type, sa.runtime_digest, l.snapshot_at,
		        (SELECT min(sa2.started_at) FROM snapshot_artifacts sa2
		           JOIN environment_snapshots es2 ON es2.id = sa2.snapshot_id
		          WHERE es2.environment_id = l.environment_id
		            AND sa2.runtime_digest = sa.runtime_digest) AS first_seen
		 -- One row per artifact (its latest scan): duplicate scans would repeat the
		 -- first_seen lookup per row only to be dropped again in Go.
		 FROM (SELECT DISTINCT ON (artifact_sha256) * FROM artifact_vulnerabilities
		        WHERE org_id = $1 AND cve_id = $2
		        ORDER BY artifact_sha256, created_at DESC NULLS LAST, id DESC) av
		 JOIN artifacts a ON a.sha256 = av.artifact_sha256 AND a.org_id = av.org_id
		 LEFT JOIN (latest l
		            JOIN snapshot_artifacts sa ON sa.snapshot_id = l.snapshot_id
		            JOIN environments e ON e.id = l.environment_id)
		        ON sa.artifact_sha256 = av.artifact_sha256
		 WHERE av.org_id = $1 AND av.cve_id = $2
		   AND NOT EXISTS (`+vexSuppresses()+`)
		 ORDER BY a.name, e.name NULLS LAST`, orgID, cve)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()

	type env struct {
		Environment   string `json:"environment"`
		Type          string `json:"type"`
		RuntimeDigest string `json:"runtime_digest"`
		Since         any    `json:"since"`
		SnapshotAt    any    `json:"snapshot_at"`
	}
	type artifact struct {
		SHA256       string `json:"artifact_sha256"`
		Name         string `json:"artifact_name"`
		Severity     string `json:"severity"`
		Environments []env  `json:"environments"`
		seen         map[string]bool
	}
	byArtifact := map[string]*artifact{}
	order := []string{}
	for rows.Next() {
		var sha, name, sev string
		var envName, envType, digest *string
		var since, snapshotAt any
		if err := rows.Scan(&sha, &name, &sev, &envName, &envType, &digest, &snapshotAt, &since); err != nil {
			internalError(w, err)
			return
		}
		a, exists := byArtifact[sha]
		if !exists {
			a = &artifact{SHA256: sha, Name: name, Severity: sev, Environments: []env{}, seen: map[string]bool{}}
			byArtifact[sha] = a
			order = append(order, sha)
		}
		// One row per scan attestation can repeat an environment; list it once.
		if envName != nil && !a.seen[*envName] {
			a.seen[*envName] = true
			a.Environments = append(a.Environments, env{
				Environment: *envName, Type: derefStr(envType), RuntimeDigest: derefStr(digest), Since: since, SnapshotAt: snapshotAt,
			})
		}
	}
	// A failed iteration must not read as a short result.
	if err := rows.Err(); err != nil {
		internalError(w, err)
		return
	}

	affected := make([]*artifact, 0, len(order))
	deployed := 0
	for _, sha := range order {
		a := byArtifact[sha]
		affected = append(affected, a)
		if len(a.Environments) > 0 {
			deployed++
		}
	}

	// How many distinct artifacts carry this CVE but are suppressed by VEX — the
	// "focus on exploitable" number.
	var suppressed int
	if err := s.q(r.Context()).QueryRowContext(r.Context(),
		`SELECT count(DISTINCT av.artifact_sha256)
		 FROM artifact_vulnerabilities av
		 WHERE av.org_id = $1 AND av.cve_id = $2
		   AND EXISTS (`+vexSuppresses()+`)`, orgID, cve).Scan(&suppressed); err != nil {
		internalError(w, err)
		return
	}

	out := map[string]any{
		"cve":                     cve,
		"affected_artifacts":      affected,
		"affected_artifact_count": len(affected),
		"deployed_artifact_count": deployed,
		"vex_suppressed_count":    suppressed,
	}
	if !vexV2() {
		preview, err := s.vexPreview(r.Context(), "av.artifact_sha256", "av.org_id = $1 AND av.cve_id = $2", orgID, cve)
		if err != nil {
			internalError(w, err)
			return
		}
		out["vex_v2_preview"] = preview
	}
	writeJSON(w, out)
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// handleBackfillVulnerabilities re-extracts CVE IDs from the org's existing
// vulnerability-scan attestations (trivy/snyk/sarif/grype) into artifact_vulnerabilities,
// so `fides impact` and the CRA report reflect scans recorded before CVE
// extraction shipped (#294/#303). Idempotent — persistVulnerabilities uses
// ON CONFLICT DO NOTHING, so re-running is safe. Admin-scoped.
// POST /api/v1/vulnerabilities/backfill
func (s *Server) handleBackfillVulnerabilities(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	var before int
	if err := s.q(r.Context()).QueryRowContext(r.Context(),
		`SELECT count(*) FROM artifact_vulnerabilities WHERE org_id = $1`, p.OrgID).Scan(&before); err != nil {
		internalError(w, err)
		return
	}

	// Collect the scan attestations first, then insert — don't run INSERTs while
	// the SELECT's rows are still open on the same connection.
	rows, err := s.q(r.Context()).QueryContext(r.Context(),
		`SELECT a.id, a.artifact_sha256, a.type_name, a.payload::text
		 FROM attestations a
		 JOIN trails tr ON tr.id = a.trail_id
		 JOIN flows f ON f.id = tr.flow_id
		 WHERE f.org_id = $1 AND a.type_name IN ('trivy','snyk','sarif','grype') AND a.artifact_sha256 IS NOT NULL`, p.OrgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()
	type att struct {
		id             uuid.UUID
		sha, typ, body string
	}
	var atts []att
	for rows.Next() {
		var a att
		if err := rows.Scan(&a.id, &a.sha, &a.typ, &a.body); err != nil {
			rows.Close()
			internalError(w, err)
			return
		}
		atts = append(atts, a)
	}
	// A failed iteration must not read as a short result.
	if err := rows.Err(); err != nil {
		rows.Close()
		internalError(w, err)
		return
	}
	rows.Close()

	scanned := 0
	for _, a := range atts {
		if err := s.persistVulnerabilities(r.Context(), p.OrgID, a.sha, a.id, a.typ, a.body); err != nil {
			log.Printf("backfill: persistVulnerabilities for attestation %s: %v", a.id, err)
			continue
		}
		scanned++
	}

	var after int
	if err := s.q(r.Context()).QueryRowContext(r.Context(),
		`SELECT count(*) FROM artifact_vulnerabilities WHERE org_id = $1`, p.OrgID).Scan(&after); err != nil {
		internalError(w, err)
		return
	}

	writeJSON(w, map[string]any{
		"attestations_scanned":  scanned,
		"vulnerabilities_added": after - before,
		"vulnerabilities_total": after,
	})
}
