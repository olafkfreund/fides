package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/package-url/packageurl-go"
)

type createExceptionReq struct {
	ControlKey    string `json:"control_key"`
	Reason        string `json:"reason"`
	ApprovedBy    string `json:"approved_by"`
	ExpiresAt     string `json:"expires_at"`      // RFC3339 timestamp
	ExpiresInDays int    `json:"expires_in_days"` // alternative to expires_at
	// With vuln_id the row accepts a vulnerability and waives no control (#591).
	VulnID        string `json:"vuln_id"`
	PackagePurl   string `json:"package_purl"`
	EnvironmentID string `json:"environment_id"`
}

const (
	vulnControlKey = "vulnerability"
	maxVulnIDBytes = 128
)

// acceptancePurl validates a package scope (D4). A version, qualifiers or a
// subpath would be dropped when matching, silently widening the scope.
func acceptancePurl(purl string) (string, error) {
	purl = strings.ReplaceAll(purl, "/@", "/%40")
	p, err := packageurl.FromString(purl)
	if err != nil || p.Version != "" || len(purl) > maxPackagePurlBytes ||
		strings.ContainsAny(purl, "?#\x00") || strings.HasSuffix(purl, "@") {
		return "", errors.New("package_purl must be a package URL without version, qualifiers or subpath")
	}
	return purl, nil
}

// nullable renders an unset scope field as JSON null.
func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// handleCreateException records a time-boxed control exception (waiver). Every
// waiver MUST expire — either expires_at (RFC3339) or expires_in_days.
func (s *Server) handleCreateException(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req createExceptionReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		badRequest(w, err)
		return
	}
	if req.VulnID == "" && (req.PackagePurl != "" || req.EnvironmentID != "") {
		http.Error(w, "package_purl and environment_id need vuln_id", http.StatusBadRequest)
		return
	}
	if req.VulnID != "" {
		if req.ControlKey == "" {
			req.ControlKey = vulnControlKey
		}
		switch {
		case req.ControlKey != vulnControlKey:
			http.Error(w, "control_key must be empty or vulnerability with vuln_id", http.StatusBadRequest)
			return
		case strings.TrimSpace(req.ApprovedBy) == "":
			http.Error(w, "approved_by is required with vuln_id", http.StatusBadRequest)
			return
		case strings.TrimSpace(req.VulnID) == "" || len(req.VulnID) > maxVulnIDBytes || strings.ContainsRune(req.VulnID, 0):
			http.Error(w, "vuln_id must be 1 to 128 bytes without NUL", http.StatusBadRequest)
			return
		}
	}
	if req.PackagePurl != "" {
		purl, err := acceptancePurl(req.PackagePurl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.PackagePurl = purl
	}
	if strings.TrimSpace(req.ControlKey) == "" || strings.TrimSpace(req.Reason) == "" {
		http.Error(w, "control_key and reason are required", http.StatusBadRequest)
		return
	}
	var expires time.Time
	switch {
	case req.ExpiresAt != "":
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil {
			http.Error(w, "expires_at must be RFC3339 (e.g. 2026-12-31T00:00:00Z)", http.StatusBadRequest)
			return
		}
		expires = t
	case req.ExpiresInDays > 0:
		expires = time.Now().AddDate(0, 0, req.ExpiresInDays)
	default:
		http.Error(w, "an expiry is required: set expires_at or expires_in_days", http.StatusBadRequest)
		return
	}
	if !expires.After(time.Now()) {
		http.Error(w, "expiry must be in the future", http.StatusBadRequest)
		return
	}

	var envID *uuid.UUID
	if req.EnvironmentID != "" {
		env, err := uuid.Parse(req.EnvironmentID)
		if err != nil {
			http.Error(w, "environment_id must be a UUID", http.StatusBadRequest)
			return
		}
		// artifacts and environments have no RLS backstop on every path.
		var found bool
		if err := s.q(r.Context()).QueryRowContext(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM environments WHERE id = $1 AND org_id = $2)`, env, orgID).Scan(&found); err != nil {
			internalError(w, err)
			return
		}
		if !found {
			http.Error(w, "environment not found", http.StatusBadRequest)
			return
		}
		envID = &env
	}

	var id uuid.UUID
	err := s.q(r.Context()).QueryRowContext(r.Context(),
		`INSERT INTO control_exceptions (org_id, control_key, reason, approved_by, expires_at, vuln_id, package_purl, environment_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		orgID, req.ControlKey, req.Reason, req.ApprovedBy, expires, req.VulnID, req.PackagePurl, envID).Scan(&id)
	if err != nil {
		internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{
		"id": id, "control_key": req.ControlKey, "reason": req.Reason,
		"approved_by": req.ApprovedBy, "expires_at": expires,
		"vuln_id": nullable(req.VulnID), "package_purl": nullable(req.PackagePurl), "environment_id": envID,
	})
}

// handleListExceptions lists the org's exceptions, newest first, with an active
// flag (not revoked and not expired).
func (s *Server) handleListExceptions(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	page, ok := newListPage(w, r, orgID, timeKey("created_at"), uuidKey("id"), true)
	if !ok {
		return
	}
	rows, err := s.queryPage(r, page,
		`SELECT id, control_key, reason, COALESCE(approved_by, ''), created_at, expires_at, revoked,
		        (NOT revoked AND expires_at > now()) AS active,
		        NULLIF(vuln_id, ''), NULLIF(package_purl, ''), environment_id,
		        (SELECT e.name FROM environments e WHERE e.id = control_exceptions.environment_id AND e.org_id = $1) /* page keys */
		 FROM control_exceptions WHERE org_id = $1`, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()
	list := []map[string]any{}
	for rows.Next() {
		var id uuid.UUID
		var key, reason, approvedBy string
		var created, expires time.Time
		var revoked, active bool
		var vuln, purl, envID, envName *string
		if err := rows.Scan(&id, &key, &reason, &approvedBy, &created, &expires, &revoked, &active,
			&vuln, &purl, &envID, &envName); err != nil {
			internalError(w, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "control_key": key, "reason": reason, "approved_by": approvedBy,
			"created_at": created, "expires_at": expires, "revoked": revoked, "active": active,
			"vuln_id": vuln, "package_purl": purl, "environment_id": envID, "environment_name": envName,
		})
	}
	// A failed iteration must not read as a short result.
	if err := rows.Err(); err != nil {
		internalError(w, err)
		return
	}
	page.write(w, list)
}

// handleRevokeException revokes an exception (idempotent; org-scoped).
func (s *Server) handleRevokeException(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid exception id", http.StatusBadRequest)
		return
	}
	res, err := s.q(r.Context()).ExecContext(r.Context(),
		`UPDATE control_exceptions SET revoked = true WHERE id = $1 AND org_id = $2`, id, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		http.Error(w, "exception not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"id": id, "revoked": true})
}
