package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"fides/pkg/auth"

	"github.com/google/uuid"
)

type remediationSLAs struct {
	CriticalDays *int `json:"critical_days"`
	HighDays     *int `json:"high_days"`
	MediumDays   *int `json:"medium_days"`
	LowDays      *int `json:"low_days"`
}

const maxSLADays = 3650

// handleGetSLAs returns the org's remediation days; no row is four nulls.
// GET /api/v1/exposure/slas
func (s *Server) handleGetSLAs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var v remediationSLAs
	err := s.q(r.Context()).QueryRowContext(r.Context(), `SELECT critical_days, high_days, medium_days, low_days
		FROM remediation_slas WHERE org_id = $1`, orgID).Scan(&v.CriticalDays, &v.HighDays, &v.MediumDays, &v.LowDays)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		internalError(w, err)
		return
	}
	writeJSON(w, v)
}

// handleSaveSLAs replaces all four values. PUT /api/v1/exposure/slas
func (s *Server) handleSaveSLAs(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok || p.OrgID == uuid.Nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	v, err := decodeSLAs(http.MaxBytesReader(w, r.Body, 4<<10))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	by := []rune(principalLabel(p))
	if len(by) > 255 {
		by = by[:255]
	}
	if _, err := s.q(r.Context()).ExecContext(r.Context(), `INSERT INTO remediation_slas
		(org_id, critical_days, high_days, medium_days, low_days, updated_by) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (org_id) DO UPDATE SET critical_days = EXCLUDED.critical_days, high_days = EXCLUDED.high_days,
			medium_days = EXCLUDED.medium_days, low_days = EXCLUDED.low_days, updated_at = now(),
			updated_by = EXCLUDED.updated_by`,
		p.OrgID, v.CriticalDays, v.HighDays, v.MediumDays, v.LowDays, string(by)); err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, v)
}

// decodeSLAs needs exactly the four keys, so that a partial or misspelt body
// cannot silently clear an SLA.
func decodeSLAs(body io.Reader) (remediationSLAs, error) {
	var v remediationSLAs
	bad := errors.New("body needs exactly critical_days, high_days, medium_days and low_days, each null or 1 to 3650")
	var in map[string]*int
	dec := json.NewDecoder(body)
	if dec.Decode(&in) != nil || len(in) != 4 {
		return v, bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return v, bad
	}
	for key, dst := range map[string]**int{"critical_days": &v.CriticalDays, "high_days": &v.HighDays,
		"medium_days": &v.MediumDays, "low_days": &v.LowDays} {
		days, ok := in[key]
		if !ok || (days != nil && (*days < 1 || *days > maxSLADays)) {
			return v, bad
		}
		*dst = days
	}
	return v, nil
}
