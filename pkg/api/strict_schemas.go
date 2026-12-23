package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// strictAttestationSchemas reports the tenant's strict_attestation_schemas
// setting (#572); a missing row means off.
func (s *Server) strictAttestationSchemas(ctx context.Context, orgID uuid.UUID) (bool, error) {
	var strict bool
	err := s.q(ctx).QueryRowContext(ctx,
		`SELECT strict_attestation_schemas FROM tenant_attestation_settings WHERE org_id = $1`, orgID).Scan(&strict)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return strict, err
}

func (s *Server) handleGetAttestationSettings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	strict, err := s.strictAttestationSchemas(r.Context(), orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeAttestationSettings(w, strict)
}

func (s *Server) handleSaveAttestationSettings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		Strict *bool `json:"strict_attestation_schemas"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		badRequest(w, err)
		return
	}
	if req.Strict == nil {
		http.Error(w, "strict_attestation_schemas is required", http.StatusBadRequest)
		return
	}
	if _, err := s.q(r.Context()).ExecContext(r.Context(),
		`INSERT INTO tenant_attestation_settings (org_id, strict_attestation_schemas, updated_at)
		 VALUES ($1, $2, now())
		 ON CONFLICT (org_id) DO UPDATE SET strict_attestation_schemas = EXCLUDED.strict_attestation_schemas, updated_at = now()`,
		orgID, *req.Strict); err != nil {
		internalError(w, err)
		return
	}
	log.Printf("tenant %s set strict_attestation_schemas=%t", orgID, *req.Strict)
	writeAttestationSettings(w, *req.Strict)
}

func writeAttestationSettings(w http.ResponseWriter, strict bool) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"strict_attestation_schemas": strict})
}

// schemaless reports whether nothing checks the payload: no type row, or a
// row with neither a JSON Schema nor jq rules.
func schemaless(c attestationTypeCheck) bool {
	p := c.policy
	return p == nil || (p.Schema == nil && p.SchemaSHA256 == nil && len(p.Rules) == 0)
}

// strictSchemaExempt: server-written types (#569) and types with a built-in check.
func strictSchemaExempt(t string) bool {
	return isReservedAttestationType(t) || t == "code.authorship"
}

type schemalessType struct {
	TypeName              string   `json:"type_name"`
	Registered            bool     `json:"registered"`
	Attestations          int      `json:"attestations"`
	CompliantAttestations int      `json:"compliant_attestations"`
	TrailCount            int      `json:"trail_count"`
	Trails                []string `json:"trails"`
	Controls              []string `json:"controls"`
}

// handleSchemalessReport lists the schema-less types in use, the trails on
// which each is met today (the gate's per-trail bool_and), and the controls
// that reference it: candidates for the strict setting, not a prediction.
func (s *Server) handleSchemalessReport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx := r.Context()
	strict, err := s.strictAttestationSchemas(ctx, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	rows, err := s.q(ctx).QueryContext(ctx, `
		SELECT type_name, registered, sum(n), sum(compliant_n), count(*) FILTER (WHERE met),
		       COALESCE((array_agg(trail_id::text ORDER BY trail_id) FILTER (WHERE met))[1:50], '{}')
		FROM (
			SELECT a.type_name, at.id IS NOT NULL AS registered, a.trail_id,
			       count(*) AS n, count(*) FILTER (WHERE a.is_compliant) AS compliant_n,
			       bool_and(a.is_compliant) AS met
			FROM attestations a
			JOIN trails t ON t.id = a.trail_id
			JOIN flows f ON f.id = t.flow_id
			LEFT JOIN attestation_types at ON at.org_id = $1 AND at.name = a.type_name
			WHERE f.org_id = $1
			  AND (at.id IS NULL OR (at.schema IS NULL AND COALESCE(cardinality(at.jq_rules), 0) = 0))
			GROUP BY a.type_name, at.id IS NOT NULL, a.trail_id
		) per_trail
		GROUP BY type_name, registered
		ORDER BY type_name`, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close() // closed early below; a second Close is a no-op
	types := []schemalessType{}
	for rows.Next() {
		var e schemalessType
		var trails pq.StringArray
		if err := rows.Scan(&e.TypeName, &e.Registered, &e.Attestations, &e.CompliantAttestations, &e.TrailCount, &trails); err != nil {
			rows.Close()
			internalError(w, err)
			return
		}
		if strictSchemaExempt(e.TypeName) {
			continue
		}
		e.Trails, e.Controls = []string(trails), []string{}
		types = append(types, e)
	}
	// Under RLS a request has one connection: close before the next query.
	if err := rows.Err(); err != nil {
		rows.Close()
		internalError(w, err)
		return
	}
	rows.Close()

	crows, err := s.q(ctx).QueryContext(ctx,
		`SELECT key, required_types FROM controls WHERE org_id = $1 AND NOT archived ORDER BY key`, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer crows.Close()
	for crows.Next() {
		var key string
		var required pq.StringArray
		if err := crows.Scan(&key, &required); err != nil {
			internalError(w, err)
			return
		}
		for i := range types {
			for _, t := range required {
				if t == types[i].TypeName {
					types[i].Controls = append(types[i].Controls, key)
					break
				}
			}
		}
	}
	if err := crows.Err(); err != nil {
		internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"strict_attestation_schemas": strict, "types": types})
}
