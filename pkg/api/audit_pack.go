package api

import (
	"net/http"
	"time"

	"github.com/lib/pq"
)

// handleAuditPack assembles a single portable evidence bundle for auditors: the
// control catalog (with framework refs + rationale), the risk register (with the
// controls that mitigate each risk), the org's configured controls, and its
// active (in-date) exceptions. Everything comes from data Fides already holds —
// this is just the "Prove" leg packaged in one place. Grows with the timeline /
// gate verdicts as needed.
func (s *Server) handleAuditPack(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx := r.Context()

	orgControls := []map[string]any{}
	if rows, err := s.q(ctx).QueryContext(ctx,
		`SELECT key, name, required_types FROM controls WHERE org_id = $1 AND NOT archived ORDER BY key`, orgID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var key, name string
			var req pq.StringArray
			if rows.Scan(&key, &name, &req) == nil {
				orgControls = append(orgControls, map[string]any{"key": key, "name": name, "required_types": []string(req)})
			}
		}
		// An auditor's pack that quietly lost rows is worse than one that
		// failed to build: the gap is invisible in the output.
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			internalError(w, rerr)
			return
		}
		rows.Close()
	}

	activeExceptions := []map[string]any{}
	if rows, err := s.q(ctx).QueryContext(ctx,
		`SELECT control_key, reason, COALESCE(approved_by, ''), expires_at, vuln_id, package_purl, environment_id
		 FROM control_exceptions WHERE org_id = $1 AND NOT revoked AND expires_at > now()
		 ORDER BY expires_at`, orgID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var ck, reason, by, vuln, purl string
			var exp time.Time
			var env *string
			if rows.Scan(&ck, &reason, &by, &exp, &vuln, &purl, &env) == nil {
				entry := map[string]any{"control_key": ck, "reason": reason, "approved_by": by, "expires_at": exp}
				if vuln != "" {
					entry["vuln_id"], entry["package_purl"], entry["environment_id"] = vuln, purl, env
				}
				activeExceptions = append(activeExceptions, entry)
			}
		}
		// An auditor's pack that quietly lost rows is worse than one that
		// failed to build: the gap is invisible in the output.
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			internalError(w, rerr)
			return
		}
		rows.Close()
	}

	risks := []riskView{}
	for _, risk := range parsedRiskRegister.Risks {
		risks = append(risks, riskView{riskEntry: risk, MitigatedBy: controlsMitigating(risk.Key)})
	}

	trainingRecs, err := s.trainingRecords(r, orgID, nil)
	if err != nil {
		internalError(w, err)
		return
	}

	writeJSON(w, map[string]any{
		"generated_at":      time.Now().UTC(),
		"org_id":            orgID,
		"catalog":           parsedControlCatalog,
		"risk_register":     risks,
		"org_controls":      orgControls,
		"active_exceptions": activeExceptions,
		"training":          trainingRecs,
	})
}
