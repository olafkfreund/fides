package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// computeChangeGate evaluates a trail's evidence against the org's active
// controls into a change-approval verdict + 0-100 risk score. Reused by the
// HTTP handler and the ServiceNow change-gate write-back.
func (s *Server) computeChangeGate(ctx context.Context, orgID, trailID uuid.UUID) (map[string]any, error) {
	// Per-type compliance on the trail: a type is "met" only if present AND every
	// attestation of that type is compliant.
	typeCompliant := map[string]bool{}
	rows, err := s.q(ctx).QueryContext(ctx,
		`SELECT type_name, bool_and(is_compliant) FROM attestations WHERE trail_id = $1 GROUP BY type_name`, trailID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		var c bool
		if err := rows.Scan(&t, &c); err != nil {
			rows.Close()
			return nil, err
		}
		typeCompliant[t] = c
	}
	// A failed iteration must not read as a short result.
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// One read of the effective approvals serves both the live SoD check and
	// the approver lists below, so the response cannot disagree with itself.
	entries, err := s.effectiveApprovals(ctx, orgID, trailID)
	if err != nil {
		return nil, err
	}

	// A recorded SoD verdict stays in history after a role changes, so
	// re-evaluate it live (#571): a collision fails the control even before its
	// attestation is recorded, and an incomplete one is missing evidence again.
	// A live pass never overrides a recorded failure.
	live, err := s.evaluateTrailSoD(ctx, trailID, entries)
	if err != nil {
		return nil, err
	}
	if _, ok := typeCompliant[SegregationOfDutiesAttestationType]; ok || live.collision {
		switch {
		case live.collision:
			typeCompliant[SegregationOfDutiesAttestationType] = false
		case live.incomplete:
			delete(typeCompliant, SegregationOfDutiesAttestationType)
		}
	}

	var nonCompliant, totalAtt int
	_ = s.q(ctx).QueryRowContext(ctx,
		`SELECT count(*) FILTER (WHERE NOT is_compliant), count(*) FROM attestations WHERE trail_id = $1`, trailID).
		Scan(&nonCompliant, &totalAtt)

	// Controls for the org — read fully into memory and close the rows BEFORE
	// running any other query. Under RLS every request shares ONE transaction
	// connection, and a single connection cannot stream two result sets at
	// once. Holding crows open (via defer) while the waiver and approval
	// queries ran corrupted that connection and surfaced as
	// "sql: connection is already closed", 500ing the whole change gate.
	type control struct {
		key, name string
		req       pq.StringArray
	}
	var controls []control
	crows, err := s.q(ctx).QueryContext(ctx,
		`SELECT key, name, required_types FROM controls WHERE org_id = $1 AND NOT archived ORDER BY key`, orgID)
	if err != nil {
		return nil, err
	}
	defer crows.Close()
	for crows.Next() {
		var c control
		if err := crows.Scan(&c.key, &c.name, &c.req); err != nil {
			crows.Close()
			return nil, err
		}
		controls = append(controls, c)
	}
	// A failed iteration must not read as a short result.
	if err := crows.Err(); err != nil {
		crows.Close()
		return nil, err
	}
	crows.Close()

	// Active, in-date control exceptions (waivers) keyed by control_key. A waiver
	// lets a failing/missing control not block the gate — governed and time-boxed.
	waivers := map[string]map[string]any{}
	if xrows, xerr := s.q(ctx).QueryContext(ctx,
		`SELECT control_key, reason, COALESCE(approved_by, ''), expires_at FROM control_exceptions
		 WHERE org_id = $1 AND NOT revoked AND expires_at > now()`, orgID); xerr == nil {
		defer xrows.Close()
		for xrows.Next() {
			var key, reason, approvedBy string
			var expires time.Time
			if xrows.Scan(&key, &reason, &approvedBy, &expires) == nil {
				waivers[key] = map[string]any{"control": key, "reason": reason, "approved_by": approvedBy, "expires_at": expires}
			}
		}
		// A dropped row here changes the verdict, so it cannot be
		// treated as "no rows".
		if rerr := xrows.Err(); rerr != nil {
			xrows.Close()
			return nil, rerr
		}
		xrows.Close()
	}

	// Segregation of duties: separate approver-role from deployer-role sign-offs
	// so the gate output mirrors the SoD attestation (a deployer is not an
	// approver). humanApprovers counts any human (session) sign-off, either role.
	approverList := []string{}
	deployerList := []string{}
	stale := []string{}
	humanApprovers := 0
	current := []string{}
	if humanApprovalRequired() {
		if current, err = s.trailArtifactDigests(ctx, orgID, trailID); err != nil {
			return nil, err
		}
	}
	for _, e := range entries {
		if e.role == "deployer" {
			deployerList = append(deployerList, e.by)
		} else {
			approverList = append(approverList, e.by)
		}
		counts, uncovered := countsAsHuman(e, current)
		if counts {
			humanApprovers++
		} else if uncovered {
			stale = append(stale, e.by)
		}
	}

	// Evaluate each control against the trail's per-type compliance + waivers.
	passed := []string{}
	failed := []map[string]any{}
	missing := []map[string]any{}
	waived := []map[string]any{}
	for _, ctrl := range controls {
		key, name, req := ctrl.key, ctrl.name, ctrl.req
		hasFailed, hasMissing := false, false
		reasons := []string{}
		for _, t := range req {
			c, present := typeCompliant[t]
			if !present {
				hasMissing = true
				reasons = append(reasons, "missing "+t)
			} else if !c {
				hasFailed = true
				reasons = append(reasons, "failed "+t)
			}
		}
		entry := map[string]any{"control": key, "name": name, "reasons": reasons}
		switch {
		case hasFailed || hasMissing:
			if w, ok := waivers[key]; ok {
				wc := map[string]any{"name": name, "waived_reasons": reasons}
				for k, v := range w {
					wc[k] = v
				}
				waived = append(waived, wc)
			} else if hasFailed {
				failed = append(failed, entry)
			} else {
				missing = append(missing, entry)
			}
		default:
			passed = append(passed, key)
		}
	}

	risk := len(failed)*25 + len(missing)*15 + nonCompliant*10
	if humanApprovers == 0 {
		risk += 20 // no human sign-off (segregation of duties)
	}
	if risk > 100 {
		risk = 100
	}
	level := "low"
	if risk >= 50 {
		level = "high"
	} else if risk >= 20 {
		level = "medium"
	}
	approved := len(failed) == 0 && len(missing) == 0 && humanApprovers >= 1
	recommendation := "hold"
	summary := ""
	switch {
	case approved:
		recommendation = "approve"
		summary = "All controls satisfied by compliant evidence and a human sign-off is present; safe to approve."
	case len(failed) > 0:
		summary = "Failing controls present — do not approve until remediated."
	case len(missing) > 0:
		summary = "Evidence is missing for some controls — approval requires the missing attestations."
	default:
		summary = "Controls satisfied, but awaiting a human approval (segregation of duties)."
	}

	return map[string]any{
		"trail_id":         trailID,
		"approved":         approved,
		"recommendation":   recommendation,
		"risk_score":       risk,
		"risk_level":       level,
		"passed":           passed,
		"failed":           failed,
		"missing_evidence": missing,
		"waived":           waived,
		"attestations":     map[string]int{"total": totalAtt, "non_compliant": nonCompliant},
		"approvals": map[string]any{
			"count":           len(approverList) + len(deployerList),
			"human_approvers": humanApprovers,
			"four_eyes":       humanApprovers >= 2,
			"approvers":       approverList,
			"deployers":       deployerList,
			"stale":           stale,
		},
		"summary": summary,
	}, nil
}

// handleChangeGate returns the evidence-backed change-approval verdict for a trail.
func (s *Server) handleChangeGate(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	trailID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid trail id", http.StatusBadRequest)
		return
	}
	if !s.requireTrailInOrg(w, r, trailID) {
		return
	}
	out, err := s.computeChangeGate(r.Context(), orgID, trailID)
	if err != nil {
		internalError(w, err)
		return
	}
	// Refresh the segregation-of-duties evidence (committer != approver !=
	// deployer) as part of the gate evaluation. Best-effort: never fails the
	// gate verdict the caller is waiting on.
	if sod := s.emitSegregationOfDutiesAttestation(r.Context(), orgID, trailID); sod != nil {
		out["segregation_of_duties"] = sod
	}
	writeJSON(w, out)
}

// trailArtifactDigests lists the digests bound to the trail now.
func (s *Server) trailArtifactDigests(ctx context.Context, orgID, trailID uuid.UUID) ([]string, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT sha256 FROM artifacts WHERE trail_id = $1 AND org_id = $2`, trailID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
