package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"fides/pkg/db"
	"fides/pkg/events"
	"fides/pkg/gitstatus"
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
		 WHERE org_id = $1 AND NOT revoked AND expires_at > now() AND vuln_id = ''`, orgID); xerr == nil {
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

// PublishGate is the gitstatus.GatePublisher behind the fides/gate status. It
// computes the change-gate verdict of trailID's commit and hands it to publish
// while holding a per-commit lock, so two dispatchers cannot post an older
// verdict last. It only reads.
//
// The verdict counts, in the org, the newest trail of each flow with the same
// commit and repository: a re-run supersedes its own flow's earlier run, and
// every flow that recorded the commit must pass.
func (s *Server) PublishGate(ctx context.Context, orgID, trailID uuid.UUID, provider string, publish func(gitstatus.GateResult) error) error {
	return gateScope(ctx, s.DB, orgID.String(), func(tx *sql.Tx) error {
		var repoURL, commit string
		err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(git_repository, ''), COALESCE(git_commit, '') FROM trails WHERE id = $1`, trailID).
			Scan(&repoURL, &commit)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && commit == "") {
			return nil // nothing to gate
		}
		if err != nil {
			return err
		}
		repo, err := gitstatus.ParseRepo(repoURL)
		if err != nil {
			return err
		}
		// Group by the provider's own repository identity, so every trail that
		// would post to the same provider status is counted together.
		key, err := repo.StatusKey(provider)
		if err != nil {
			return err
		}
		// The provider keys a status by commit and context, so serialise per commit.
		if _, err := tx.ExecContext(ctx,
			`SELECT pg_advisory_xact_lock(hashtextextended('gate-status:' || lower($1), 0))`, commit); err != nil {
			return err
		}

		// Read every row and close before computing: one transaction is one connection.
		rows, err := tx.QueryContext(ctx,
			`SELECT t.id, t.flow_id, COALESCE(t.git_repository, '') FROM trails t JOIN flows f ON f.id = t.flow_id
			 WHERE f.org_id = $1 AND lower(t.git_commit) = lower($2)
			 ORDER BY t.flow_id, t.created_at DESC, t.id DESC`, orgID, commit)
		if err != nil {
			return err
		}
		defer rows.Close()
		seen := map[uuid.UUID]bool{}
		var counted []uuid.UUID
		for rows.Next() {
			var id, flow uuid.UUID
			var r string
			if err := rows.Scan(&id, &flow, &r); err != nil {
				return err
			}
			if seen[flow] {
				continue
			}
			other, perr := gitstatus.ParseRepo(r)
			if perr != nil {
				continue // malformed remote: it can never post a status
			}
			if k, kerr := other.StatusKey(provider); kerr != nil || k != key {
				continue
			}
			seen[flow] = true
			counted = append(counted, id)
		}
		// A dropped row here changes the verdict, so it cannot be treated as "no rows".
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()

		q := db.WithQuerier(ctx, tx)
		var res gitstatus.GateResult
		for _, id := range counted {
			g, err := s.computeChangeGate(q, orgID, id)
			if err != nil {
				return err
			}
			approved, ok1 := g["approved"].(bool)
			failed, ok2 := g["failed"].([]map[string]any)
			missing, ok3 := g["missing_evidence"].([]map[string]any)
			approvals, ok4 := g["approvals"].(map[string]any)
			humans, ok5 := approvals["human_approvers"].(int)
			if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
				return fmt.Errorf("change gate for trail %s: unexpected result shape", id)
			}
			res.Trails++
			if !approved {
				res.Held++
			}
			res.Failed += len(failed)
			res.Missing += len(missing)
			if humans == 0 {
				res.NoApproval++
			}
		}
		res.Approved = res.Trails > 0 && res.Held == 0
		return publish(res)
	})
}

// gateScope is db.WithOrgScope with READ COMMITTED set explicitly: a publisher
// that waited on the gate lock must read what was committed meanwhile, whatever
// the role's default isolation. Unlike WithOrgScope, it spans the provider call.
func gateScope(ctx context.Context, pool *sql.DB, org string, fn func(*sql.Tx) error) error {
	tx, err := pool.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT set_config('app.current_org', $1, true)", org); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// enqueueTrailChanged commits a fides/gate refresh with the write that changed
// a trail's gate inputs (#574). x must be that write's transaction.
func enqueueTrailChanged(ctx context.Context, x events.Execer, orgID, trailID uuid.UUID, cause string) error {
	if os.Getenv("FIDES_EVENTS_ENABLED") != "true" {
		return nil
	}
	return events.Enqueue(ctx, x, orgID, gitstatus.TrailChangedEventType, map[string]any{
		"trail_id": trailID.String(), "cause": cause,
	})
}

// inTx runs fn in the request's transaction when one is pinned, otherwise in a
// new READ COMMITTED transaction that it commits.
func (s *Server) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if q, ok := db.QuerierFromContext(ctx); ok {
		if tx, ok := q.(*sql.Tx); ok {
			return fn(tx)
		}
	}
	tx, err := db.BeginTx(ctx, s.DB, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
