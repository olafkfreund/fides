package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"fides/pkg/events"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// openCRACandidates records every open production KEV exposure of the tenant as
// a triage candidate, one per CVE. It never writes a CRA case: a feed match is
// not awareness. tx must be scoped to orgID.
func openCRACandidates(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) error {
	if os.Getenv("FIDES_CRA_CANDIDATES_ENABLED") != "true" {
		return nil
	}
	found, err := kevExposures(ctx, tx, orgID)
	if err != nil {
		return err
	}
	added := map[uuid.UUID]*events.CRACandidate{}
	inserted := map[uuid.UUID]bool{}
	reopened := map[uuid.UUID]bool{} // gained an exposure after it was decided
	var order []*events.CRACandidate
	// shortcut: one upsert per open entry per run, batch if it gets slow.
	for _, x := range found {
		entry, err := json.Marshal(x.entry)
		if err != nil {
			return err
		}
		var id uuid.UUID
		var isNew bool
		var status string
		err = tx.QueryRowContext(ctx, `INSERT INTO cra_candidates (org_id, vuln_id, exposures)
			VALUES ($1, $2, jsonb_build_array($3::jsonb))
			ON CONFLICT (org_id, vuln_id) DO UPDATE
				SET exposures = cra_candidates.exposures || EXCLUDED.exposures
				WHERE NOT cra_candidates.exposures @> jsonb_build_array(jsonb_build_object(
					'exposure_id', $3::jsonb->'exposure_id',
					'artifact_sha256', $3::jsonb->'artifact_sha256'))
			RETURNING id, (xmax = 0), status`, orgID, x.cve, string(entry)).Scan(&id, &isNew, &status)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		c := added[id]
		if c == nil {
			c = &events.CRACandidate{CandidateID: id, VulnID: x.cve}
			added[id] = c
			order = append(order, c)
		}
		c.Exposures = append(c.Exposures, x.entry)
		inserted[id] = inserted[id] || isNew
		reopened[id] = status != "open"
	}
	for _, c := range order {
		var eventType string
		switch {
		case inserted[c.CandidateID]:
			eventType = events.CRACandidateOpened
		case reopened[c.CandidateID]:
			eventType = events.CRACandidateNewExposure
		default:
			continue
		}
		if err := events.Enqueue(ctx, tx, orgID, eventType, c); err != nil {
			return err
		}
	}
	return nil
}

type kevExposure struct {
	cve   string
	entry events.CRAExposure
}

// kevExposures lists the open production exposures listed in KEV, by their own
// id or by an alias of the finding.
func kevExposures(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) ([]kevExposure, error) {
	rows, err := tx.QueryContext(ctx, `SELECT es.id, k.cve_id, e.name, es.service_name, COALESCE(es.artifact_sha256, '')
		FROM exposure_state es
		JOIN environments e ON e.id = es.environment_id AND e.org_id = es.org_id AND e.tier = 'production'
		JOIN kev_entries k ON k.cve_id = es.vuln_id OR EXISTS (
			SELECT 1 FROM vulnerability_findings vf
			WHERE vf.org_id = es.org_id AND vf.artifact_sha256 = es.artifact_sha256
				AND vf.vuln_id = es.vuln_id AND k.cve_id = ANY(vf.aliases))
		WHERE es.org_id = $1 AND es.closed_at IS NULL
		ORDER BY k.cve_id, es.id`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []kevExposure
	for rows.Next() {
		var x kevExposure
		if err := rows.Scan(&x.entry.ExposureID, &x.cve, &x.entry.Environment, &x.entry.Service, &x.entry.ArtifactSHA256); err != nil {
			return nil, err
		}
		found = append(found, x)
	}
	return found, rows.Err()
}

const craCandidateColumns = `id, vuln_id, exposures, status, detected_at, decided_at, decided_by, decision_reason, case_id`

type craCandidate struct {
	ID             uuid.UUID       `json:"id"`
	VulnID         string          `json:"vuln_id"`
	Exposures      json.RawMessage `json:"exposures"`
	Status         string          `json:"status"`
	DetectedAt     time.Time       `json:"detected_at"`
	DecidedAt      *time.Time      `json:"decided_at"`
	DecidedBy      json.RawMessage `json:"decided_by"`
	DecisionReason *string         `json:"decision_reason"`
	CaseID         *uuid.UUID      `json:"case_id"`
}

func (x *craCandidate) scan(row interface{ Scan(...any) error }) error {
	// decided_by is nullable, which database/sql only scans into a plain []byte.
	return row.Scan(&x.ID, &x.VulnID, (*[]byte)(&x.Exposures), &x.Status, &x.DetectedAt,
		&x.DecidedAt, (*[]byte)(&x.DecidedBy), &x.DecisionReason, &x.CaseID)
}

func (s *Server) listCRACandidates(c *craTx, r *http.Request) (any, error) {
	status := r.URL.Query().Get("status")
	switch status {
	case "", "open", "dismissed", "confirmed":
	default:
		return nil, craError{http.StatusBadRequest, "status must be open, dismissed or confirmed"}
	}
	// craRoute pages on created_at, so detected_at is exposed under that name too.
	rows, err := s.queryPage(r, c.page, `SELECT `+craCandidateColumns+` /* page keys */
		FROM (SELECT *, detected_at AS created_at FROM cra_candidates) c
		WHERE org_id = $1 AND ($2 = '' OR status = $2)`, c.p.OrgID, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []craCandidate{}
	for rows.Next() {
		var item craCandidate
		if err := item.scan(rows); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// decide reads the request and locks the named candidate, which must be open.
func (c *craTx) decide(r *http.Request, req any) (craCandidate, error) {
	var x craCandidate
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || id == uuid.Nil {
		return x, craError{http.StatusBadRequest, "invalid candidate id"}
	}
	if err := readCRARequest(r, req); err != nil {
		return x, err
	}
	err = x.scan(c.tx.QueryRowContext(c.ctx, `SELECT `+craCandidateColumns+`
		FROM cra_candidates WHERE org_id = $1 AND id = $2 FOR UPDATE`, c.p.OrgID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return x, craError{http.StatusNotFound, "candidate not found"}
	}
	if err == nil && x.Status != "open" {
		err = craError{http.StatusConflict, "candidate is already " + x.Status}
	}
	return x, err
}

func dismissCRACandidate(c *craTx, r *http.Request) (any, error) {
	var req struct {
		Reason string `json:"reason"`
	}
	x, err := c.decide(r, &req)
	if err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || len([]rune(reason)) > 2000 {
		return nil, craError{http.StatusBadRequest, "reason of 1 to 2000 characters is required"}
	}
	err = x.scan(c.tx.QueryRowContext(c.ctx, `UPDATE cra_candidates
		SET status = 'dismissed', decided_by = $3, decided_at = $4, decision_reason = $5
		WHERE org_id = $1 AND id = $2 RETURNING `+craCandidateColumns, c.p.OrgID, x.ID, c.actor, c.now, reason))
	return x, err
}

type craConfirmed struct {
	craCaseDetail
	CandidateID       uuid.UUID `json:"candidate_id"`
	UnlinkedArtifacts []string  `json:"unlinked_artifacts"`
}

// confirmCRACandidate opens the CRA case. awareness_at has no default: the
// Article 14 clock runs from the manufacturer's awareness, not from a feed match.
func confirmCRACandidate(c *craTx, r *http.Request) (any, error) {
	var req struct {
		AwarenessAt time.Time `json:"awareness_at"`
		Title       string    `json:"title"`
	}
	x, err := c.decide(r, &req)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Title) == "" || req.AwarenessAt.IsZero() {
		return nil, craError{http.StatusBadRequest, "title and awareness_at are required"}
	}
	links, unlinked, err := c.candidateLinks(x.Exposures)
	if err != nil {
		return nil, err
	}
	opened, err := c.openCase(craCaseInput{Kind: "vulnerability", Title: req.Title, CVE: x.VulnID,
		AwarenessAt: req.AwarenessAt, Links: links})
	if err != nil {
		return nil, err
	}
	detail, ok := opened.(craCaseDetail)
	if !ok {
		return nil, fmt.Errorf("unexpected case type %T", opened)
	}
	if _, err := c.tx.ExecContext(c.ctx, `UPDATE cra_candidates
		SET status = 'confirmed', case_id = $3, decided_by = $4, decided_at = $5
		WHERE org_id = $1 AND id = $2`, c.p.OrgID, x.ID, c.ID, c.actor, c.now); err != nil {
		return nil, err
	}
	return craConfirmed{craCaseDetail: detail, CandidateID: x.ID, UnlinkedArtifacts: unlinked}, nil
}

// candidateLinks splits a candidate's artifacts into those addLinks can resolve
// and the rest, which must not fail the confirm.
func (c *craTx) candidateLinks(raw json.RawMessage) ([]craLink, []string, error) {
	var exposures []events.CRAExposure
	if err := json.Unmarshal(raw, &exposures); err != nil {
		return nil, nil, err
	}
	var shas []string
	for _, e := range exposures {
		if e.ArtifactSHA256 != "" && !slices.Contains(shas, e.ArtifactSHA256) {
			shas = append(shas, e.ArtifactSHA256)
		}
	}
	rows, err := c.tx.QueryContext(c.ctx, `SELECT a.sha256 FROM artifacts a JOIN trails t ON t.id = a.trail_id
		JOIN flows f ON f.id = t.flow_id WHERE a.org_id = $1 AND f.org_id = $1 AND a.sha256 = ANY($2)`,
		c.p.OrgID, pq.Array(shas))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	known := map[string]bool{}
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, nil, err
		}
		known[sha] = true
	}
	links, unlinked := []craLink{}, []string{}
	for _, sha := range shas {
		if known[sha] {
			links = append(links, craLink{ArtifactSHA256: sha})
		} else {
			unlinked = append(unlinked, sha)
		}
	}
	return links, unlinked, rows.Err()
}
