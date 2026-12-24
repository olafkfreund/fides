package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"fides/pkg/events"
	"fides/pkg/models"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// The exposure ledger (#592): one server-written record per exposure
// transition, chained like any attestation on a trail of its own.
const (
	exposureLedgerTrailName = "exposure-ledger"
	// The newest segment sorts last: the numbers are zero padded.
	exposureTrailSQL = `SELECT f.id, t.id, t.name FROM flows f LEFT JOIN LATERAL (
		SELECT id, name FROM trails WHERE flow_id = f.id AND name ~ '^exposure-ledger(-[0-9]{6})?$'
		ORDER BY name DESC LIMIT 1) t ON true
		WHERE f.org_id = $1 AND f.name = $2`
)

// A variable so tests can roll over early. The signed audit pack refuses more
// than 10000 attestations on a trail.
var exposureSegmentSize = 5000

// exposureTrail returns org's ledger flow and current segment, creating both on
// first use. The lock is taken only when something must be created.
func exposureTrail(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) (flowID, trailID uuid.UUID, err error) {
	flowID, trailID, _, err = currentExposureTrail(ctx, tx, orgID)
	return
}

func currentExposureTrail(ctx context.Context, tx *sql.Tx, orgID uuid.UUID) (flowID, trailID uuid.UUID, name string, err error) {
	var flow, trail uuid.NullUUID
	var trailName sql.NullString
	read := func() error {
		err := tx.QueryRowContext(ctx, exposureTrailSQL, orgID, exposureFlowName).Scan(&flow, &trail, &trailName)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if err = read(); err != nil {
		return
	}
	if !trail.Valid {
		if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('fides-exposure-trail-' || $1::text))`,
			orgID.String()); err != nil {
			return
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO flows (id, org_id, name, description) VALUES ($1,$2,$3,$4)
			ON CONFLICT DO NOTHING`, uuid.New(), orgID, exposureFlowName, "Exposure ledger, written by Fides"); err != nil {
			return
		}
		if err = read(); err != nil {
			return
		}
		if err = createExposureSegment(ctx, tx, flow.UUID, exposureLedgerTrailName); err != nil {
			return
		}
		if err = read(); err != nil {
			return
		}
	}
	return flow.UUID, trail.UUID, trailName.String, nil
}

func createExposureSegment(ctx context.Context, tx *sql.Tx, flowID uuid.UUID, name string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO trails (id, flow_id, name, git_repository, git_commit, git_branch, git_message)
		VALUES ($1,$2,$3,'','','','') ON CONFLICT DO NOTHING`, uuid.New(), flowID, name)
	return err
}

type exposureRecord struct {
	Transition       string    `json:"transition"`
	ExposureID       uuid.UUID `json:"exposure_id"`
	VulnID           string    `json:"vuln_id"`
	Aliases          []string  `json:"aliases"`
	Package          string    `json:"package"`
	PURL             string    `json:"purl"`
	Fixed            string    `json:"fixed"`
	EnvironmentID    uuid.UUID `json:"environment_id"`
	Environment      string    `json:"environment"`
	Tier             string    `json:"tier"`
	Service          string    `json:"service"`
	ArtifactSHA256   string    `json:"artifact_sha256"`
	SnapshotID       uuid.UUID `json:"snapshot_id"`
	AdvisoryRevision string    `json:"advisory_revision"`
	FindingStatus    string    `json:"finding_status"` // open, resolved or withdrawn
	KEV              bool      `json:"kev"`
	OpenedAt         string    `json:"opened_at"`
	At               string    `json:"at"`
	// Set on the first record of a new segment, so a missing one is visible.
	PreviousTrailID   string `json:"previous_trail_id,omitempty"`
	PreviousChainHead string `json:"previous_chain_head,omitempty"`
}

// recordExposureTransition appends one transition to org's ledger. Everything
// runs on tx: the pool has no tenant scope, and the record must commit or roll
// back with the state it describes. ArtifactSHA256 stays off the row, which
// would pull the record into artifact views; it is in the hashed payload.
func recordExposureTransition(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, eventType string, ev events.Exposure) error {
	flowID, trailID, trailName, err := currentExposureTrail(ctx, tx, orgID)
	if err != nil {
		return err
	}
	rec := exposureRecord{
		Transition: strings.TrimPrefix(eventType, "exposure."), ExposureID: ev.ExposureID, VulnID: ev.VulnID,
		Aliases: []string{}, Package: ev.PackageName, EnvironmentID: ev.EnvironmentID, Environment: ev.EnvironmentName,
		Tier: ev.Tier, Service: ev.ServiceName, ArtifactSHA256: ev.ArtifactSHA256, KEV: ev.KEV,
		At: ev.At.UTC().Format(time.RFC3339),
	}
	// shortcut: a count and a finding read per transition, batch if a first run is slow.
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM attestations WHERE trail_id = $1`, trailID).Scan(&held); err != nil {
		return err
	}
	if held >= exposureSegmentSize {
		var head sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT content_hash FROM attestations WHERE trail_id = $1 AND content_hash IS NOT NULL
			ORDER BY created_at DESC, id DESC LIMIT 1`, trailID).Scan(&head); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		rec.PreviousTrailID, rec.PreviousChainHead = trailID.String(), head.String
		n := 1
		if suffix := strings.TrimPrefix(trailName, exposureLedgerTrailName+"-"); suffix != trailName {
			if n, err = strconv.Atoi(suffix); err != nil {
				return err
			}
		}
		if err := createExposureSegment(ctx, tx, flowID, fmt.Sprintf("%s-%06d", exposureLedgerTrailName, n+1)); err != nil {
			return err
		}
		if _, trailID, _, err = currentExposureTrail(ctx, tx, orgID); err != nil {
			return err
		}
	}

	var openedAt time.Time
	if err := tx.QueryRowContext(ctx, `SELECT opened_at, last_snapshot_id FROM exposure_state WHERE org_id = $1 AND id = $2`,
		orgID, ev.ExposureID).Scan(&openedAt, &rec.SnapshotID); err != nil {
		return fmt.Errorf("exposure state: %w", err)
	}
	rec.OpenedAt = openedAt.UTC().Format(time.RFC3339)
	// A closed episode's last snapshot still ran it; the newest one shows it gone.
	if eventType == events.ExposureClosed {
		if err := tx.QueryRowContext(ctx, `SELECT s.id FROM environment_snapshots s
			JOIN environments e ON e.id = s.environment_id AND e.org_id = $1
			WHERE s.environment_id = $2 ORDER BY s.created_at DESC LIMIT 1`,
			orgID, ev.EnvironmentID).Scan(&rec.SnapshotID); err != nil {
			return fmt.Errorf("closing snapshot: %w", err)
		}
	}
	// No status filter: a closed episode's finding may be resolved or withdrawn.
	if err := tx.QueryRowContext(ctx, `SELECT package_purl, fixed_version, aliases, advisory_revision, status
		FROM vulnerability_findings
		WHERE org_id = $1 AND artifact_sha256 = $2 AND vuln_id = $3 AND package_name = $4
		ORDER BY (source = 'osv') DESC, id LIMIT 1`, orgID, ev.ArtifactSHA256, ev.VulnID, ev.PackageName,
	).Scan(&rec.PURL, &rec.Fixed, pq.Array(&rec.Aliases), &rec.AdvisoryRevision, &rec.FindingStatus); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if rec.Aliases == nil {
		rec.Aliases = []string{}
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return insertAttestation(ctx, tx, &models.Attestation{
		ID:       uuid.New(),
		TrailID:  trailID,
		Name:     clampBytes(rec.Transition+" "+ev.VulnID+" "+ev.EnvironmentName+"/"+ev.ServiceName, 100), // VARCHAR(100)
		TypeName: VulnExposureAttestationType,
		Payload:  string(payload),
		// A record, not a verdict; compliance counts leave this type out.
		IsCompliant: true,
	}, nil, attestationEvidence{})
}

type exposureSegment struct {
	TrailID uuid.UUID `json:"trail_id"`
	Name    string    `json:"name"`
	Count   int       `json:"count"`
}

type exposureLedger struct {
	FlowID  uuid.UUID         `json:"flow_id"`
	TrailID uuid.UUID         `json:"trail_id"` // the current segment
	Count   int               `json:"count"`
	Trails  []exposureSegment `json:"trails"`
}

// handleExposureLedger is GET /api/v1/exposure/ledger: where the caller's
// ledger lives, so each segment can be exported as a signed audit pack. It
// creates the flow and first segment if missing, and never rolls a segment.
func (s *Server) handleExposureLedger(w http.ResponseWriter, r *http.Request) {
	orgID, ok := principalOrg(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	out := exposureLedger{Trails: []exposureSegment{}}
	err := s.inTx(r.Context(), func(tx *sql.Tx) error {
		var err error
		if out.FlowID, out.TrailID, err = exposureTrail(r.Context(), tx, orgID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(r.Context(), `SELECT t.id, t.name, count(a.id) FROM trails t
			JOIN flows f ON f.id = t.flow_id AND f.org_id = $1
			LEFT JOIN attestations a ON a.trail_id = t.id AND a.type_name = $3
			WHERE f.name = $2 AND t.name ~ '^exposure-ledger(-[0-9]{6})?$'
			GROUP BY t.id, t.name ORDER BY t.name`, orgID, exposureFlowName, VulnExposureAttestationType)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var seg exposureSegment
			if err := rows.Scan(&seg.TrailID, &seg.Name, &seg.Count); err != nil {
				return err
			}
			out.Count += seg.Count
			out.Trails = append(out.Trails, seg)
		}
		return rows.Err()
	})
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, out)
}
