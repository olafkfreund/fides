package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"fides/pkg/db"
	"fides/pkg/events"
	"fides/pkg/ledger"
	"fides/pkg/models"
)

// SegregationOfDutiesAttestationType is the well-known attestation type_name /
// name recorded on a trail proving committer, approver(s), and deployer are
// distinct identities (PCI-DSS 4.0 req 6.3 / SOX ITGC change management).
const SegregationOfDutiesAttestationType = "segregation-of-duties"

// sodWriteTimeout bounds the detached attestation write, so a request that the
// client abandoned cannot leave a goroutine parked on the database forever.
const sodWriteTimeout = 10 * time.Second

// sodAttestation is the payload recorded as the segregation-of-duties
// attestation. Shaped so ServiceNow (or any downstream consumer) can read the
// identities and roles directly off the attestation payload.
type sodAttestation struct {
	Committer  string   `json:"committer"`
	Approvers  []string `json:"approvers"`
	Deployers  []string `json:"deployers"`
	Compliant  bool     `json:"compliant"`
	Violations []string `json:"violations,omitempty"`

	// incomplete: a role identity is simply not recorded (yet). Not a
	// violation — the evidence cannot be evaluated. Unexported: never
	// serialized into the attestation payload.
	incomplete bool
	// collision: two roles share an identity — an actual SoD violation.
	collision bool
}

// identityFromTags resolves the committer identity from a trail's free-form
// tags. CI pipelines are expected to set one of these keys (e.g. via
// `fides trail start --committer <email>`) when they start a trail.
func identityFromTags(tags map[string]string) string {
	for _, key := range []string{"committer", "author", "git_author"} {
		if v := strings.TrimSpace(tags[key]); v != "" {
			return v
		}
	}
	return ""
}

// evaluateSegregationOfDuties proves committer != approver != deployer by
// checking that the committer, every recorded approver, and every recorded
// deployer are pairwise-distinct identities. Any missing identity (empty
// committer, no approver, no deployer) cannot be proven distinct and is
// therefore treated as non-compliant — the safe default for a compliance gate.
func evaluateSegregationOfDuties(committer string, approvers, deployers []string) sodAttestation {
	res := sodAttestation{
		Committer: committer,
		Approvers: approvers,
		Deployers: deployers,
		Compliant: true,
	}

	if committer == "" {
		res.Compliant = false
		res.incomplete = true
		res.Violations = append(res.Violations, "committer identity unknown")
	}
	if len(approvers) == 0 {
		res.Compliant = false
		res.incomplete = true
		res.Violations = append(res.Violations, "no approver recorded")
	}
	if len(deployers) == 0 {
		res.Compliant = false
		res.incomplete = true
		res.Violations = append(res.Violations, "no deployer recorded")
	}

	if committer != "" {
		for _, a := range approvers {
			if a == committer {
				res.Compliant = false
				res.collision = true
				res.Violations = append(res.Violations, "committer "+committer+" is also an approver")
			}
		}
		for _, d := range deployers {
			if d == committer {
				res.Compliant = false
				res.collision = true
				res.Violations = append(res.Violations, "committer "+committer+" is also the deployer")
			}
		}
	}
	for _, d := range deployers {
		for _, a := range approvers {
			if d == a {
				res.Compliant = false
				res.collision = true
				res.Violations = append(res.Violations, "deployer "+d+" is also an approver")
			}
		}
	}

	return res
}

// recordSegregationOfDutiesAttestation evaluates and records the
// segregation-of-duties attestation on a trail from its commit metadata
// (committer tag) and recorded trail_approvals (approver / deployer roles),
// chaining it into the trail's tamper-evidence ledger. Called from both the
// change-gate verdict and `fides approve` so the evidence is refreshed on
// every gate/approval action.
func (s *Server) recordSegregationOfDutiesAttestation(ctx context.Context, orgID, trailID uuid.UUID) (sodAttestation, error) {
	entries, err := s.effectiveApprovals(ctx, orgID, trailID)
	if err != nil {
		return sodAttestation{}, err
	}
	result, err := s.evaluateTrailSoD(ctx, trailID, entries)
	if err != nil {
		return sodAttestation{}, err
	}
	return s.recordSoDResult(ctx, orgID, trailID, result)
}

// evaluateTrailSoD evaluates segregation of duties from the trail's committer
// tag and its effective approvals, without recording anything.
func (s *Server) evaluateTrailSoD(ctx context.Context, trailID uuid.UUID, entries []approvalEntry) (sodAttestation, error) {
	var tagsBytes []byte
	if err := s.q(ctx).QueryRowContext(ctx,
		`SELECT COALESCE(tags, '{}'::jsonb) FROM trails WHERE id = $1`, trailID).Scan(&tagsBytes); err != nil {
		return sodAttestation{}, err
	}
	committer := identityFromTags(unmarshalJSONB(tagsBytes))
	var approvers, deployers []string
	for _, e := range entries {
		if e.role == "deployer" {
			deployers = append(deployers, e.by)
		} else {
			approvers = append(approvers, e.by)
		}
	}
	return evaluateSegregationOfDuties(committer, approvers, deployers), nil
}

// recordSoDResult chains an evaluated SoD result into the trail's ledger.
func (s *Server) recordSoDResult(ctx context.Context, orgID, trailID uuid.UUID, result sodAttestation) (sodAttestation, error) {

	// Incomplete evidence (a role not yet recorded) is not a violation: skip
	// recording so the attestation stays MISSING — still gate-blocking — rather
	// than chaining an irreversible false verdict into the append-only ledger.
	// This evaluation runs on every approval POST, so the first (deployer)
	// approval of each deploy used to poison the trail with "no approver
	// recorded" milliseconds before the approver sign-off landed. An actual
	// identity collision is still recorded immediately.
	if result.incomplete && !result.collision {
		log.Printf("segregation-of-duties: trail %s: evidence incomplete (%v) — not recording a verdict yet", trailID, result.Violations)
		return result, nil
	}

	payload, err := json.Marshal(result)
	if err != nil {
		return sodAttestation{}, err
	}

	// Idempotent: only chain a new attestation when the verdict actually changed.
	// The change-gate verdict is served on a GET and this also runs on every
	// approval POST, so without this guard repeated reads/no-op approvals would
	// append duplicate SoD attestations to the append-only ledger on every call
	// (#282). Compare against the trail's most recent SoD attestation payload
	// (canonicalized, since Postgres re-serializes JSONB).
	var lastPayload string
	err = s.q(ctx).QueryRowContext(ctx,
		`SELECT payload::text FROM attestations
		 WHERE trail_id = $1 AND type_name = $2
		 ORDER BY created_at DESC, id DESC LIMIT 1`, trailID, SegregationOfDutiesAttestationType).Scan(&lastPayload)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return sodAttestation{}, err
	}
	if err == nil && ledger.CanonicalJSON(lastPayload) == ledger.CanonicalJSON(string(payload)) {
		return result, nil // unchanged verdict — don't append a duplicate
	}

	if err := s.appendAttestation(ctx, &models.Attestation{
		ID:          uuid.New(),
		TrailID:     trailID,
		Name:        SegregationOfDutiesAttestationType,
		TypeName:    SegregationOfDutiesAttestationType,
		Payload:     string(payload),
		IsCompliant: result.Compliant,
	}, nil, attestationEvidence{}); err != nil {
		return sodAttestation{}, err
	}

	if os.Getenv("FIDES_EVENTS_ENABLED") == "true" && orgID != uuid.Nil {
		_ = events.Enqueue(ctx, s.q(ctx), orgID, "compliance.evaluated", map[string]any{
			"trail_id": trailID.String(), "attestation": SegregationOfDutiesAttestationType, "compliant": result.Compliant,
		})
	}

	return result, nil
}

// emitSegregationOfDutiesAttestation is a best-effort wrapper for callers
// (change-gate, approve) where the attestation is a valuable side-effect but
// must never fail the primary request the caller is servicing.
func (s *Server) emitSegregationOfDutiesAttestation(ctx context.Context, orgID, trailID uuid.UUID) *sodAttestation {
	// Detach from the request. When an HTTP client hangs up mid-request its
	// context is cancelled, and on the RLS path that also poisons the pinned
	// connection: lib/pq marks the conn bad from watchCancel, database/sql then
	// closes the *sql.Conn, and every query after that returns sql.ErrConnDone.
	// This emitter runs last in both change-gate and approve, so it was where
	// that surfaced — and being best-effort it logged and returned nil, losing
	// the attestation silently. Compliance evidence must not depend on the
	// client still waiting. Reproduced by TestIntegrationScopedConnPoisonedByCancel
	// in pkg/db. See #405.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sodWriteTimeout)
	defer cancel()

	// WithoutCancel keeps context values, including the request's pinned (now
	// possibly closed) querier — so under RLS take a fresh tenant-scoped
	// connection rather than inherit the poisoned one.
	if s.DB != nil && orgID != uuid.Nil && db.RLSEnabled() {
		conn, release, err := db.ScopedConn(ctx, s.DB, orgID.String())
		if err != nil {
			log.Printf("segregation-of-duties attestation: trail %s: scoped conn: %v", trailID, err)
			return nil
		}
		defer release()
		ctx = db.WithQuerier(ctx, conn)
	}

	result, err := s.recordSegregationOfDutiesAttestation(ctx, orgID, trailID)
	if err != nil {
		log.Printf("segregation-of-duties attestation: trail %s: %v", trailID, err)
		return nil
	}
	return &result
}
