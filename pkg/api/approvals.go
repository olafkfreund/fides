package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"fides/pkg/auth"
	"fides/pkg/ledger"
)

// approvalIdentity is approverIdentity, except that a service-account key is
// attributed to its own account: otherwise every account would share
// "service-account" and could withdraw another's approval (#571).
func approvalIdentity(p *auth.Principal) string {
	if p.Kind == "service" && p.ServiceAccountID != uuid.Nil {
		return "service-account:" + p.ServiceAccountID.String()
	}
	return approverIdentity(p)
}

func approverIdentity(p *auth.Principal) string {
	if p.Email != "" {
		return p.Email
	}
	if p.UserID != uuid.Nil {
		return p.UserID.String()
	}
	return "service-account"
}

// delegationOutcome is the resolved verdict for an on_behalf_of request. It is
// computed by resolveApprovalDelegation from the server config gate and the
// authenticated principal — deliberately DB-free so it is unit-testable.
type delegationOutcome struct {
	// requested is true when a non-empty on_behalf_of value was supplied.
	requested bool
	// honored is true only when delegation is enabled AND the caller is an
	// authorized service principal. When false, on_behalf_of MUST be ignored and
	// the approval attributed to the token principal (behave exactly as today).
	honored bool
	// onBehalfOf is the trimmed human identity to attribute the approval to,
	// meaningful only when requested is true.
	onBehalfOf string
}

// delegatedApprovalEnabled reports whether on-behalf-of approval delegation is
// switched on server-side. Default-deny: only "true" enables it.
func delegatedApprovalEnabled() bool {
	return os.Getenv("FIDES_DELEGATED_APPROVAL_ENABLED") == "true"
}

// humanApprovalRequired switches on the #571 counting rules: only a chained,
// covering approver sign-off by a logged-in session counts as human.
func humanApprovalRequired() bool {
	return os.Getenv("FIDES_REQUIRE_HUMAN_APPROVAL") == "true"
}

// resolveApprovalDelegation decides whether an on_behalf_of value may be
// honored. Secure by default: a delegated approval is honored ONLY when
//   - delegation is explicitly enabled via config, AND
//   - the authenticated principal is a service token (Kind=="service"), AND
//   - that principal is permitted to delegate — either by holding the
//     may_delegate_approvals capability, or by holding the Admin role.
//
// Any other case (flag off, human session, service account with neither, empty
// value) leaves honored=false so the caller is never silently upgraded from a
// service token to a human session.
//
// **The capability exists so that Admin does not have to.** Requiring Admin
// coupled two things that should not be: recording who signed off on a deploy,
// and being able to create service accounts, rewrite controls and register
// users. A deploy tool needs the first and should not be trusted with the
// second — but the alternative was approvals the change gate silently refuses
// to count, which is worse than either. A Writer-scoped account granted this
// one permission can now record a countable sign-off and administer nothing.
//
// Admin is still accepted, so no deployment breaks on upgrade. It is the
// broader grant, not the intended one.
func resolveApprovalDelegation(enabled bool, p *auth.Principal, onBehalfOf string) delegationOutcome {
	v := strings.TrimSpace(onBehalfOf)
	if v == "" {
		return delegationOutcome{}
	}
	permitted := p != nil && (p.MayDelegateApprovals || p.Role == auth.RoleAdmin)
	honored := enabled && p != nil && p.Kind == "service" && permitted
	return delegationOutcome{requested: true, honored: honored, onBehalfOf: v}
}

// validApproverIdentity reports whether s is a syntactically-valid bare email
// identity (no display name, no angle brackets). Used to validate on_behalf_of.
func validApproverIdentity(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	addr, err := mail.ParseAddress(s)
	if err != nil {
		return false
	}
	// mail.ParseAddress also accepts `Name <e@x>`; require the bare address so a
	// delegated identity cannot smuggle a display name into approved_by.
	return addr.Address == s
}

// handleRecordApproval records a segregation-of-duties approval on a trail by the
// authenticated principal (a human session or a machine service account).
//
// It optionally accepts on_behalf_of to record a real human approval attributed
// to a logged-in user when the caller is a shared service token (the SARC portal
// case). Delegation can also admit a read-only service account when enabled
// and explicitly granted; see resolveApprovalDelegation.
func (s *Server) handleRecordApproval(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		Reason string `json:"reason"`
		// Role distinguishes the segregation-of-duties role this approval
		// represents: "approver" (default, a reviewer sign-off) or "deployer"
		// (the identity that will trigger/perform the deployment).
		Role string `json:"role"`
		// OnBehalfOf, when set and honored, attributes this approval to a human
		// approver (email) rather than the calling service token. Honored only
		// under the delegation gate (see resolveApprovalDelegation).
		OnBehalfOf string `json:"on_behalf_of"`
		// Action is "approve" (default) or "revoke", which withdraws this
		// identity's current approval as a new entry (#571).
		Action string `json:"action"`
	}
	decodeErr := json.NewDecoder(r.Body).Decode(&req)
	if decodeErr != nil {
		req.OnBehalfOf = ""
	}
	del := resolveApprovalDelegation(delegatedApprovalEnabled(), p, req.OnBehalfOf)
	if !del.honored && !requireMutationRole(w, r, auth.RoleWriter) {
		return
	}
	if decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
		badRequest(w, decodeErr)
		return
	}
	trailID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.Error(w, "invalid trail id", http.StatusBadRequest)
		return
	}
	if !s.requireTrailInOrg(w, r, trailID) || s.rejectExposureLedgerTrail(w, r, trailID) {
		return
	}
	role := strings.TrimSpace(strings.ToLower(req.Role))
	if role == "" {
		role = "approver"
	}
	if role != "approver" && role != "deployer" {
		http.Error(w, "role must be 'approver' or 'deployer'", http.StatusBadRequest)
		return
	}
	action := strings.TrimSpace(strings.ToLower(req.Action))
	if action == "" {
		action = "approve"
	}
	if action != "approve" && action != "revoke" {
		http.Error(w, "action must be 'approve' or 'revoke'", http.StatusBadRequest)
		return
	}

	// Resolve delegation. Default identity is the authenticated principal.
	approver := approvalIdentity(p)
	kind := p.Kind
	var delegatedBy any // nil => SQL NULL

	if del.honored {
		// A delegated approval is being recorded — validate the target identity.
		if !validApproverIdentity(del.onBehalfOf) {
			http.Error(w, "on_behalf_of must be a valid email identity", http.StatusBadRequest)
			return
		}
		// Prefer proof that the identity is a real user in this org.
		var known bool
		if err := s.q(r.Context()).QueryRowContext(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM users WHERE org_id = $1 AND lower(email) = lower($2))`,
			p.OrgID, del.onBehalfOf).Scan(&known); err != nil {
			internalError(w, err)
			return
		}
		if !known {
			http.Error(w, "on_behalf_of does not match a known user in the organization", http.StatusBadRequest)
			return
		}
		// Honor the delegation: attribute to the human, record the delegating
		// service principal for audit, and emit an audit trail entry.
		delegatingPrincipal := approvalIdentity(p)
		approver = del.onBehalfOf
		kind = "session"
		if humanApprovalRequired() {
			kind = "delegated" // recorded, never counted as human (#571)
		}
		delegatedBy = delegatingPrincipal
		log.Printf("delegated approval: delegated_by=%q on_behalf_of=%q trail=%s org=%s role=%s",
			delegatingPrincipal, approver, trailID, p.OrgID, role)
	}

	entry := ledger.Approval{TrailID: trailID.String(), ApprovedBy: approver, ApproverKind: kind, Role: role,
		Action: action, Reason: req.Reason}
	if delegatedBy != nil {
		entry.DelegatedBy, _ = delegatedBy.(string)
	}
	if err := s.appendApproval(r.Context(), p.OrgID, &entry); errors.Is(err, errNothingToRevoke) {
		http.Error(w, "no approval to revoke", http.StatusConflict)
		return
	} else if err != nil {
		internalError(w, err)
		return
	}

	status := "approved"
	if action == "revoke" {
		status = "revoked"
	}
	resp := map[string]any{"status": status, "approved_by": approver, "kind": kind, "role": role,
		"action": action, "artifact_digests": entry.ArtifactDigests, "entry_hash": entry.EntryHash}
	if del.honored {
		resp["delegated_by"] = delegatedBy
	}
	// Refresh the segregation-of-duties evidence (committer != approver !=
	// deployer) on every recorded approval. Best-effort: never fails the
	// approval the caller is recording.
	if sod := s.emitSegregationOfDutiesAttestation(r.Context(), p.OrgID, trailID); sod != nil {
		resp["segregation_of_duties"] = sod
	}

	w.WriteHeader(http.StatusCreated)
	writeJSON(w, resp)
}

// handleListApprovals lists a trail's approvals.
func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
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
	page, ok := newListPage(w, r, orgID, timeKey("created_at"), uuidKey("id"), false)
	if !ok {
		return
	}
	rows, err := s.queryPage(r, page,
		`SELECT approved_by, approver_kind, COALESCE(reason, ''), COALESCE(NULLIF(role, ''), 'approver'), COALESCE(delegated_by, ''), action, artifact_digests, created_at /* page keys */
		 FROM trail_approvals WHERE trail_id = $1 AND org_id = $2`, trailID, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var by, kind, reason, role, delegatedBy, action string
		var digests pq.StringArray
		var created time.Time
		if err := rows.Scan(&by, &kind, &reason, &role, &delegatedBy, &action, &digests, &created); err != nil {
			internalError(w, err)
			return
		}
		entry := map[string]any{"approved_by": by, "approver_kind": kind, "reason": reason, "role": role,
			"action": action, "artifact_digests": digests, "created_at": created}
		if delegatedBy != "" {
			entry["delegated_by"] = delegatedBy
		}
		out = append(out, entry)
	}
	// A failed iteration must not read as a short result.
	if err := rows.Err(); err != nil {
		internalError(w, err)
		return
	}
	page.write(w, out)
}

var errNothingToRevoke = errors.New("no approval to revoke")

// appendApproval appends one entry to the trail's approval chain (#571),
// serialized per trail like appendAttestation, and commits its fides/gate
// refresh event with it (#574). A withdrawal is an entry too, so it refreshes
// the gate as well. It fills in the entry's digests, time and hashes.
func (s *Server) appendApproval(ctx context.Context, orgID uuid.UUID, e *ledger.Approval) error {
	trailID, err := uuid.Parse(e.TrailID)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := insertApproval(ctx, tx, orgID, e); err != nil {
			return err
		}
		return enqueueTrailChanged(ctx, tx, orgID, trailID, "approval")
	})
}

func insertApproval(ctx context.Context, tx *sql.Tx, orgID uuid.UUID, e *ledger.Approval) error {
	// Read the head in separate statements so they see the last lock holder's commit.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('approval-chain:' || $1::text, 0))`, e.TrailID); err != nil {
		return err
	}
	if e.Action == "revoke" {
		var latest string
		err := tx.QueryRowContext(ctx,
			`SELECT action FROM trail_approvals WHERE trail_id = $1 AND org_id = $2 AND approved_by = $3
			 ORDER BY created_at DESC, id DESC LIMIT 1`, e.TrailID, orgID, e.ApprovedBy).Scan(&latest)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && latest != "approve") {
			return errNothingToRevoke
		}
		if err != nil {
			return err
		}
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT entry_hash FROM trail_approvals WHERE trail_id = $1 AND entry_hash IS NOT NULL
		 ORDER BY created_at DESC, id DESC LIMIT 1`, e.TrailID).Scan(&e.PrevHash); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// The floor covers legacy rows too, so a chained entry never sorts before history.
	var floor sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT max(created_at) FROM trail_approvals WHERE trail_id = $1`, e.TrailID).Scan(&floor); err != nil {
		return err
	}
	digests := []string{}
	rows, err := tx.QueryContext(ctx, `SELECT sha256 FROM artifacts WHERE trail_id = $1 AND org_id = $2 ORDER BY sha256`, e.TrailID, orgID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return err
		}
		digests = append(digests, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	e.ArtifactDigests = digests
	e.CreatedAt = time.Now().UTC().Truncate(time.Microsecond)
	if floor.Valid && !e.CreatedAt.After(floor.Time) {
		e.CreatedAt = floor.Time.UTC().Add(time.Microsecond)
	}
	e.EntryHash = ledger.ApprovalHash(*e)
	var delegatedBy any
	if e.DelegatedBy != "" {
		delegatedBy = e.DelegatedBy
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind, reason, role, delegated_by,
		 action, artifact_digests, prev_hash, entry_hash, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		orgID, e.TrailID, e.ApprovedBy, e.ApproverKind, e.Reason, e.Role, delegatedBy,
		e.Action, pq.Array(e.ArtifactDigests), e.PrevHash, e.EntryHash, e.CreatedAt)
	return err
}

// approvalEntry is one identity's current (latest, non-revoked) approval.
type approvalEntry struct {
	by, kind, role, delegatedBy string
	digests                     []string
	chained                     bool
}

// effectiveApprovals returns each identity's latest entry on the trail,
// revokes dropped, in recording order (#571: the latest entry wins).
func (s *Server) effectiveApprovals(ctx context.Context, orgID, trailID uuid.UUID) ([]approvalEntry, error) {
	rows, err := s.q(ctx).QueryContext(ctx,
		`SELECT by, kind, role, action, delegated_by, artifact_digests, chained FROM (
		   SELECT DISTINCT ON (approved_by) approved_by AS by, approver_kind AS kind,
		          COALESCE(NULLIF(role, ''), 'approver') AS role, action, COALESCE(delegated_by, '') AS delegated_by,
		          artifact_digests, entry_hash IS NOT NULL AS chained, created_at, id
		     FROM trail_approvals WHERE trail_id = $1 AND org_id = $2
		    ORDER BY approved_by, created_at DESC, id DESC) latest
		 ORDER BY created_at, id`, trailID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []approvalEntry
	for rows.Next() {
		var e approvalEntry
		var action string
		var digests pq.StringArray
		if err := rows.Scan(&e.by, &e.kind, &e.role, &action, &e.delegatedBy, &digests, &e.chained); err != nil {
			return nil, err
		}
		if action == "revoke" {
			continue
		}
		e.digests = digests
		out = append(out, e)
	}
	// A failed iteration must not read as a short result.
	return out, rows.Err()
}

// countsAsHuman applies the human-approval rule. Switch off: today's count
// (a session or portal Basic Auth row, any role). Switch on: a chained approver
// sign-off by a real session, not delegated, covering every current artifact.
// covered reports whether only the digest coverage is missing (D9's stale).
func countsAsHuman(e approvalEntry, current []string) (counts, onlyUncovered bool) {
	if !humanApprovalRequired() {
		return e.kind == "session" || e.kind == "basic", false
	}
	if !e.chained || e.kind != "session" || e.delegatedBy != "" || e.role != "approver" {
		return false, false
	}
	for _, d := range current {
		if !slices.Contains(e.digests, d) {
			return false, true
		}
	}
	return true, false
}
