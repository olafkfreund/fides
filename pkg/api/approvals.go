package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"fides/pkg/auth"
	"fides/pkg/db"
	"fides/pkg/events"
	"fides/pkg/gitstatus"
)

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
	if !s.requireTrailInOrg(w, r, trailID) {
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

	// Resolve delegation. Default identity is the authenticated principal.
	approver := approverIdentity(p)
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
		delegatingPrincipal := approverIdentity(p)
		approver = del.onBehalfOf
		kind = "session"
		delegatedBy = delegatingPrincipal
		log.Printf("delegated approval: delegated_by=%q on_behalf_of=%q trail=%s org=%s role=%s",
			delegatingPrincipal, approver, trailID, p.OrgID, role)
	}

	// The approval and its fides/gate refresh event commit together (#574).
	if err := s.recordApprovalTx(r.Context(), p.OrgID, trailID, approver, kind, req.Reason, role, delegatedBy); err != nil {
		internalError(w, err)
		return
	}

	resp := map[string]any{"status": "approved", "approved_by": approver, "kind": kind, "role": role}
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

// recordApprovalTx upserts the approval and enqueues its trail.changed event in
// one transaction, on the request's pinned connection under RLS. It commits
// before the caller's SoD refresh, which opens its own transaction.
func (s *Server) recordApprovalTx(ctx context.Context, orgID, trailID uuid.UUID, approver, kind, reason, role string, delegatedBy any) error {
	tx, err := db.BeginTx(ctx, s.DB, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind, reason, role, delegated_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 ON CONFLICT (trail_id, approved_by) DO UPDATE SET reason = EXCLUDED.reason, role = EXCLUDED.role, delegated_by = EXCLUDED.delegated_by, created_at = CURRENT_TIMESTAMP`,
		orgID, trailID, approver, kind, reason, role, delegatedBy); err != nil {
		return err
	}
	if os.Getenv("FIDES_EVENTS_ENABLED") == "true" {
		if err := events.Enqueue(ctx, tx, orgID, gitstatus.TrailChangedEventType, map[string]any{
			"trail_id": trailID.String(), "cause": "approval",
		}); err != nil {
			return err
		}
	}
	return tx.Commit()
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
		`SELECT approved_by, approver_kind, COALESCE(reason, ''), COALESCE(NULLIF(role, ''), 'approver'), COALESCE(delegated_by, ''), created_at /* page keys */
		 FROM trail_approvals WHERE trail_id = $1 AND org_id = $2`, trailID, orgID)
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var by, kind, reason, role, delegatedBy string
		var created time.Time
		if err := rows.Scan(&by, &kind, &reason, &role, &delegatedBy, &created); err != nil {
			internalError(w, err)
			return
		}
		entry := map[string]any{"approved_by": by, "approver_kind": kind, "reason": reason, "role": role, "created_at": created}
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
