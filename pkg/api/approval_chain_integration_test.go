package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"fides/pkg/auth"
	"fides/pkg/db"
	"fides/pkg/ledger"
)

// TestIntegrationApprovalChain covers #571: approvals are an append-only,
// hash-chained log bound to the trail's artifacts, and with
// FIDES_REQUIRE_HUMAN_APPROVAL only an authenticated human session's
// covering approver sign-off counts. Subtests are named <case>/sql|row|gate so
// each plan step can cite the ones it turns green.
func TestIntegrationApprovalChain(t *testing.T) {
	f := newRouteAuthFixture(t)
	ctx := context.Background()
	org := uuid.MustParse(f.own["org"])
	var digestN atomic.Int64
	digestN.Store(0x571000)

	newTrail := func(t *testing.T, tags string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if tags == "" {
			tags = "{}"
		}
		mustExec(t, f.pool, `INSERT INTO trails (id, flow_id, name, tags) VALUES ($1, $2, $3, $4::jsonb)`,
			id, f.own["flow"], "approval-chain-"+id.String()[:8], tags)
		return id
	}
	bind := func(t *testing.T, trail uuid.UUID) string {
		t.Helper()
		sha := fmt.Sprintf("%064x", digestN.Add(1))
		mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type) VALUES ($1, $2, $3, 'x', 'docker')`,
			sha, org, trail)
		return sha
	}
	session := func(name string) *auth.Principal {
		return &auth.Principal{OrgID: org, Kind: "session", Role: auth.RoleWriter, Email: name + "@example.invalid"}
	}
	post := func(t *testing.T, p *auth.Principal, trail uuid.UUID, body map[string]any, want int) map[string]any {
		t.Helper()
		rec := invokeRecordApproval(t, f.server, p, trail, body)
		if rec.Code != want {
			t.Fatalf("approval POST = %d, want %d: %s", rec.Code, want, rec.Body.String())
		}
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	rows := func(t *testing.T, trail uuid.UUID) []ledger.Approval {
		t.Helper()
		r, err := f.pool.Query(`SELECT trail_id::text, approved_by, approver_kind, COALESCE(reason, ''), role, action,
			COALESCE(delegated_by, ''), artifact_digests, created_at, COALESCE(prev_hash, ''), entry_hash
			FROM trail_approvals WHERE trail_id = $1 ORDER BY created_at, id`, trail)
		if err != nil {
			t.Fatalf("read approvals: %v", err)
		}
		defer r.Close()
		var out []ledger.Approval
		for r.Next() {
			var a ledger.Approval
			var digests pq.StringArray
			var entry sql.NullString
			if err := r.Scan(&a.TrailID, &a.ApprovedBy, &a.ApproverKind, &a.Reason, &a.Role, &a.Action,
				&a.DelegatedBy, &digests, &a.CreatedAt, &a.PrevHash, &entry); err != nil {
				t.Fatal(err)
			}
			a.ArtifactDigests, a.EntryHash, a.Legacy = digests, entry.String, !entry.Valid
			out = append(out, a)
		}
		if err := r.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	gate := func(t *testing.T, trail uuid.UUID) (map[string]any, map[string]any) {
		t.Helper()
		out, err := f.server.computeChangeGate(ctx, org, trail)
		if err != nil {
			t.Fatalf("change gate: %v", err)
		}
		return out, out["approvals"].(map[string]any)
	}
	humans := func(t *testing.T, trail uuid.UUID) int {
		t.Helper()
		_, ap := gate(t, trail)
		return ap["human_approvers"].(int)
	}
	switchOn := func(t *testing.T, on bool) {
		t.Setenv("FIDES_REQUIRE_HUMAN_APPROVAL", map[bool]string{true: "true", false: "false"}[on])
	}
	stale := func(t *testing.T, ap map[string]any) []string {
		t.Helper()
		s, ok := ap["stale"].([]string)
		if !ok {
			t.Fatalf("approvals.stale missing or not a list: %#v", ap["stale"])
		}
		return s
	}
	verify := func(t *testing.T, trail uuid.UUID, wantLegacy int) []ledger.Approval {
		t.Helper()
		rs := rows(t, trail)
		if n, err := ledger.VerifyApprovals(rs); err != nil || n != wantLegacy {
			t.Fatalf("VerifyApprovals = %d, %v; want %d, nil", n, err, wantLegacy)
		}
		return rs
	}
	newServiceKey := func(t *testing.T, name string) string {
		t.Helper()
		rec := serveMutation(t, f.handler, "POST /api/v1/tenant/service-accounts",
			`{"name":"`+name+`","role":"Writer"}`, f.sessions[auth.RoleAdmin], http.StatusCreated, "")
		var acct struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &acct); err != nil {
			t.Fatal(err)
		}
		rec = serveMutation(t, f.handler, "POST /api/v1/tenant/service-accounts/"+acct.ID+"/keys", `{}`,
			f.sessions[auth.RoleAdmin], http.StatusCreated, "")
		var key struct {
			APIKey string `json:"api_key"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &key); err != nil {
			t.Fatal(err)
		}
		return key.APIKey
	}
	routed := func(t *testing.T, cred routeCredential, trail uuid.UUID, body string, want int) {
		t.Helper()
		serveMutation(t, f.handler, "POST /api/v1/trails/"+trail.String()+"/approvals", body, cred, want, "")
	}

	t.Run("append-only", func(t *testing.T) {
		trail := newTrail(t, "")
		t.Run("row", func(t *testing.T) {
			post(t, session("alice"), trail, map[string]any{"reason": "one"}, http.StatusCreated)
			post(t, session("alice"), trail, map[string]any{"reason": "two"}, http.StatusCreated)
			rs := verify(t, trail, 0)
			if len(rs) != 2 || rs[0].PrevHash != "" || rs[1].PrevHash != rs[0].EntryHash || rs[0].EntryHash == "" {
				t.Fatalf("want two linked entries, got %+v", rs)
			}
		})
	})

	t.Run("trigger", func(t *testing.T) {
		trail := newTrail(t, "")
		t.Run("sql", func(t *testing.T) {
			mustExec(t, f.pool, `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind) VALUES ($1, $2, 'seed', 'session')`, org, trail)
			for _, stmt := range []string{
				`UPDATE trail_approvals SET reason = 'x' WHERE trail_id = $1`,
				`DELETE FROM trail_approvals WHERE trail_id = $1`,
			} {
				if _, err := f.pool.Exec(stmt, trail); err == nil || !strings.Contains(err.Error(), "append-only") {
					t.Errorf("%s: err = %v, want append-only", stmt, err)
				}
			}
			mustExec(t, f.pool, `DELETE FROM trails WHERE id = $1`, trail)
			var n int
			_ = f.pool.QueryRow(`SELECT count(*) FROM trail_approvals WHERE trail_id = $1`, trail).Scan(&n)
			if n != 0 {
				t.Fatalf("trail cascade left %d approvals", n)
			}
			// Tenant cascade: a throwaway organization with its own trail.
			tmpOrg, tmpFlow, tmpTrail := uuid.New(), uuid.New(), uuid.New()
			mustExec(t, f.pool, `INSERT INTO organizations (id, name) VALUES ($1, $2)`, tmpOrg, "approval-cascade-"+tmpOrg.String()[:8])
			mustExec(t, f.pool, `INSERT INTO flows (id, org_id, name, description) VALUES ($1, $2, 'f', '')`, tmpFlow, tmpOrg)
			mustExec(t, f.pool, `INSERT INTO trails (id, flow_id, name) VALUES ($1, $2, 't')`, tmpTrail, tmpFlow)
			mustExec(t, f.pool, `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind) VALUES ($1, $2, 'seed', 'session')`, tmpOrg, tmpTrail)
			mustExec(t, f.pool, `DELETE FROM organizations WHERE id = $1`, tmpOrg)
			_ = f.pool.QueryRow(`SELECT count(*) FROM trail_approvals WHERE org_id = $1`, tmpOrg).Scan(&n)
			if n != 0 {
				t.Fatalf("tenant cascade left %d approvals", n)
			}
		})
	})

	t.Run("digests", func(t *testing.T) {
		trail := newTrail(t, "")
		a, b := bind(t, trail), bind(t, trail)
		t.Run("row", func(t *testing.T) {
			post(t, session("alice"), trail, map[string]any{}, http.StatusCreated)
			rs := rows(t, trail)
			want := []string{a, b}
			slices.Sort(want)
			if len(rs) != 1 || !slices.Equal(rs[0].ArtifactDigests, want) {
				t.Fatalf("artifact_digests = %v, want %v", rs, want)
			}
		})
	})

	t.Run("covered", func(t *testing.T) {
		trail := newTrail(t, "")
		bind(t, trail)
		post(t, session("alice"), trail, map[string]any{}, http.StatusCreated)
		t.Run("gate", func(t *testing.T) {
			switchOn(t, true)
			_, ap := gate(t, trail)
			if ap["human_approvers"] != 1 || len(stale(t, ap)) != 0 {
				t.Fatalf("covered approval: %#v", ap)
			}
		})
	})

	t.Run("stale", func(t *testing.T) {
		trail := newTrail(t, "")
		bind(t, trail)
		post(t, session("alice"), trail, map[string]any{}, http.StatusCreated)
		bind(t, trail)
		t.Run("gate", func(t *testing.T) {
			switchOn(t, true)
			_, ap := gate(t, trail)
			if ap["human_approvers"] != 0 || !slices.Equal(stale(t, ap), []string{"alice@example.invalid"}) {
				t.Fatalf("stale approval: %#v", ap)
			}
			switchOn(t, false)
			if got := humans(t, trail); got != 1 {
				t.Fatalf("switch off: human_approvers = %d, want 1", got)
			}
		})
	})

	t.Run("delegated-flip", func(t *testing.T) {
		t.Setenv("FIDES_DELEGATED_APPROVAL_ENABLED", "true")
		delegate := "bob-571@example.invalid"
		mustExec(t, f.pool, `INSERT INTO users (org_id, name, email, role) VALUES ($1, 'Bob', $2, 'Writer')`, org, delegate)
		svc := &auth.Principal{OrgID: org, Role: auth.RoleWriter, Kind: "service", MayDelegateApprovals: true}
		trail := newTrail(t, "")
		switchOn(t, false)
		post(t, svc, trail, map[string]any{"on_behalf_of": delegate}, http.StatusCreated)
		post(t, session("carol"), trail, map[string]any{}, http.StatusCreated)
		t.Run("row", func(t *testing.T) {
			for _, r := range rows(t, trail) {
				if r.ApprovedBy == delegate && (r.ApproverKind != "session" || r.DelegatedBy == "") {
					t.Fatalf("switch-off delegated row = %+v, want session with delegated_by", r)
				}
			}
		})
		t.Run("gate", func(t *testing.T) {
			switchOn(t, false)
			if got := humans(t, trail); got != 2 {
				t.Fatalf("switch off: human_approvers = %d, want 2", got)
			}
			switchOn(t, true)
			if got := humans(t, trail); got != 1 {
				t.Fatalf("switch on, same rows: human_approvers = %d, want 1", got)
			}
		})
		t.Run("row-on", func(t *testing.T) {
			switchOn(t, true)
			trail := newTrail(t, "")
			out := post(t, svc, trail, map[string]any{"on_behalf_of": delegate}, http.StatusCreated)
			rs := rows(t, trail)
			if len(rs) != 1 || rs[0].ApproverKind != "delegated" || rs[0].DelegatedBy == "" || out["kind"] != "delegated" {
				t.Fatalf("switch-on delegated row = %+v, response %v", rs, out)
			}
		})
	})

	t.Run("deployer", func(t *testing.T) {
		trail := newTrail(t, "")
		post(t, session("dave"), trail, map[string]any{"role": "deployer"}, http.StatusCreated)
		t.Run("gate", func(t *testing.T) {
			switchOn(t, true)
			_, ap := gate(t, trail)
			if ap["human_approvers"] != 0 || !slices.Contains(ap["deployers"].([]string), "dave@example.invalid") {
				t.Fatalf("deployer: %#v", ap)
			}
		})
	})

	t.Run("basic", func(t *testing.T) {
		t.Setenv("PORTAL_USERNAME", "portal-admin")
		t.Setenv("PORTAL_PASSWORD", "portal-basic-571")
		t.Setenv("FIDES_API_ORG_ID", f.own["org"])
		trail := newTrail(t, "")
		routed(t, func(r *http.Request) { r.SetBasicAuth("portal-admin", "portal-basic-571") }, trail, `{}`, http.StatusCreated)
		t.Run("row", func(t *testing.T) {
			rs := rows(t, trail)
			if len(rs) != 1 || rs[0].ApproverKind != "basic" {
				t.Fatalf("basic auth row = %+v, want approver_kind basic", rs)
			}
		})
		t.Run("gate", func(t *testing.T) {
			switchOn(t, true)
			if got := humans(t, trail); got != 0 {
				t.Fatalf("switch on: human_approvers = %d, want 0", got)
			}
			switchOn(t, false)
			if got := humans(t, trail); got != 1 {
				t.Fatalf("switch off: human_approvers = %d, want 1", got)
			}
		})
	})

	t.Run("revoke", func(t *testing.T) {
		trail := newTrail(t, "")
		bind(t, trail)
		post(t, session("alice"), trail, map[string]any{}, http.StatusCreated)
		out := post(t, session("alice"), trail, map[string]any{"action": "revoke"}, http.StatusCreated)
		t.Run("row", func(t *testing.T) {
			if out["status"] != "revoked" {
				t.Errorf("revoke response status = %v, want revoked", out["status"])
			}
			rs := verify(t, trail, 0)
			if len(rs) != 2 || rs[1].Action != "revoke" {
				t.Fatalf("want approve then revoke, got %+v", rs)
			}
			rec := serveMutation(t, f.handler, "GET /api/v1/trails/"+trail.String()+"/approvals", "",
				f.sessions[auth.RoleWriter], http.StatusOK, "")
			var list []map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
				t.Fatalf("list: %v: %s", err, rec.Body.String())
			}
			if len(list) != 2 || list[0]["action"] != "approve" || list[1]["action"] != "revoke" ||
				list[0]["artifact_digests"] == nil || list[1]["artifact_digests"] == nil {
				t.Fatalf("list = %v", list)
			}
			before := len(rows(t, trail))
			rec = invokeRecordApproval(t, f.server, session("carol"), trail, map[string]any{"action": "revoke"})
			if rec.Code != http.StatusConflict || strings.TrimSpace(rec.Body.String()) != "no approval to revoke" {
				t.Fatalf("revoke without approval = %d %s", rec.Code, rec.Body.String())
			}
			if after := len(rows(t, trail)); after != before {
				t.Fatalf("refused revoke wrote a row: %d -> %d", before, after)
			}
		})
		t.Run("gate", func(t *testing.T) {
			switchOn(t, false)
			_, ap := gate(t, trail)
			if ap["human_approvers"] != 0 || slices.Contains(ap["approvers"].([]string), "alice@example.invalid") {
				t.Fatalf("revoked approver still counted: %#v", ap)
			}
			sod, err := f.server.recordSegregationOfDutiesAttestation(ctx, org, trail)
			if err != nil || slices.Contains(sod.Approvers, "alice@example.invalid") {
				t.Fatalf("SoD approvers = %v, %v", sod.Approvers, err)
			}
		})
	})

	t.Run("service-identity", func(t *testing.T) {
		trail := newTrail(t, "")
		keyX, keyY := newServiceKey(t, "approver-x"), newServiceKey(t, "approver-y")
		t.Run("row", func(t *testing.T) {
			routed(t, routeBearer(keyX), trail, `{}`, http.StatusCreated)
			routed(t, routeBearer(keyY), trail, `{}`, http.StatusCreated)
			rs := rows(t, trail)
			if len(rs) != 2 || rs[0].ApprovedBy == rs[1].ApprovedBy || !strings.HasPrefix(rs[0].ApprovedBy, "service-account:") {
				t.Fatalf("service identities = %+v", rs)
			}
			x := rs[0].ApprovedBy
			routed(t, routeBearer(keyY), trail, `{"action":"revoke"}`, http.StatusCreated)
			latest := map[string]string{}
			for _, r := range rows(t, trail) {
				latest[r.ApprovedBy] = r.Action
			}
			if latest[x] != "approve" {
				t.Fatalf("Y's revoke touched X: %v", latest)
			}
			routed(t, routeBearer(keyX), trail, `{"action":"revoke"}`, http.StatusCreated)
			routed(t, routeBearer(keyX), trail, `{"action":"revoke"}`, http.StatusConflict)
		})
	})

	t.Run("legacy", func(t *testing.T) {
		trail := newTrail(t, "")
		mustExec(t, f.pool, `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind) VALUES ($1, $2, 'legacy@example.invalid', 'session')`, org, trail)
		t.Run("gate", func(t *testing.T) {
			switchOn(t, false)
			if got := humans(t, trail); got != 1 {
				t.Fatalf("switch off: human_approvers = %d, want 1", got)
			}
			switchOn(t, true)
			if got := humans(t, trail); got != 0 {
				t.Fatalf("switch on: human_approvers = %d, want 0", got)
			}
		})
	})

	t.Run("future-legacy", func(t *testing.T) {
		trail := newTrail(t, "")
		mustExec(t, f.pool, `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind, created_at)
			VALUES ($1, $2, 'future@example.invalid', 'session', now() + interval '1 hour')`, org, trail)
		t.Run("row", func(t *testing.T) {
			post(t, session("alice"), trail, map[string]any{}, http.StatusCreated)
			rs := verify(t, trail, 1)
			if len(rs) != 2 || !rs[1].CreatedAt.After(rs[0].CreatedAt) || rs[1].Legacy {
				t.Fatalf("chained entry sorts before future legacy row: %+v", rs)
			}
		})
	})

	t.Run("concurrent", func(t *testing.T) {
		trail := newTrail(t, "")
		bind(t, trail)
		t.Run("row", func(t *testing.T) {
			start := make(chan struct{})
			var wg sync.WaitGroup
			codes := make([]int, 10)
			for i := range codes {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					codes[i] = invokeRecordApproval(t, f.server, session(fmt.Sprintf("racer%d", i)), trail, map[string]any{}).Code
				}(i)
			}
			close(start)
			wg.Wait()
			for i, c := range codes {
				if c != http.StatusCreated {
					t.Fatalf("racer %d got %d", i, c)
				}
			}
			rs := verify(t, trail, 0)
			for i := 1; i < len(rs); i++ {
				if !rs[i].CreatedAt.After(rs[i-1].CreatedAt) {
					t.Fatalf("created_at not strictly increasing at %d", i)
				}
			}
			if len(rs) != 10 {
				t.Fatalf("rows = %d, want 10", len(rs))
			}
		})
	})

	t.Run("sod-withdraw", func(t *testing.T) {
		mustExec(t, f.pool, `INSERT INTO controls (org_id, key, name, required_types) VALUES ($1, 'sod-571', 'SoD', '{segregation-of-duties}')`, org)
		trail := newTrail(t, `{"committer":"committer-571@example.invalid"}`)
		post(t, session("approver-571"), trail, map[string]any{"role": "approver"}, http.StatusCreated)
		post(t, session("deployer-571"), trail, map[string]any{"role": "deployer"}, http.StatusCreated)
		state := func(t *testing.T) string {
			t.Helper()
			out, _ := gate(t, trail)
			if slices.Contains(out["passed"].([]string), "sod-571") {
				return "passed"
			}
			for _, m := range out["missing_evidence"].([]map[string]any) {
				if m["control"] == "sod-571" {
					return "missing"
				}
			}
			return "other"
		}
		t.Run("gate", func(t *testing.T) {
			switchOn(t, false)
			if got := state(t); got != "passed" {
				t.Fatalf("complete SoD: control %s, want passed", got)
			}
			post(t, session("deployer-571"), trail, map[string]any{"role": "deployer", "action": "revoke"}, http.StatusCreated)
			if got := state(t); got != "missing" {
				t.Fatalf("after the only deployer withdrew: control %s, want missing", got)
			}
			if out, _ := gate(t, trail); out["approved"] != false {
				t.Fatalf("approved = %v after withdrawal", out["approved"])
			}
			post(t, session("deployer-571"), trail, map[string]any{"role": "deployer"}, http.StatusCreated)
			if got := state(t); got != "passed" {
				t.Fatalf("after re-approval: control %s, want passed", got)
			}
		})
	})

	// Last: the down script rewrites the whole fixture schema.
	t.Run("rollback-cycle", func(t *testing.T) {
		trail := newTrail(t, "")
		t.Run("sql", func(t *testing.T) {
			for _, r := range []struct{ by, action, at string }{
				{"alice@example.invalid", "approve", "1 minute"},
				{"bob@example.invalid", "approve", "2 minutes"},
				{"bob@example.invalid", "revoke", "3 minutes"},
			} {
				mustExec(t, f.pool, `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind, action, entry_hash, prev_hash, created_at)
					VALUES ($1, $2, $3, 'session', $4, $6, '', now() - interval '1 hour' + $5::interval)`, org, trail, r.by, r.action, r.at, r.by+"|"+r.action)
			}
			down, err := os.ReadFile("../../pkg/db/rollback/0035_trail_approval_chain.down.sql")
			if err != nil {
				t.Fatal(err)
			}
			mustExec(t, f.pool, string(down))
			count := func(q string, args ...any) int {
				t.Helper()
				var n int
				if err := f.pool.QueryRow(q, args...).Scan(&n); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
				return n
			}
			var left []string
			r, err := f.pool.Query(`SELECT approved_by FROM trail_approvals WHERE trail_id = $1`, trail)
			if err != nil {
				t.Fatal(err)
			}
			for r.Next() {
				var by string
				_ = r.Scan(&by)
				left = append(left, by)
			}
			r.Close()
			if !slices.Equal(left, []string{"alice@example.invalid"}) {
				t.Fatalf("after rollback rows = %v, want only alice", left)
			}
			if count(`SELECT count(*) FROM pg_constraint WHERE conname = 'trail_approvals_trail_id_approved_by_key' AND connamespace = current_schema()::regnamespace`) != 1 {
				t.Fatal("unique constraint not restored")
			}
			if count(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'trail_approvals' AND column_name IN ('action','artifact_digests','prev_hash','entry_hash')`) != 0 {
				t.Fatal("chain columns not dropped")
			}
			if count(`SELECT count(*) FROM pg_trigger WHERE tgname = 'trail_approvals_append_only' AND tgrelid = 'trail_approvals'::regclass`) != 0 {
				t.Fatal("trigger not dropped")
			}
			if count(`SELECT count(*) FROM schema_migrations WHERE version = '0035_trail_approval_chain.sql'`) != 0 {
				t.Fatal("0035 still recorded as applied")
			}
			if err := db.Migrate(ctx, f.pool); err != nil {
				t.Fatalf("re-upgrade: %v", err)
			}
			if count(`SELECT count(*) FROM pg_trigger WHERE tgname = 'trail_approvals_append_only' AND tgrelid = 'trail_approvals'::regclass`) != 1 {
				t.Fatal("trigger not re-created by the upgrade")
			}
			if count(`SELECT count(*) FROM trail_approvals WHERE trail_id = $1 AND entry_hash IS NULL`, trail) != 1 {
				t.Fatal("surviving row is not legacy after the upgrade")
			}
		})
	})
}
