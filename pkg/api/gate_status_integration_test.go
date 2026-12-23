package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"fides/pkg/auth"
	"fides/pkg/gitstatus"
	"fides/pkg/models"
)

// gateFixture seeds trails, attestations and approvals for the fides/gate
// tests (#574) on top of the route fixture's own tenant.
type gateFixture struct {
	*routeAuthFixture
	n int
}

const gateRepo = "https://github.com/acme/app.git"

// newGateFixture archives the route fixture's seed control and adds a control
// requiring sast and unit and one requiring unit alone, so a trail with a
// failing sast and no unit has one failed and one missing control.
func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	f := newRouteAuthFixture(t)
	mustExec(t, f.pool, `UPDATE controls SET archived = true WHERE org_id = $1`, f.own["org"])
	mustExec(t, f.pool, `INSERT INTO controls (id, org_id, key, name, required_types)
		VALUES ($1, $2, 'gate-574', 'Gate test', ARRAY['sast','unit'])`, uuid.NewString(), f.own["org"])
	mustExec(t, f.pool, `INSERT INTO controls (id, org_id, key, name, required_types)
		VALUES ($1, $2, 'gate-574-unit', 'Gate unit test', ARRAY['unit'])`, uuid.NewString(), f.own["org"])
	return &gateFixture{routeAuthFixture: f}
}

func (g *gateFixture) next() int { g.n++; return g.n }

func (g *gateFixture) commit() string { return fmt.Sprintf("%040x", 0x574000+g.next()) }

func (g *gateFixture) flow(t *testing.T) string {
	t.Helper()
	id := uuid.NewString()
	mustExec(t, g.pool, `INSERT INTO flows (id, org_id, name) VALUES ($1, $2, $3)`,
		id, g.own["org"], fmt.Sprintf("gate flow %d", g.next()))
	return id
}

// trail inserts a trail; age orders trails of one flow (larger is newer).
func (g *gateFixture) trail(t *testing.T, flow, repo, commit string, age int) string {
	t.Helper()
	id := uuid.NewString()
	mustExec(t, g.pool, `INSERT INTO trails (id, flow_id, name, git_repository, git_commit, created_at)
		VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))`,
		id, flow, fmt.Sprintf("gate trail %d", g.next()), repo, commit, age)
	return id
}

func (g *gateFixture) attest(t *testing.T, trail, typ string, compliant bool) {
	t.Helper()
	mustExec(t, g.pool, `INSERT INTO attestations (id, trail_id, name, type_name, payload, is_compliant)
		VALUES ($1, $2, $3, $3, '{}', $4)`, uuid.NewString(), trail, typ, compliant)
}

func (g *gateFixture) approve(t *testing.T, trail string) {
	t.Helper()
	mustExec(t, g.pool, `INSERT INTO trail_approvals (org_id, trail_id, approved_by, approver_kind)
		VALUES ($1, $2, $3, 'session')`, g.own["org"], trail, fmt.Sprintf("approver%d@example.invalid", g.next()))
}

// green inserts a trail that passes the gate: compliant sast and unit plus a
// human approval.
func (g *gateFixture) green(t *testing.T, flow, repo, commit string, age int) string {
	t.Helper()
	id := g.trail(t, flow, repo, commit, age)
	g.attest(t, id, "sast", true)
	g.attest(t, id, "unit", true)
	g.approve(t, id)
	return id
}

func publishOnce(t *testing.T, g *gateFixture, trail string) gitstatus.GateResult {
	t.Helper()
	var got *gitstatus.GateResult
	err := g.server.PublishGate(context.Background(), uuid.MustParse(g.own["org"]), uuid.MustParse(trail),
		gitstatus.ProviderGitHub, func(r gitstatus.GateResult) error { got = &r; return nil })
	if err != nil {
		t.Fatalf("PublishGate: %v", err)
	}
	if got == nil {
		t.Fatal("PublishGate did not publish")
	}
	return *got
}

func wantGate(t *testing.T, got, want gitstatus.GateResult) {
	t.Helper()
	if got != want {
		t.Fatalf("gate = %+v, want %+v", got, want)
	}
}

func TestIntegrationPublishGate(t *testing.T) {
	g := newGateFixture(t)
	flow := g.own["flow"]

	t.Run("verdict", func(t *testing.T) {
		red := g.trail(t, flow, gateRepo, g.commit(), 0)
		g.attest(t, red, "sast", false) // failed; unit missing; no approval
		wantGate(t, publishOnce(t, g, red),
			gitstatus.GateResult{Trails: 1, Held: 1, Failed: 1, Missing: 1, NoApproval: 1})

		wantGate(t, publishOnce(t, g, g.green(t, flow, gateRepo, g.commit(), 0)),
			gitstatus.GateResult{Approved: true, Trails: 1})
	})

	t.Run("serialised", func(t *testing.T) {
		commit := g.commit()
		trail := g.green(t, flow, gateRepo, commit, 0)
		org, id := uuid.MustParse(g.own["org"]), uuid.MustParse(trail)

		entered := make(chan gitstatus.GateResult, 1)
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unblock()
		errA := make(chan error, 1)
		go func() {
			errA <- g.server.PublishGate(context.Background(), org, id, gitstatus.ProviderGitHub, func(r gitstatus.GateResult) error {
				entered <- r
				<-release
				return nil
			})
		}()
		select {
		case a := <-entered:
			wantGate(t, a, gitstatus.GateResult{Approved: true, Trails: 1})
		case <-time.After(10 * time.Second):
			t.Fatal("A never published")
		}

		// A failing attestation commits while A still holds the lock.
		g.attest(t, trail, "unit", false)

		gotB := make(chan gitstatus.GateResult, 1)
		errB := make(chan error, 1)
		go func() {
			errB <- g.server.PublishGate(context.Background(), org, id, gitstatus.ProviderGitHub, func(r gitstatus.GateResult) error {
				gotB <- r
				return nil
			})
		}()

		waiting := 0
		for deadline := time.Now().Add(10 * time.Second); waiting != 1 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			// Only a waiter on this commit's gate lock, in this database, counts.
			if err := g.pool.QueryRow(`WITH k AS (SELECT hashtextextended('gate-status:' || lower($1), 0) AS v)
				SELECT count(*) FROM pg_locks, k
				WHERE locktype = 'advisory' AND NOT granted
				  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				  AND classid::bigint = (k.v >> 32) & 4294967295 AND objid::bigint = k.v & 4294967295
				  AND objsubid = 1`, commit).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
		if waiting != 1 {
			t.Fatalf("B is not waiting on the gate lock (%d waiters)", waiting)
		}
		select {
		case b := <-gotB:
			t.Fatalf("B published %+v while A held the lock", b)
		default:
		}

		unblock()
		if err := <-errA; err != nil {
			t.Fatalf("A: %v", err)
		}
		select {
		case b := <-gotB:
			wantGate(t, b, gitstatus.GateResult{Trails: 1, Held: 1, Failed: 2})
		case <-time.After(10 * time.Second):
			t.Fatal("B never published")
		}
		if err := <-errB; err != nil {
			t.Fatalf("B: %v", err)
		}
	})

	t.Run("commit", func(t *testing.T) {
		commit := g.commit()
		f1, f2 := g.flow(t), g.flow(t)
		t1 := g.green(t, f1, gateRepo, commit, 0)
		t2 := g.trail(t, f2, "git@github.com:acme/app.git", commit, 0) // same repository, scp form
		g.attest(t, t2, "sast", false)
		g.attest(t, t2, "unit", true)
		g.approve(t, t2)

		held := gitstatus.GateResult{Trails: 2, Held: 1, Failed: 1}
		wantGate(t, publishOnce(t, g, t1), held)
		wantGate(t, publishOnce(t, g, t2), held)

		// A newer passing run of F2 supersedes its failed run.
		t3 := g.green(t, f2, gateRepo, commit, 10)
		// The same SHA on another repository, newest in F1 and failing, does not count.
		other := g.trail(t, f1, "https://github.com/acme/other.git", commit, 20)
		g.attest(t, other, "sast", false)

		// A malformed remote on the same commit is skipped, never a panic.
		g.trail(t, f2, "user:pw@host-without-colon", commit, 30)

		ok := gitstatus.GateResult{Approved: true, Trails: 2}
		wantGate(t, publishOnce(t, g, t3), ok)
		wantGate(t, publishOnce(t, g, t1), ok)

		// GitHub posts to owner/repo, so a deeper path of the same repository
		// shares the status and its failing trail counts.
		deep := g.trail(t, g.flow(t), "https://github.com/acme/app/extra.git", commit, 0)
		g.attest(t, deep, "sast", false)
		wantGate(t, publishOnce(t, g, t1),
			gitstatus.GateResult{Trails: 3, Held: 1, Failed: 1, Missing: 1, NoApproval: 1})
	})
}

// countRows runs a count query against the fixture pool.
func countRows(t *testing.T, pool *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIntegrationAttestationEnqueuesTrailChanged(t *testing.T) {
	g := newGateFixture(t)
	t.Setenv("FIDES_EVENTS_ENABLED", "true") // after the fixture, which turns events off
	trail := g.green(t, g.own["flow"], gateRepo, g.commit(), 0)
	wantGate(t, publishOnce(t, g, trail), gitstatus.GateResult{Approved: true, Trails: 1})

	// The branch-protection handler's shape: no ingest org, so no compliance.evaluated.
	if err := g.server.appendAttestation(context.Background(), &models.Attestation{
		ID: uuid.New(), TrailID: uuid.MustParse(trail), Name: "branch-protection", TypeName: "unit",
		Payload: "{}", IsCompliant: false,
	}, nil, attestationEvidence{}); err != nil {
		t.Fatalf("appendAttestation: %v", err)
	}

	if n := countRows(t, g.pool, `SELECT count(*) FROM integration_events
		WHERE event_type = 'trail.changed' AND org_id = $1 AND payload->>'trail_id' = $2
		AND payload->>'cause' = 'attestation'`, g.own["org"], trail); n != 1 {
		t.Fatalf("trail.changed events = %d, want 1", n)
	}
	if n := countRows(t, g.pool, `SELECT count(*) FROM integration_events WHERE event_type = 'compliance.evaluated'`); n != 0 {
		t.Fatalf("compliance.evaluated events = %d, want 0 (producer semantics unchanged)", n)
	}
	wantGate(t, publishOnce(t, g, trail), gitstatus.GateResult{Trails: 1, Held: 1, Failed: 2})
}

func TestIntegrationApprovalEnqueuesTrailChanged(t *testing.T) {
	g := newGateFixture(t)
	t.Setenv("FIDES_EVENTS_ENABLED", "true") // after the fixture, which turns events off
	writer := g.sessions[auth.RoleWriter]
	const body = `{"reason":"gate test"}`

	trail := g.trail(t, g.own["flow"], gateRepo, g.commit(), 0)
	serveMutation(t, g.handler, "POST /api/v1/trails/"+trail+"/approvals", body, writer, 201, "")
	if n := countRows(t, g.pool, `SELECT count(*) FROM integration_events
		WHERE event_type = 'trail.changed' AND org_id = $1 AND payload->>'trail_id' = $2
		AND payload->>'cause' = 'approval' AND NOT payload ? 'approved_by'`, g.own["org"], trail); n != 1 {
		t.Fatalf("approval trail.changed events = %d, want 1", n)
	}

	// A withdrawal refreshes the gate too (#571).
	serveMutation(t, g.handler, "POST /api/v1/trails/"+trail+"/approvals", `{"action":"revoke"}`, writer, 201, "")
	if n := countRows(t, g.pool, `SELECT count(*) FROM integration_events
		WHERE event_type = 'trail.changed' AND payload->>'trail_id' = $1 AND payload->>'cause' = 'approval'`, trail); n != 2 {
		t.Fatalf("trail.changed events after withdrawal = %d, want 2", n)
	}

	// A failed enqueue must take the approval down with it.
	mustExec(t, g.pool, `ALTER TABLE integration_events ADD CONSTRAINT fixture_fail_trail_changed
		CHECK (event_type <> 'trail.changed') NOT VALID`) // existing rows stay
	second := g.trail(t, g.own["flow"], gateRepo, g.commit(), 0)
	serveMutation(t, g.handler, "POST /api/v1/trails/"+second+"/approvals", body, writer, 500, "")
	if n := countRows(t, g.pool, `SELECT count(*) FROM trail_approvals WHERE trail_id = $1`, second); n != 0 {
		t.Fatalf("approval rows after a failed enqueue = %d, want 0", n)
	}
}

func TestIntegrationTrailCreationEnqueuesTrailChanged(t *testing.T) {
	g := newGateFixture(t)
	t.Setenv("FIDES_EVENTS_ENABLED", "true") // after the fixture, which turns events off
	commit := g.commit()
	first := g.green(t, g.own["flow"], gateRepo, commit, -10)
	wantGate(t, publishOnce(t, g, first), gitstatus.GateResult{Approved: true, Trails: 1})

	// A re-run of the same flow and commit that never records evidence.
	body := fmt.Sprintf(`{"flow_id":%q,"name":"rerun","git_repository":%q,"git_commit":%q}`, g.own["flow"], gateRepo, commit)
	rec := serveMutation(t, g.handler, "POST /api/v1/trails", body, g.sessions[auth.RoleWriter], 201, "")
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("create trail: %v %s", err, rec.Body.String())
	}
	if n := countRows(t, g.pool, `SELECT count(*) FROM integration_events
		WHERE event_type = 'trail.changed' AND org_id = $1 AND payload->>'trail_id' = $2
		AND payload->>'cause' = 'trail'`, g.own["org"], created.ID); n != 1 {
		t.Fatalf("trail creation trail.changed events = %d, want 1", n)
	}
	// The evidence-less re-run supersedes the green run: both controls are missing.
	wantGate(t, publishOnce(t, g, created.ID),
		gitstatus.GateResult{Trails: 1, Held: 1, Missing: 2, NoApproval: 1})

	// A trail without a commit has nothing to gate and enqueues nothing.
	serveMutation(t, g.handler, "POST /api/v1/trails", fmt.Sprintf(`{"flow_id":%q,"name":"no-commit"}`, g.own["flow"]),
		g.sessions[auth.RoleWriter], 201, "")
	if n := countRows(t, g.pool, `SELECT count(*) FROM integration_events WHERE event_type = 'trail.changed'`); n != 1 {
		t.Fatalf("trail.changed events = %d after a commit-less trail, want 1", n)
	}
}
