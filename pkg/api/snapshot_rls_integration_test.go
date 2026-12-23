package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fides/pkg/auth"
	"fides/pkg/db"
	"fides/pkg/events"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

// TestReportSnapshotSatisfiesTenantRLSIntegration is the regression test for
// https://github.com/olafkfreund/fides/issues/246.
//
// POST /api/v1/snapshots (handleReportSnapshot) used to begin its insert
// transaction on the raw, unscoped connection pool, which never had the
// tenant GUC (app.current_org) set. Under FIDES_RLS_ENABLED, the
// environment_snapshots RLS policy's WITH CHECK subquery
// (`environment_id IN (SELECT id FROM environments)`) is itself evaluated
// under RLS with no org context, returns an empty set, and the insert is
// rejected with `pq: new row violates row-level security policy for table
// "environment_snapshots" (42501)` -> the handler returned 500 for every
// request.
//
// This test spins up a real, non-superuser-scoped Postgres role (RLS is not
// enforced for the table owner/superuser), applies migrations +
// schema-rls.sql exactly as production does, and drives the handler over
// real HTTP. It also proves the secondary finding from the issue: once the
// snapshot write succeeds under the correct tenant context, the environment
// list's LastSnapshot derivation (a simple MAX(created_at) query scoped by
// the same RLS-pinned connection) immediately reflects it — i.e. the read
// side was never separately broken, it just never received a successfully
// committed row to find.
func TestReportSnapshotSatisfiesTenantRLSIntegration(t *testing.T) {
	superDSN := os.Getenv("FIDES_TEST_DB_DSN")
	if superDSN == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the snapshot RLS integration test")
	}

	readRepo := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}

	// --- Setup as superuser: schema, RLS, least-privilege app role, seed data.
	super, err := sql.Open("postgres", superDSN)
	if err != nil {
		t.Fatalf("open super: %v", err)
	}
	// Closed via Cleanup, not defer: deferred calls run before any t.Cleanup,
	// so this closed the pool before the row cleanup below could use it.
	t.Cleanup(func() { super.Close() })
	if err := super.Ping(); err != nil {
		t.Fatalf("ping: %v", err)
	}

	mustExec := func(q string, args ...any) {
		if _, err := super.Exec(q, args...); err != nil {
			t.Fatalf("exec failed: %v\nSQL: %.100s", err, q)
		}
	}
	if err := db.Migrate(context.Background(), super); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	mustExec(readRepo("schema-rls.sql"))
	mustExec(`DO $$ BEGIN
	            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_snap_app') THEN
	              CREATE ROLE fides_snap_app LOGIN PASSWORD 'app';
	            END IF;
	          END $$;
	          GRANT USAGE ON SCHEMA public TO fides_snap_app;
	          GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO fides_snap_app;
	          GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO fides_snap_app;`)

	orgID := uuid.New()
	envID := uuid.New()
	mustExec(`INSERT INTO organizations (id, name) VALUES ($1,$2)`, orgID, "org-"+orgID.String()[:8])
	mustExec(`INSERT INTO environments (id, org_id, name, type, description) VALUES ($1,$2,'prod-k8s','k8s','')`, envID, orgID)
	t.Cleanup(func() { _, _ = super.Exec(`DELETE FROM organizations WHERE id = $1`, orgID) })

	// --- The server's pool connects as the non-superuser app role so RLS applies.
	appDSN := withUserPassword(superDSN, "fides_snap_app", "app")
	appPool, err := sql.Open("postgres", appDSN)
	if err != nil {
		t.Fatalf("open app pool: %v", err)
	}
	defer appPool.Close()
	if err := appPool.Ping(); err != nil {
		t.Fatalf("app ping: %v", err)
	}

	t.Setenv("FIDES_RLS_ENABLED", "true")
	t.Setenv("FIDES_API_TOKEN", "unused-but-required")
	t.Setenv("FIDES_API_ORG_ID", uuid.NewString())

	srv := NewServer(appPool, nil, nil)
	token, err := srv.Sessions.Create(auth.Principal{OrgID: orgID, Role: auth.RoleAdmin, Kind: "session"}, time.Hour, time.Now())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	postSnapshot := func() *http.Response {
		body, _ := json.Marshal(map[string]any{
			"environment_id": envID.String(),
			"artifacts":      []any{},
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/snapshots", bytes.NewReader(body))
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		return resp
	}

	t.Run("transactional outbox", func(t *testing.T) {
		t.Setenv("FIDES_EVENTS_ENABLED", "true")
		flow, trail := uuid.New(), uuid.New()
		mustExec(`INSERT INTO flows(id, org_id, name) VALUES ($1, $2, 'outbox')`, flow, orgID)
		mustExec(`INSERT INTO trails(id, flow_id, name) VALUES ($1, $2, 'outbox')`, trail, flow)
		post := func(path string, body any, want int) {
			t.Helper()
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
			req.Header.Set("Content-Type", "application/json")
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatalf("POST %s: got %d, want %d", path, resp.StatusCode, want)
			}
		}
		snapshot := map[string]any{
			"environment_id": envID,
			"artifacts":      []map[string]string{{"sha256": uuid.NewString(), "service_name": "outbox"}},
		}
		attestation := reportAttestationReq{TrailID: trail.String(), Name: "outbox", TypeName: "outbox", Payload: "{}"}
		check := func(wantWrites, wantEvents int) {
			t.Helper()
			var attestations, snapshots, artifacts, eventCount int
			err := super.QueryRow(`SELECT
				(SELECT count(*) FROM attestations WHERE trail_id = $1),
				(SELECT count(*) FROM environment_snapshots WHERE environment_id = $2),
				(SELECT count(*) FROM snapshot_artifacts a JOIN environment_snapshots s ON s.id = a.snapshot_id WHERE s.environment_id = $2),
				(SELECT count(*) FROM integration_events WHERE org_id = $3)`,
				trail, envID, orgID).Scan(&attestations, &snapshots, &artifacts, &eventCount)
			if err != nil || attestations != wantWrites || snapshots != wantWrites || artifacts != wantWrites || eventCount != wantEvents {
				t.Fatalf("attestations=%d snapshots=%d artifacts=%d events=%d: %v", attestations, snapshots, artifacts, eventCount, err)
			}
		}

		const grantInsert = "GRANT INSERT ON integration_events TO fides_snap_app"
		mustExec("REVOKE INSERT ON integration_events FROM fides_snap_app")
		defer mustExec(grantInsert)
		post("/api/v1/attestations", attestation, http.StatusInternalServerError)
		post("/api/v1/snapshots", snapshot, http.StatusInternalServerError)
		check(0, 0)

		mustExec(grantInsert)
		post("/api/v1/attestations", attestation, http.StatusCreated)
		post("/api/v1/snapshots", snapshot, http.StatusCreated)
		// The attestation commits compliance.evaluated and trail.changed (#574).
		check(1, 4)

		mustExec("REVOKE DELETE ON integration_events, integration_event_deliveries FROM fides_snap_app")
		defer mustExec("GRANT DELETE ON integration_events, integration_event_deliveries TO fides_snap_app")
		sink := &outboxTestSink{}
		dispatcher := events.NewDispatcher(appPool, sink)
		if _, err := dispatcher.DispatchBatch(context.Background()); err != nil {
			t.Fatalf("dispatch as restricted app role: %v", err)
		}
		var delivered int
		if err := super.QueryRow(`SELECT count(*) FROM integration_events e
			JOIN integration_event_deliveries d ON d.event_id = e.id
			WHERE e.org_id = $1 AND e.status = 'delivered' AND d.status = 'delivered'`, orgID).Scan(&delivered); err != nil || delivered != 4 {
			t.Fatalf("delivered with the restricted app role: %d, %v", delivered, err)
		}

		mustExec("REVOKE INSERT ON integration_events FROM fides_snap_app")
		t.Setenv("FIDES_EVENTS_ENABLED", "false")
		post("/api/v1/attestations", attestation, http.StatusCreated)
		post("/api/v1/snapshots", snapshot, http.StatusCreated)
		check(2, 4)
		mustExec(`DELETE FROM environment_snapshots WHERE environment_id = $1`, envID)
	})

	// This is the exact repro from the issue: POST with an empty artifacts
	// array against a real, RLS-enabled environment_snapshots table. Before
	// the fix, this returns 500 with a 42501 RLS violation logged server-side.
	resp := postSnapshot()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 from POST /api/v1/snapshots, got %d", resp.StatusCode)
	}
	var reported snapshotReportResponse
	if err := json.NewDecoder(resp.Body).Decode(&reported); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if reported.SnapshotID == uuid.Nil {
		t.Fatalf("expected a non-nil snapshot_id in the response")
	}

	// Confirm the row actually landed (as superuser, bypassing RLS for the check).
	var count int
	if err := super.QueryRow(`SELECT COUNT(*) FROM environment_snapshots WHERE id = $1 AND environment_id = $2`,
		reported.SnapshotID, envID).Scan(&count); err != nil {
		t.Fatalf("verify snapshot row: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 environment_snapshots row for id=%s, got %d", reported.SnapshotID, count)
	}

	digest := uuid.NewString()
	mustExec(`INSERT INTO artifacts (sha256, org_id, name, type) VALUES ($1,$2,'registered-image','docker')`, digest, orgID)
	mustExec(`INSERT INTO snapshot_artifacts (snapshot_id, artifact_sha256, service_name, runtime_digest)
	          VALUES ($1,$2,'web',$2)`, reported.SnapshotID, digest)

	// Secondary finding from the issue: does GET /api/v1/environments now
	// surface the snapshot (LastSnapshot / "last_reported_at")? It should,
	// since it derives from the same environment_snapshots row via the same
	// RLS-scoped connection.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/environments", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	getResp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET environments: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from GET /api/v1/environments, got %d", getResp.StatusCode)
	}
	var envs []struct {
		ID           string `json:"id"`
		LastSnapshot string `json:"lastSnapshot"`
		Running      []struct {
			Service    string `json:"service"`
			SHA256     string `json:"sha256"`
			Registered bool   `json:"registered"`
			Name       string `json:"name"`
		} `json:"running"`
	}
	if err := json.NewDecoder(getResp.Body).Decode(&envs); err != nil {
		t.Fatalf("decode environments: %v", err)
	}
	var found bool
	for _, e := range envs {
		if e.ID == envID.String() {
			found = true
			if e.LastSnapshot == "No snapshot reported yet" || e.LastSnapshot == "" {
				t.Fatalf("expected environment %s to show a reported snapshot time, got %q", envID, e.LastSnapshot)
			}
			if len(e.Running) != 1 || e.Running[0].Service != "web" || e.Running[0].SHA256 != digest ||
				!e.Running[0].Registered || e.Running[0].Name != "registered-image" {
				t.Fatalf("unexpected running artifacts: %+v", e.Running)
			}
		}
	}
	if !found {
		t.Fatalf("environment %s not present in GET /api/v1/environments response", envID)
	}

	mustExec(`REVOKE SELECT ON snapshot_artifacts FROM fides_snap_app`)
	defer mustExec(`GRANT SELECT ON snapshot_artifacts TO fides_snap_app`)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, release, err := db.ScopedConn(ctx, appPool, orgID.String())
	if err != nil {
		t.Fatalf("ScopedConn: %v", err)
	}
	defer release()
	ctx = db.WithQuerier(ctx, conn)
	ctx = auth.WithPrincipal(ctx, &auth.Principal{OrgID: orgID, Role: auth.RoleAdmin})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/environments", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	srv.handleListEnvironments(rec, req)
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "internal server error\n" {
		t.Fatalf("GET environments after revoking snapshot artifact access: HTTP %d: %s", rec.Code, rec.Body.String())
	}

	var scopedOrg string
	if err := conn.QueryRowContext(ctx, "SELECT current_setting('app.current_org')").Scan(&scopedOrg); err != nil || scopedOrg != orgID.String() {
		t.Fatalf("scoped follow-up query = (%q, %v), want (%q, nil)", scopedOrg, err, orgID)
	}
}

type outboxTestSink struct{}

func (*outboxTestSink) Name() string                                { return "restricted-role-test" }
func (*outboxTestSink) Deliver(context.Context, events.Event) error { return nil }
