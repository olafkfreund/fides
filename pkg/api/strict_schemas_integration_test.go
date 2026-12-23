package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"fides/pkg/auth"
	"fides/pkg/db"
)

const attestationSettingsPath = "/api/v1/tenant/attestation-settings"

func readStrictSetting(t *testing.T, f *routeAuthFixture, cred routeCredential) bool {
	t.Helper()
	rec := serveMutation(t, f.handler, "GET "+attestationSettingsPath, "", cred, http.StatusOK, "")
	var got struct {
		Strict *bool `json:"strict_attestation_schemas"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Strict == nil {
		t.Fatalf("settings body %q: %v", rec.Body.String(), err)
	}
	return *got.Strict
}

func TestIntegrationAttestationSettings(t *testing.T) {
	f := newRouteAuthFixture(t)
	admin, viewer := f.sessions[auth.RoleAdmin], f.sessions[auth.RoleViewer]
	foreign := routeSession(t, f.server, f.other["org"], auth.RoleViewer, time.Hour)

	if readStrictSetting(t, f, viewer) {
		t.Fatal("missing settings row must read as off")
	}
	f.denied(t, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":true}`, f.sessions[auth.RoleWriter], http.StatusForbidden, "")
	serveMutation(t, f.handler, "POST "+attestationSettingsPath, `{}`, admin, http.StatusBadRequest, "strict_attestation_schemas is required")
	serveMutation(t, f.handler, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":true}`, admin, http.StatusOK, `{"strict_attestation_schemas":true}`)
	if !readStrictSetting(t, f, viewer) {
		t.Fatal("setting did not persist")
	}
	if readStrictSetting(t, f, foreign) {
		t.Fatal("another tenant sees this tenant's setting")
	}
	serveMutation(t, f.handler, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":false}`, admin, http.StatusOK, `{"strict_attestation_schemas":false}`)
	if readStrictSetting(t, f, viewer) {
		t.Fatal("setting did not turn off")
	}
}

// The policy and the migration's own grant to fides_app, proven by a login
// role whose only table access is membership of fides_app.
func TestIntegrationAttestationSettingsRLS(t *testing.T) {
	dsn := os.Getenv("FIDES_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set FIDES_TEST_DB_DSN to run the attestation settings RLS check")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := db.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := db.ApplyRLS(ctx, admin); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) { mustExec(t, admin, q, args...) }

	var appRole bool
	if err := admin.QueryRow(`SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = 'fides_app')`).Scan(&appRole); err != nil {
		t.Fatal(err)
	}
	if !appRole {
		exec("CREATE ROLE fides_app NOLOGIN")
		t.Cleanup(func() {
			exec("DROP OWNED BY fides_app")
			exec("DROP ROLE fides_app")
		})
	}
	migration, err := os.ReadFile("../../pkg/db/migrations/0035_tenant_attestation_settings.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(migration)) // idempotent; its IF EXISTS grant now fires
	for _, privilege := range []string{"SELECT", "INSERT", "UPDATE"} {
		var ok bool
		if err := admin.QueryRow(`SELECT has_table_privilege('fides_app', 'tenant_attestation_settings', $1)`, privilege).Scan(&ok); err != nil || !ok {
			t.Fatalf("fides_app lacks %s on tenant_attestation_settings: %v", privilege, err)
		}
	}

	user := "fides_strict_settings_" + uuid.New().String()[:8]
	role := pq.QuoteIdentifier(user)
	exec("CREATE ROLE " + role + " LOGIN PASSWORD 'test'")
	t.Cleanup(func() {
		exec("DROP OWNED BY " + role)
		exec("DROP ROLE " + role)
	})
	exec("GRANT USAGE ON SCHEMA public TO " + role)
	exec("GRANT SELECT ON organizations TO " + role)
	exec("GRANT fides_app TO " + role)
	app, err := sql.Open("postgres", withUserPassword(dsn, user, "test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })

	orgA, orgB, orgC := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO organizations (id, name) VALUES ($1, $1::uuid::text), ($2, $2::uuid::text), ($3, $3::uuid::text)`, orgA, orgB, orgC)
	t.Cleanup(func() { exec(`DELETE FROM organizations WHERE id IN ($1, $2, $3)`, orgA, orgB, orgC) })

	if err := db.WithOrgScope(ctx, app, orgA.String(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tenant_attestation_settings (org_id, strict_attestation_schemas) VALUES ($1, true)`, orgA)
		return err
	}); err != nil {
		t.Fatalf("own-tenant insert through fides_app: %v", err)
	}
	if err := db.WithOrgScope(ctx, app, orgB.String(), func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM tenant_attestation_settings WHERE org_id = $1`, orgA).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("tenant B sees tenant A's settings row")
		}
		res, err := tx.ExecContext(ctx, `UPDATE tenant_attestation_settings SET strict_attestation_schemas = false WHERE org_id = $1`, orgA)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 0 {
			t.Errorf("tenant B updated %d of tenant A's rows", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err = db.WithOrgScope(ctx, app, orgB.String(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tenant_attestation_settings (org_id) VALUES ($1)`, orgC)
		return err
	})
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) || pqErr.Code != "42501" {
		t.Fatalf("cross-tenant insert: want SQLSTATE 42501, got %v", err)
	}
}

type strictFixture struct {
	*routeAuthFixture
	t *testing.T
}

func (f strictFixture) setStrict(org string, on bool) {
	f.t.Helper()
	mustExec(f.t, f.pool, `INSERT INTO tenant_attestation_settings (org_id, strict_attestation_schemas) VALUES ($1, $2)
		ON CONFLICT (org_id) DO UPDATE SET strict_attestation_schemas = EXCLUDED.strict_attestation_schemas`, org, on)
}

func (f strictFixture) trail() string {
	f.t.Helper()
	id := uuid.NewString()
	mustExec(f.t, f.pool, `INSERT INTO trails (id, flow_id, name) VALUES ($1, $2, $3)`, id, f.own["flow"], "strict-"+id)
	return id
}

type storedVerdict struct {
	compliant bool
	reasons   []string // "code: message"
}

// report posts an attestation as the own Admin and reads its stored verdict.
func (f strictFixture) report(trail, typeName, payload string) storedVerdict {
	f.t.Helper()
	body, err := json.Marshal(reportAttestationReq{TrailID: trail, Name: "strict-probe", TypeName: typeName, Payload: payload})
	if err != nil {
		f.t.Fatal(err)
	}
	rec := serveMutation(f.t, f.handler, "POST /api/v1/attestations", string(body), f.sessions[auth.RoleAdmin], http.StatusCreated, "")
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		f.t.Fatalf("ingest body %q: %v", rec.Body.String(), err)
	}
	return f.verdict(created.ID)
}

func (f strictFixture) verdict(id string) storedVerdict {
	f.t.Helper()
	rec := serveMutation(f.t, f.handler, "GET /api/v1/attestations/"+id, "", f.sessions[auth.RoleViewer], http.StatusOK, "")
	var detail struct {
		IsCompliant      bool `json:"is_compliant"`
		ValidationErrors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"validation_errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		f.t.Fatalf("detail body %q: %v", rec.Body.String(), err)
	}
	v := storedVerdict{compliant: detail.IsCompliant}
	for _, e := range detail.ValidationErrors {
		v.reasons = append(v.reasons, e.Code+": "+e.Message)
	}
	return v
}

func (f strictFixture) wantSchemaMissing(v storedVerdict, typeName string) {
	f.t.Helper()
	want := `schema_missing: no JSON Schema or jq rules are registered for attestation type "` + typeName + `"`
	if v.compliant || len(v.reasons) != 1 || v.reasons[0] != want {
		f.t.Fatalf("want non-compliant with %q, got %+v", want, v)
	}
}

func (f strictFixture) wantCompliant(v storedVerdict) {
	f.t.Helper()
	if !v.compliant || len(v.reasons) != 0 {
		f.t.Fatalf("want compliant without validation errors, got %+v", v)
	}
}

func gateControls(t *testing.T, f *routeAuthFixture, trail string) (passed, failed []string) {
	t.Helper()
	out, err := f.server.computeChangeGate(context.Background(), uuid.MustParse(f.own["org"]), uuid.MustParse(trail))
	if err != nil {
		t.Fatal(err)
	}
	passed, _ = out["passed"].([]string)
	entries, _ := out["failed"].([]map[string]any)
	for _, e := range entries {
		key, _ := e["control"].(string)
		failed = append(failed, key)
	}
	return passed, failed
}

func TestIntegrationStrictAttestationSchemas(t *testing.T) {
	f := strictFixture{newRouteAuthFixture(t), t}
	own := f.own["org"]
	mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name) VALUES ($1, 'bare')`, own)
	mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name, jq_rules) VALUES ($1, 'jqonly', ARRAY['.ok == true'])`, own)
	mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name, schema) VALUES ($1, 'schemaed', '{"required":["ok"]}')`, own)

	t.Run("1 off", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.wantCompliant(f.report(f.trail(), "release-check", `{"ok":false}`))
		f.setStrict(own, false)
		f.wantCompliant(f.report(f.trail(), "release-check", `{"ok":false}`))
	})
	t.Run("2 unknown type", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, true)
		f.wantSchemaMissing(f.report(f.trail(), "release-check", `{"ok":true}`), "release-check")
	})
	t.Run("3 bare type", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, true)
		f.wantSchemaMissing(f.report(f.trail(), "bare", `{"ok":true}`), "bare")
	})
	t.Run("4a empty type unregistered", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, true)
		f.wantSchemaMissing(f.report(f.trail(), "", `{"ok":true}`), "")
	})
	t.Run("4b empty type registered", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, true)
		mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name, jq_rules) VALUES ($1, '', ARRAY['.ok == true'])`, own)
		t.Cleanup(func() { mustExec(t, f.pool, `DELETE FROM attestation_types WHERE org_id = $1 AND name = ''`, own) })
		f.wantCompliant(f.report(f.trail(), "", `{"ok":true}`))
	})
	t.Run("5 checked types", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, true)
		f.wantCompliant(f.report(f.trail(), "jqonly", `{"ok":true}`))
		f.wantCompliant(f.report(f.trail(), "schemaed", `{"ok":true}`))
	})
	t.Run("6 code.authorship exempt", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, true)
		f.wantCompliant(f.report(f.trail(), "code.authorship", `{"author_kind":"ai_agent","human_reviewer":"alice"}`))
	})
	t.Run("7 server-written flag.changed", func(t *testing.T) {
		f.setStrict(own, true)
		rec := serveMutation(t, f.handler, "POST /api/v1/flags/changed", `{"flag_key":"strict-probe","new_state":"on"}`, f.sessions[auth.RoleWriter], http.StatusCreated, "")
		var out struct {
			AttestationID string `json:"attestation_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("flag body %q: %v", rec.Body.String(), err)
		}
		var compliant bool
		if err := f.pool.QueryRow(`SELECT is_compliant FROM attestations WHERE id = $1`, out.AttestationID).Scan(&compliant); err != nil || !compliant {
			t.Fatalf("flag.changed stored compliant=%v: %v", compliant, err)
		}
	})
	t.Run("8 stored verdicts stay", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		mustExec(t, f.pool, `INSERT INTO controls (org_id, key, name, required_types) VALUES ($1, 'strict-probe', 'Strict probe', ARRAY['probe-type'])`, own)
		serveMutation(t, f.handler, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":false}`, f.sessions[auth.RoleAdmin], http.StatusOK, "")
		trail := f.trail()
		f.wantCompliant(f.report(trail, "probe-type", `{"ok":true}`))
		if passed, _ := gateControls(t, f.routeAuthFixture, trail); !slices.Contains(passed, "strict-probe") {
			t.Fatalf("before the flip: strict-probe not passed (%v)", passed)
		}
		// Flip through the production Admin endpoint (codex-diff r1 F2).
		serveMutation(t, f.handler, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":true}`, f.sessions[auth.RoleAdmin], http.StatusOK, "")
		var stored bool
		if err := f.pool.QueryRow(`SELECT bool_and(is_compliant) FROM attestations WHERE trail_id = $1`, trail).Scan(&stored); err != nil || !stored {
			t.Fatalf("stored verdict changed by the flip: %v, %v", stored, err)
		}
		if passed, _ := gateControls(t, f.routeAuthFixture, trail); !slices.Contains(passed, "strict-probe") {
			t.Fatalf("after the flip: strict-probe not passed (%v)", passed)
		}
		f.wantSchemaMissing(f.report(trail, "probe-type", `{"ok":true}`), "probe-type")
		if _, failed := gateControls(t, f.routeAuthFixture, trail); !slices.Contains(failed, "strict-probe") {
			t.Fatalf("after a strict report: strict-probe not failed (%v)", failed)
		}
	})
	t.Run("9 per tenant", func(t *testing.T) {
		f := strictFixture{f.routeAuthFixture, t}
		f.setStrict(own, false)
		f.setStrict(f.other["org"], true)
		f.wantCompliant(f.report(f.trail(), "release-check", `{"ok":true}`))
	})
}

type schemalessEntry struct {
	TypeName              string   `json:"type_name"`
	Registered            bool     `json:"registered"`
	Attestations          int      `json:"attestations"`
	CompliantAttestations int      `json:"compliant_attestations"`
	TrailCount            int      `json:"trail_count"`
	Trails                []string `json:"trails"`
	Controls              []string `json:"controls"`
}

func TestIntegrationSchemalessReport(t *testing.T) {
	f := strictFixture{newRouteAuthFixture(t), t}
	own, other := f.own["org"], f.other["org"]
	add := func(trail, typeName string, compliant bool) {
		t.Helper()
		mustExec(t, f.pool, `INSERT INTO attestations (trail_id, name, type_name, payload, is_compliant) VALUES ($1, 'seed', $2, '{}', $3)`, trail, typeName, compliant)
	}
	t1, t2 := f.trail(), f.trail()
	add(t1, "unknown", true)
	add(t1, "unknown", true)
	add(t2, "unknown", true)
	add(t2, "unknown", false) // the type already fails on t2
	mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name) VALUES ($1, 'bare')`, own)
	add(t1, "bare", true)
	mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name, jq_rules) VALUES ($1, 'jqonly', ARRAY['.ok == true'])`, own)
	add(t1, "jqonly", true)
	add(t1, FlagChangedAttestationType, true)
	add(t1, "code.authorship", true)
	add(t1, "", true)
	mustExec(t, f.pool, `INSERT INTO controls (org_id, key, name, required_types) VALUES ($1, 'needs-unknown', 'Needs unknown', ARRAY['unknown'])`, own)
	trails := make([]string, 51)
	for i := range trails {
		trails[i] = f.trail()
		add(trails[i], "many", true)
	}
	slices.Sort(trails)
	add(f.other["trail"], "foreign-only", true)
	f.setStrict(other, true)

	read := func() map[string]schemalessEntry {
		t.Helper()
		rec := serveMutation(t, f.handler, "GET /api/v1/attestation-types/schemaless", "", f.sessions[auth.RoleViewer], http.StatusOK, "")
		var body struct {
			Strict *bool             `json:"strict_attestation_schemas"`
			Types  []schemalessEntry `json:"types"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Strict == nil || *body.Strict || body.Types == nil {
			t.Fatalf("report body %q: %v", rec.Body.String(), err)
		}
		out := map[string]schemalessEntry{}
		for _, e := range body.Types {
			out[e.TypeName] = e
		}
		return out
	}
	got := read()
	for _, absent := range []string{"jqonly", FlagChangedAttestationType, "code.authorship", "foreign-only"} {
		if _, ok := got[absent]; ok {
			t.Errorf("report lists %q", absent)
		}
	}
	unknown := got["unknown"]
	if unknown.Registered || unknown.Attestations != 4 || unknown.CompliantAttestations != 3 || unknown.TrailCount != 1 ||
		!slices.Equal(unknown.Trails, []string{t1}) || !slices.Equal(unknown.Controls, []string{"needs-unknown"}) {
		t.Errorf("unknown entry = %+v", unknown)
	}
	if bare := got["bare"]; !bare.Registered || bare.TrailCount != 1 || bare.Controls == nil {
		t.Errorf("bare entry = %+v", bare)
	}
	if many := got["many"]; many.TrailCount != 51 || !slices.Equal(many.Trails, trails[:50]) {
		t.Errorf("many entry: trail_count %d, %d trails", many.TrailCount, len(many.Trails))
	}
	if _, ok := got[""]; !ok {
		t.Error("typeless rows are not listed while no \"\" type exists")
	}
	mustExec(t, f.pool, `INSERT INTO attestation_types (org_id, name, jq_rules) VALUES ($1, '', ARRAY['.ok == true'])`, own)
	if _, ok := read()[""]; ok {
		t.Error("typeless rows are listed although a \"\" type with a rule checks them")
	}
}

// With FIDES_RLS_ENABLED=false (the fixture's mode) nothing sets
// app.current_org. A stored true must still be honoured by a non-superuser,
// non-BYPASSRLS application role (codex-diff r1 F1): the superuser fixture
// pool bypasses RLS and cannot show this.
func TestIntegrationStrictSettingHonouredWithRLSOff(t *testing.T) {
	f := strictFixture{newRouteAuthFixture(t), t}
	var schema string
	if err := f.pool.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	user := "fides_strict_app_" + uuid.New().String()[:8]
	role, quoted := pq.QuoteIdentifier(user), pq.QuoteIdentifier(schema)
	for _, q := range []string{
		"CREATE ROLE " + role + " LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'test'",
		"GRANT USAGE ON SCHEMA " + quoted + ", public TO " + role,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + quoted + " TO " + role,
		"GRANT USAGE ON ALL SEQUENCES IN SCHEMA " + quoted + " TO " + role,
	} {
		mustExec(t, f.pool, q)
	}
	t.Cleanup(func() {
		mustExec(t, f.pool, "DROP OWNED BY "+role)
		mustExec(t, f.pool, "DROP ROLE "+role)
	})
	app, err := sql.Open("postgres", withUserPassword(os.Getenv("FIDES_TEST_DB_DSN"), user, "test")+" search_path="+schema+",public")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	srv := &Server{DB: app, Sessions: f.server.Sessions, States: auth.NewStateStore(),
		Secrets: f.server.Secrets, PolicyEngine: f.server.PolicyEngine}
	appFixture := *f.routeAuthFixture
	appFixture.server, appFixture.handler, appFixture.pool = srv, srv.Routes(), app
	g := strictFixture{&appFixture, t}

	// A true row stored outside the request must be honoured, never read as off.
	f.setStrict(f.own["org"], true)
	g.wantSchemaMissing(g.report(f.trail(), "release-check", `{"ok":true}`), "release-check")

	// The Admin endpoint writes through the application role, and ingest reads it back.
	serveMutation(t, g.handler, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":false}`, g.sessions[auth.RoleAdmin], http.StatusOK, `{"strict_attestation_schemas":false}`)
	g.wantCompliant(g.report(f.trail(), "release-check", `{"ok":true}`))
	serveMutation(t, g.handler, "POST "+attestationSettingsPath, `{"strict_attestation_schemas":true}`, g.sessions[auth.RoleAdmin], http.StatusOK, `{"strict_attestation_schemas":true}`)
	if !readStrictSetting(t, g.routeAuthFixture, g.sessions[auth.RoleViewer]) {
		t.Fatal("application role reads the stored setting as off")
	}
	g.wantSchemaMissing(g.report(f.trail(), "release-check", `{"ok":true}`), "release-check")
}
