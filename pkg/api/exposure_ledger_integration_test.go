package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fides/pkg/auditpack"
	"fides/pkg/auth"
	"fides/pkg/ledger"
	"fides/pkg/storage"

	"github.com/google/uuid"
)

func postAs(f *routeAuthFixture, token, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestIntegrationExposureLedgerClientRefused(t *testing.T) {
	f := newRouteAuthFixture(t)
	token := writerKey(t, f)
	ledgerTrail := func(org string) (flow, trail string) {
		flow, trail = uuid.NewString(), uuid.NewString()
		mustExec(t, f.pool, `INSERT INTO flows (id, org_id, name) VALUES ($1,$2,'fides-exposure')`, flow, org)
		mustExec(t, f.pool, `INSERT INTO trails (id, flow_id, name, git_commit) VALUES ($1,$2,'exposure-ledger','')`, trail, flow)
		return flow, trail
	}
	flow, trail := ledgerTrail(f.own["org"])
	_, foreign := ledgerTrail(f.other["org"])

	attest := func(trailID, typeName string) string {
		return fmt.Sprintf(`{"trail_id":%q,"name":"x","type_name":%q,"payload":"{}"}`, trailID, typeName)
	}
	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"reserved type":     {"/api/v1/attestations", attest(f.own["trail"], "vuln-exposure"), http.StatusForbidden},
		"other type":        {"/api/v1/attestations", attest(trail, "junit"), http.StatusForbidden},
		"attest fetch":      {"/api/v1/attest/fetch", fmt.Sprintf(`{"trail_id":%q,"artifact_sha256":%q}`, trail, f.own["sha"]), http.StatusForbidden},
		"branch protection": {"/api/v1/verify-branch-protection", fmt.Sprintf(`{"trail_id":%q,"repo":"a/b"}`, trail), http.StatusForbidden},
		"servicenow":        {"/api/v1/servicenow/change-check", fmt.Sprintf(`{"trail_id":%q,"change_number":"CHG1"}`, trail), http.StatusForbidden},
		"new trail":         {"/api/v1/trails", fmt.Sprintf(`{"flow_id":%q,"name":"exposure-ledger-000002"}`, flow), http.StatusForbidden},
		"approval":          {"/api/v1/trails/" + trail + "/approvals", `{"role":"approver"}`, http.StatusForbidden},
		"artifact":          {"/api/v1/artifacts", fmt.Sprintf(`{"trail_id":%q,"sha256":%q,"name":"x","type":"docker"}`, trail, strings.Repeat("a", 64)), http.StatusForbidden},
		"other tenant":      {"/api/v1/attestations", attest(foreign, "junit"), http.StatusNotFound},
	} {
		if rec := postAs(f, token, c.path, c.body); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body.String(), c.want)
		}
	}
	var attestations, trails int
	if err := f.pool.QueryRow(`SELECT (SELECT count(*) FROM attestations WHERE trail_id IN ($1,$2)
		OR type_name = 'vuln-exposure'), (SELECT count(*) FROM trails WHERE flow_id = $3)`,
		trail, foreign, flow).Scan(&attestations, &trails); err != nil {
		t.Fatal(err)
	}
	if attestations != 0 || trails != 1 {
		t.Fatalf("written: %d attestations, %d trails", attestations, trails)
	}
}

type ledgerRow struct {
	trail, trailName, name, payload string
}

// ledgerRows lists org's ledger records in chain order.
func ledgerRows(t *testing.T, pool *sql.DB, org uuid.UUID) []ledgerRow {
	t.Helper()
	rows, err := pool.Query(`SELECT tr.id::text, tr.name, a.name, a.payload::text
		FROM attestations a JOIN trails tr ON tr.id = a.trail_id JOIN flows f ON f.id = tr.flow_id
		WHERE f.org_id = $1 AND f.name = 'fides-exposure' AND tr.git_commit = ''
		  AND a.type_name = 'vuln-exposure' AND a.artifact_sha256 IS NULL AND a.signed_by IS NULL
		  AND a.content_hash IS NOT NULL
		ORDER BY a.created_at, a.id`, org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []ledgerRow
	for rows.Next() {
		var r ledgerRow
		if err := rows.Scan(&r.trail, &r.trailName, &r.name, &r.payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func wantLedgerRows(t *testing.T, pool *sql.DB, org uuid.UUID, n int) []ledgerRow {
	t.Helper()
	got := ledgerRows(t, pool, org)
	if len(got) != n {
		t.Fatalf("ledger rows = %d, want %d: %+v", len(got), n, got)
	}
	return got
}

func payloadMap(t *testing.T, r ledgerRow) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal([]byte(r.payload), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func wantVerifiedTrail(t *testing.T, pool *sql.DB, trail string) []trailChainEntry {
	t.Helper()
	entries, err := (&Server{DB: pool}).readTrailChain(context.Background(), uuid.MustParse(trail))
	if err != nil {
		t.Fatal(err)
	}
	if v := verifyTrailEntries(entries); !v.Valid || len(entries) == 0 {
		t.Fatalf("chain of %s: %+v", trail, v)
	}
	return entries
}

// threeTransitions opens one episode, lists it in KEV, then removes the service.
func threeTransitions(f *exposureFixture) string {
	sha := f.running()
	f.run(f.org)
	f.exec(`INSERT INTO kev_entries (cve_id) VALUES ($1)`, f.cve)
	f.run(f.org)
	f.snapshot(f.env, map[string]string{})
	f.run(f.org)
	return sha
}

func TestIntegrationExposureLedgerTransitions(t *testing.T) {
	t.Setenv("FIDES_LEDGER_EVIDENCE_V2", "true")
	f := newExposureFixture(t)
	sha := threeTransitions(f)
	f.run(f.org)

	got := wantLedgerRows(t, f.admin, f.org, 3)
	if n := f.strings(`SELECT count(*)::text FROM attestations a JOIN trails tr ON tr.id = a.trail_id
		JOIN flows f ON f.id = tr.flow_id WHERE f.org_id = $1`, f.org); n[0] != "3" {
		t.Fatalf("attestations of the tenant = %s, want only the ledger's 3", n[0])
	}
	snapshots := f.strings(`SELECT id::text FROM environment_snapshots WHERE environment_id = $1 ORDER BY created_at`, f.env)
	state := f.strings(`SELECT id::text FROM exposure_state WHERE org_id = $1`, f.org)[0]
	for i, transition := range []string{"opened", "kev_listed", "closed"} {
		p := payloadMap(t, got[i])
		snapshot := snapshots[0]
		if transition == "closed" {
			snapshot = snapshots[1]
		}
		want := map[string]any{
			"transition": transition, "exposure_id": state, "vuln_id": f.advisory, "package": f.pkg,
			"purl": "pkg:npm/" + f.pkg + "@4.17.20", "fixed": "4.17.21", "environment_id": f.env.String(),
			"environment": f.envName, "tier": "production", "service": "web", "artifact_sha256": sha,
			"snapshot_id": snapshot, "advisory_revision": "2026-01-02T03:04:05Z", "finding_status": "open",
			"kev": transition != "opened",
		}
		for k, v := range want {
			if k != "finding_status" && p[k] != v {
				t.Errorf("%s: %s = %v, want %v", transition, k, p[k], v)
			}
		}
		if s, _ := p["finding_status"].(string); s == "" {
			t.Errorf("%s: no finding_status", transition)
		}
		if a, ok := p["aliases"].([]any); !ok || len(a) != 1 || a[0] != f.cve {
			t.Errorf("%s: aliases = %v", transition, p["aliases"])
		}
		for _, k := range []string{"at", "opened_at"} {
			if _, err := time.Parse(time.RFC3339, fmt.Sprint(p[k])); err != nil {
				t.Errorf("%s: %s = %v", transition, k, p[k])
			}
		}
		if len(p) != len(want)+3 {
			t.Errorf("%s: payload keys = %v", transition, p)
		}
	}
	for _, e := range wantVerifiedTrail(t, f.admin, got[0].trail) {
		if !strings.Contains(e.Evidence, `"signed_by":null`) {
			t.Errorf("evidence = %s", e.Evidence)
		}
	}
}

func TestIntegrationExposureLedgerRerun(t *testing.T) {
	f := newExposureFixture(t)
	sha := f.built(f.org, "4.17.20")
	f.snapshot(f.env, map[string]string{"a": sha, "b": sha, "c": sha})
	f.run(f.org)
	wantLedgerRows(t, f.admin, f.org, 3)
	f.run(f.org)
	wantLedgerRows(t, f.admin, f.org, 3)
	if n := f.strings(`SELECT count(*)::text FROM trails tr JOIN flows f ON f.id = tr.flow_id WHERE f.org_id = $1`, f.org); n[0] != "1" {
		t.Fatalf("trails = %s, want 1", n[0])
	}
}

func TestIntegrationExposureLedgerLongName(t *testing.T) {
	f := newExposureFixture(t)
	f.snapshot(f.env, map[string]string{strings.Repeat("s", 255): f.built(f.org, "4.17.20")})
	f.run(f.org)
	got := wantLedgerRows(t, f.admin, f.org, 1)
	if len(got[0].name) > 100 || !strings.HasPrefix(got[0].name, "opened "+f.advisory) {
		t.Fatalf("name = %q (%d bytes)", got[0].name, len(got[0].name))
	}
}

func TestIntegrationExposureLedgerRollback(t *testing.T) {
	f := newExposureFixture(t)
	fn := "reject_ledger_" + f.tag
	f.exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'ledger rejected'; END $$`)
	f.exec(`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON attestations FOR EACH ROW
		WHEN (NEW.payload->>'service' = 'svc-` + f.tag + `') EXECUTE FUNCTION ` + fn + `()`)
	t.Cleanup(func() {
		f.exec(`DROP TRIGGER ` + fn + ` ON attestations`)
		f.exec(`DROP FUNCTION ` + fn + `()`)
	})
	f.snapshot(f.env, map[string]string{"svc-" + f.tag: f.built(f.org, "4.17.20")})
	if err := f.match(f.org); err == nil || !strings.Contains(err.Error(), "ledger rejected") {
		t.Fatalf("match error = %v", err)
	}
	f.wantEpisodes(f.org)
	f.wantEvents(f.org)
}

func TestIntegrationExposureLedgerSegments(t *testing.T) {
	old := exposureSegmentSize
	exposureSegmentSize = 2
	t.Cleanup(func() { exposureSegmentSize = old })
	f := newExposureFixture(t)
	threeTransitions(f)

	got := wantLedgerRows(t, f.admin, f.org, 3)
	if got[0].trailName != "exposure-ledger" || got[1].trail != got[0].trail ||
		got[2].trail == got[0].trail || got[2].trailName != "exposure-ledger-000002" {
		t.Fatalf("segments: %+v", got)
	}
	first := wantVerifiedTrail(t, f.admin, got[0].trail)
	wantVerifiedTrail(t, f.admin, got[2].trail)
	p := payloadMap(t, got[2])
	if p["previous_trail_id"] != got[0].trail || p["previous_chain_head"] != first[len(first)-1].ContentHash {
		t.Fatalf("link = %v %v", p["previous_trail_id"], p["previous_chain_head"])
	}
	if _, linked := payloadMap(t, got[1])["previous_trail_id"]; linked {
		t.Fatal("only the first record of a segment carries the link")
	}
}

func TestIntegrationExposureLedgerNoTrailChanged(t *testing.T) {
	t.Setenv("FIDES_EVENTS_ENABLED", "true")
	f := newExposureFixture(t)
	f.running()
	f.run(f.org)
	got := wantLedgerRows(t, f.admin, f.org, 1)
	if n := f.strings(`SELECT count(*)::text FROM integration_events
		WHERE event_type = 'trail.changed' AND payload->>'trail_id' = $1`, got[0].trail); n[0] != "0" {
		t.Fatalf("trail.changed rows = %s", n[0])
	}
}

// ledgerOnRoutes puts the matching fixture inside the routed server's schema,
// so routes can be asked about what the job wrote.
func ledgerOnRoutes(t *testing.T, f *routeAuthFixture, org string) *exposureFixture {
	t.Helper()
	tag := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	e := &exposureFixture{
		t: t, ctx: context.Background(), admin: f.pool, app: f.pool, tag: tag,
		advisory: "GHSA-" + tag, cve: "CVE-2999-" + tag, pkg: "lodash-" + tag, envName: "prod-" + tag,
		clock: time.Now().UTC().Add(-time.Hour), org: uuid.MustParse(org), env: uuid.New(),
	}
	e.exec(`INSERT INTO environments (id, org_id, name, type, tier) VALUES ($1,$2,$3,'k8s','production')`, e.env, e.org, e.envName)
	e.addAdvisory(e.advisory, e.pkg, "4.17.21")
	return e
}

func getBody(t *testing.T, f *routeAuthFixture, cred routeCredential, path string) []byte {
	t.Helper()
	rec := serveMutation(t, f.handler, "GET "+path, "", cred, http.StatusOK, "")
	if rec.Code != http.StatusOK {
		t.FailNow()
	}
	return rec.Body.Bytes()
}

func TestIntegrationExposureLedgerGateUnchanged(t *testing.T) {
	f := newRouteAuthFixture(t)
	e := ledgerOnRoutes(t, f, f.own["org"])
	sha := e.built(e.org, "4.17.20")
	mustExec(t, f.pool, `UPDATE artifacts SET trail_id = $2 WHERE sha256 = $1`, sha, f.own["trail"])
	e.snapshot(e.env, map[string]string{"web": sha})
	path := "/api/v1/trails/" + f.own["trail"] + "/change-gate"
	before := getBody(t, f, f.sessions[auth.RoleAdmin], path)
	e.run(e.org)
	e.wantEpisodes(e.org, "web "+sha+" open")
	if after := getBody(t, f, f.sessions[auth.RoleAdmin], path); !bytes.Equal(before, after) {
		t.Fatalf("gate changed:\n%s\n%s", before, after)
	}
}

func TestIntegrationExposureLedgerNoComplianceEffect(t *testing.T) {
	f := newRouteAuthFixture(t)
	e := ledgerOnRoutes(t, f, f.own["org"])
	e.running()
	// One failing check, so every rate would move if a ledger row counted.
	mustExec(t, f.pool, `INSERT INTO attestations (id, trail_id, name, type_name, payload, is_compliant)
		VALUES ($1,$2,'failing','junit','{}',false)`, uuid.NewString(), f.own["trail"])
	counts := func() string {
		var console consoleSummary
		var dora map[string]any
		var correlation struct {
			Periods []map[string]any `json:"periods"`
		}
		for path, dst := range map[string]any{
			"/api/v1/console/summary": &console, "/api/v1/metrics/dora": &dora,
			"/api/v1/metrics/compliance-correlation": &correlation,
		} {
			if err := json.Unmarshal(getBody(t, f, f.sessions[auth.RoleAdmin], path), dst); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		}
		var failures []any
		for _, w := range correlation.Periods {
			failures = append(failures, w["change_failure_rate"])
		}
		if len(failures) == 0 {
			t.Fatal("no correlation period")
		}
		return fmt.Sprint(console.ChecksTotal, console.ChecksLast24h, console.Compliant, console.CompliancePct,
			console.Recent, dora["compliance_rate"], failures)
	}
	before := counts()
	e.run(e.org)
	wantLedgerRows(t, f.pool, e.org, 1)
	if after := counts(); after != before {
		t.Fatalf("counts changed:\n%s\n%s", before, after)
	}
}

type ledgerAPIResponse struct {
	FlowID  string `json:"flow_id"`
	TrailID string `json:"trail_id"`
	Count   int    `json:"count"`
	Trails  []struct {
		TrailID string `json:"trail_id"`
		Name    string `json:"name"`
		Count   int    `json:"count"`
	} `json:"trails"`
}

func TestIntegrationExposureLedgerAPI(t *testing.T) {
	old := exposureSegmentSize
	exposureSegmentSize = 2
	t.Cleanup(func() { exposureSegmentSize = old })
	f := newRouteAuthFixture(t)
	get := func(cred routeCredential) (r ledgerAPIResponse) {
		if err := json.Unmarshal(getBody(t, f, cred, "/api/v1/exposure/ledger"), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	admin := f.sessions[auth.RoleAdmin]
	empty := get(admin)
	if empty.FlowID == "" || empty.TrailID == "" || empty.Count != 0 || len(empty.Trails) != 1 {
		t.Fatalf("new ledger = %+v", empty)
	}
	if again := get(admin); again.FlowID != empty.FlowID || again.TrailID != empty.TrailID || len(again.Trails) != 1 {
		t.Fatalf("second call = %+v, want %+v", again, empty)
	}

	threeTransitions(ledgerOnRoutes(t, f, f.own["org"]))
	got := get(admin)
	if got.Count != 3 || len(got.Trails) != 2 || got.Trails[0].TrailID != empty.TrailID || got.Trails[0].Count != 2 ||
		got.Trails[1].Name != "exposure-ledger-000002" || got.Trails[1].Count != 1 || got.TrailID != got.Trails[1].TrailID {
		t.Fatalf("ledger = %+v", got)
	}
	other := get(routeSession(t, f.server, f.other["org"], auth.RoleViewer, time.Hour))
	if other.FlowID == got.FlowID || other.Count != 0 || len(other.Trails) != 1 || other.Trails[0].TrailID == empty.TrailID {
		t.Fatalf("org B sees %+v", other)
	}
}

func TestIntegrationExposureLedgerAuditPack(t *testing.T) {
	f := newRouteAuthFixture(t)
	t.Setenv("FIDES_LEDGER_EVIDENCE_V2", "true")
	t.Setenv("FIDES_RLS_ENABLED", "true")
	t.Setenv("AWS_S3_BUCKET", "audit-fixture")
	t.Setenv("TMPDIR", t.TempDir())
	local, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f.server.Storage = local
	keyPath := filepath.Join(t.TempDir(), "signing.pem")
	t.Setenv("FIDES_AUDIT_PACK_PRIVATE_KEY_FILE", keyPath)
	key := writeAuditFixtureKey(t, keyPath)

	e := ledgerOnRoutes(t, f, f.own["org"])
	threeTransitions(e)
	trail := wantLedgerRows(t, f.pool, e.org, 3)[0].trail

	rec := serveMutation(t, f.handler, "GET /api/v1/trails/"+trail+"/signed-audit-pack", "", f.sessions[auth.RoleAuditor], http.StatusOK, "")
	if rec.Code != http.StatusOK {
		t.FailNow()
	}
	sig, err := base64.StdEncoding.DecodeString(rec.Header().Get(auditpack.SignatureHeader))
	if err != nil {
		t.Fatal(err)
	}
	pack := rec.Body.Bytes()
	trust := auditpack.Trust{ArchiveKeys: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}}
	if _, err := auditpack.Verify(bytes.NewReader(pack), sig, trust); err != nil {
		t.Fatal(err)
	}

	// Change one byte of the exported advisory revision and repack.
	zr, err := zip.NewReader(bytes.NewReader(pack), int64(len(pack)))
	if err != nil {
		t.Fatal(err)
	}
	var repacked bytes.Buffer
	zw := zip.NewWriter(&repacked)
	var chain []byte
	for _, member := range zr.File {
		data := readAuditFixtureMember(t, zr, member.Name)
		if member.Name == "chain.json" {
			changed := bytes.Replace(data, []byte("2026-01-02T03:04:05Z"), []byte("2026-01-02T03:04:06Z"), 1)
			if bytes.Equal(changed, data) {
				t.Fatal("chain.json holds no advisory_revision")
			}
			data, chain = changed, changed
		}
		w, err := zw.Create(member.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := auditpack.Verify(bytes.NewReader(repacked.Bytes()), sig, trust); err == nil {
		t.Fatal("tampered pack verified")
	}
	var records []auditpack.ChainRecord
	if err := json.Unmarshal(chain, &records); err != nil {
		t.Fatal(err)
	}
	var entries []ledger.Entry
	for _, r := range records {
		entries = append(entries, r.Entry)
	}
	if v := ledger.Verify(entries); v.Valid {
		t.Fatalf("the chain accepts the change: %+v", v)
	}
}
