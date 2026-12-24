package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"fides/pkg/auth"
	"fides/pkg/db"
	"fides/pkg/events"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// detect runs candidate creation under the tenant-scoped RLS role.
func (f *exposureFixture) detect() {
	f.t.Helper()
	if err := db.WithOrgScope(f.ctx, f.app, f.org.String(), func(tx *sql.Tx) error {
		return openCRACandidates(f.ctx, tx, f.org)
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *exposureFixture) environment(tier string) uuid.UUID {
	id := uuid.New()
	f.exec(`INSERT INTO environments (id, org_id, name, type, tier) VALUES ($1,$2,$3,'k8s',NULLIF($4,''))`,
		id, f.org, "env-"+id.String(), tier)
	return id
}

// expose writes one exposure_state row; sha "" makes a new artifact.
func (f *exposureFixture) expose(env uuid.UUID, service, vuln, sha string) (uuid.UUID, string) {
	if sha == "" {
		sha = f.artifact(f.org)
	}
	id := uuid.New()
	f.exec(`INSERT INTO exposure_state (id, org_id, environment_id, service_name, vuln_id, artifact_sha256)
		VALUES ($1,$2,$3,$4,$5,$6)`, id, f.org, env, service, vuln, sha)
	return id, sha
}

func (f *exposureFixture) kev(cve string) {
	f.exec(`INSERT INTO kev_entries (cve_id) VALUES ($1) ON CONFLICT DO NOTHING`, cve)
}

// candidates is "vuln status entries" per candidate of the fixture tenant.
func (f *exposureFixture) candidates() []string {
	return f.strings(`SELECT concat_ws(' ', vuln_id, status, jsonb_array_length(exposures))
		FROM cra_candidates WHERE org_id = $1 ORDER BY vuln_id`, f.org)
}

func (f *exposureFixture) wantCandidates(want ...string) {
	f.t.Helper()
	if got := f.candidates(); strings.Join(got, "|") != strings.Join(want, "|") {
		f.t.Fatalf("candidates = %q, want %q", got, want)
	}
}

func (f *exposureFixture) wantNoCase() {
	f.t.Helper()
	got := f.strings(`SELECT ((SELECT count(*) FROM cra_cases WHERE org_id = $1)
		+ (SELECT count(*) FROM cra_case_deadlines WHERE org_id = $1))::text`, f.org)
	if got[0] != "0" {
		f.t.Fatalf("%s CRA case or deadline rows exist", got[0])
	}
}

func newCandidateDetect(t *testing.T) *exposureFixture {
	f := newExposureFixture(t)
	t.Setenv("FIDES_CRA_CANDIDATES_ENABLED", "true")
	t.Cleanup(func() { f.exec(`DELETE FROM kev_entries WHERE cve_id = $1`, f.cve) })
	return f
}

func TestIntegrationCRACandidateDetectOpens(t *testing.T) {
	f := newCandidateDetect(t)
	f.kev(f.cve)
	id, sha := f.expose(f.env, "web", f.cve, "")
	f.detect()
	f.detect()
	f.wantCandidates(f.cve + " open 1")
	f.wantEvents(f.org, events.CRACandidateOpened)
	f.wantNoCase()

	var p events.CRACandidate
	if err := json.Unmarshal([]byte(f.strings(`SELECT payload::text FROM integration_events WHERE org_id = $1`, f.org)[0]), &p); err != nil {
		t.Fatal(err)
	}
	want := events.CRAExposure{ExposureID: id, Environment: f.envName, Service: "web", ArtifactSHA256: sha}
	if p.CandidateID == uuid.Nil || p.VulnID != f.cve || len(p.Exposures) != 1 || p.Exposures[0] != want {
		t.Fatalf("payload = %+v", p)
	}
}

func TestIntegrationCRACandidateDetectSkips(t *testing.T) {
	f := newCandidateDetect(t)
	f.kev(f.cve)
	f.expose(f.environment("staging"), "staging", f.cve, "")
	f.expose(f.environment("dev"), "dev", f.cve, "")
	f.expose(f.environment(""), "unset", f.cve, "")
	f.expose(f.env, "nonkev", "CVE-2998-"+f.tag, "")
	closed, _ := f.expose(f.env, "closed", f.cve, "")
	f.exec(`UPDATE exposure_state SET closed_at = now() WHERE id = $1`, closed)
	f.detect()
	f.wantCandidates()
	f.wantEvents(f.org)

	f.expose(f.env, "web", f.cve, "")
	t.Setenv("FIDES_CRA_CANDIDATES_ENABLED", "")
	f.detect()
	f.wantCandidates()
	f.wantEvents(f.org)
}

func TestIntegrationCRACandidateDetectAlias(t *testing.T) {
	f := newCandidateDetect(t)
	f.kev(f.cve)
	_, sha := f.expose(f.env, "web", f.advisory, "")
	f.exec(`INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id, aliases, source) VALUES ($1,$2,$3,$4,'osv')`,
		f.org, sha, f.advisory, pq.Array([]string{f.cve}))
	f.detect()
	f.wantCandidates(f.cve + " open 1")
	f.expose(f.env, "api", f.cve, "")
	f.detect()
	f.wantCandidates(f.cve + " open 2")
	f.wantEvents(f.org, events.CRACandidateOpened)
}

func TestIntegrationCRACandidateDetectAppends(t *testing.T) {
	f := newCandidateDetect(t)
	f.kev(f.cve)
	id, _ := f.expose(f.env, "web", f.cve, "")
	f.detect()
	f.expose(f.env, "api", f.cve, "")
	f.detect()
	f.wantCandidates(f.cve + " open 2")
	f.exec(`UPDATE exposure_state SET artifact_sha256 = $2 WHERE id = $1`, id, f.artifact(f.org))
	f.detect()
	f.detect()
	f.wantCandidates(f.cve + " open 3")
	f.wantEvents(f.org, events.CRACandidateOpened)
}

func TestIntegrationCRACandidateDetectAfterDismiss(t *testing.T) {
	f := newCandidateDetect(t)
	f.kev(f.cve)
	f.expose(f.env, "web", f.cve, "")
	f.detect()
	f.exec(`UPDATE cra_candidates SET status = 'dismissed' WHERE org_id = $1`, f.org)
	f.expose(f.env, "api", f.cve, "")
	f.expose(f.env, "worker", f.cve, "")
	f.detect()
	f.detect()
	f.wantCandidates(f.cve + " dismissed 3")
	f.wantEvents(f.org, events.CRACandidateOpened, events.CRACandidateNewExposure)
}

func TestIntegrationCRACandidateDetectFromJob(t *testing.T) {
	f := newCandidateDetect(t)
	t.Setenv("FIDES_CRA_CANDIDATES_ENABLED", "")
	f.kev(f.cve)
	f.running()
	f.run(f.org)
	f.wantCandidates()
	t.Setenv("FIDES_CRA_CANDIDATES_ENABLED", "true")
	f.run(f.org)
	f.wantCandidates(f.cve + " open 1") // open before the switch was set
	f.snapshot(f.env, map[string]string{"web": f.built(f.org, "4.17.20"), "api": f.built(f.org, "4.17.19")})
	f.run(f.org)
	f.wantCandidates(f.cve + " open 3")
	f.wantNoCase()
}

// candidateAPI is the HTTP surface under the RLS role, with the clock fixed.
type candidateAPI struct {
	*exposureFixture
	other  uuid.UUID
	now    time.Time
	router http.Handler
	tokens map[string]string
}

func newCandidateAPI(t *testing.T) *candidateAPI {
	t.Helper()
	f := newExposureFixture(t)
	role := "fides_cra_candidate_api_" + f.tag
	quoted := pq.QuoteIdentifier(role)
	f.exec("CREATE ROLE " + quoted + " LOGIN PASSWORD 'test'")
	t.Cleanup(func() {
		f.exec("DROP OWNED BY " + quoted)
		f.exec("DROP ROLE " + quoted)
	})
	f.exec("GRANT USAGE ON SCHEMA public TO " + quoted)
	f.exec("GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO " + quoted)
	app, err := sql.Open("postgres", withUserPassword(os.Getenv("FIDES_TEST_DB_DSN"), role, "test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	a := &candidateAPI{exposureFixture: f, now: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC), tokens: map[string]string{}}
	a.other, _ = f.newOrg()
	t.Setenv("FIDES_RLS_ENABLED", "true")
	t.Setenv("FIDES_API_TOKEN", "unused")
	s := NewServer(app, nil, nil)
	s.craNow = func() time.Time { return a.now }
	a.router = s.Routes()
	for name, p := range map[string]auth.Principal{
		"admin":   {OrgID: f.org, Role: auth.RoleAdmin, UserID: uuid.New(), Email: "admin@example.test", Kind: "session"},
		"writer":  {OrgID: f.org, Role: auth.RoleWriter, Kind: "session"},
		"viewer":  {OrgID: f.org, Role: auth.RoleViewer, Kind: "session"},
		"foreign": {OrgID: a.other, Role: auth.RoleAdmin, Kind: "session"},
	} {
		a.tokens[name], err = s.Sessions.Create(p, time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func (a *candidateAPI) do(who, method, path string, body any) *httptest.ResponseRecorder {
	data, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequest(method, "/api/v1/cra/candidates"+path, bytes.NewReader(data))
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: a.tokens[who]})
	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, r)
	return w
}

func (a *candidateAPI) call(who, method, path string, code int, body, out any) {
	a.t.Helper()
	w := a.do(who, method, path, body)
	if w.Code != code {
		a.t.Fatalf("%s %s as %s = %d, want %d: %s", method, path, who, w.Code, code, w.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			a.t.Fatal(err)
		}
	}
}

// candidate stores an open candidate with one exposure per digest.
func (a *candidateAPI) candidate(shas ...string) (uuid.UUID, string) {
	id := uuid.New()
	cve := "CVE-2026-" + uuidDigits(id)
	entries := []events.CRAExposure{}
	for _, sha := range shas {
		entries = append(entries, events.CRAExposure{ExposureID: uuid.New(), Environment: a.envName, Service: "web", ArtifactSHA256: sha})
	}
	data, err := json.Marshal(entries)
	if err != nil {
		a.t.Fatal(err)
	}
	a.exec(`INSERT INTO cra_candidates (id, org_id, vuln_id, exposures) VALUES ($1,$2,$3,$4)`, id, a.org, cve, string(data))
	return id, cve
}

func uuidDigits(id uuid.UUID) string {
	n := uint64(0)
	for _, b := range id[:6] {
		n = n<<8 | uint64(b)
	}
	return strconv.FormatUint(n+1000, 10)
}

// shipped is an artifact on a trail, so a case can link it.
func (a *candidateAPI) shipped() (sha string, trail uuid.UUID) {
	flow, trail := uuid.New(), uuid.New()
	a.exec(`INSERT INTO flows (id, org_id, name) VALUES ($1,$2,$1::uuid::text)`, flow, a.org)
	a.exec(`INSERT INTO trails (id, flow_id, name) VALUES ($1,$2,'t')`, trail, flow)
	sha = a.artifact(a.org)
	a.exec(`UPDATE artifacts SET trail_id = $2 WHERE sha256 = $1`, sha, trail)
	return sha, trail
}

type confirmedCandidate struct {
	craCaseDetail
	CandidateID       uuid.UUID `json:"candidate_id"`
	UnlinkedArtifacts []string  `json:"unlinked_artifacts"`
}

func TestIntegrationCRACandidateConfirm(t *testing.T) {
	a := newCandidateAPI(t)
	sha, trail := a.shipped()
	id, cve := a.candidate(sha, sha)
	aware := a.now.Add(-30 * time.Hour)
	var out confirmedCandidate
	a.call("admin", http.MethodPost, "/"+id.String()+"/confirm", http.StatusCreated,
		map[string]any{"awareness_at": aware, "title": " Exploited lib "}, &out)
	if out.CandidateID != id || out.Kind != "vulnerability" || out.CVE != cve || out.Title != "Exploited lib" ||
		!out.AwarenessAt.Equal(aware) || len(out.UnlinkedArtifacts) != 0 ||
		len(out.Links) != 1 || out.Links[0].TrailID != trail || out.Links[0].ArtifactSHA256 != sha {
		t.Fatalf("confirm = %+v", out)
	}
	var deadlines []inspectedCRADeadline
	if err := json.Unmarshal(out.Deadlines, &deadlines); err != nil {
		t.Fatal(err)
	}
	early := false
	for _, d := range deadlines {
		if d.Stage == craEarlyWarning {
			early = d.DueAt != nil && d.DueAt.Equal(aware.Add(24*time.Hour)) && d.DueAt.Before(a.now)
		}
	}
	if !early {
		t.Fatalf("early warning is not overdue at awareness + 24h: %s", out.Deadlines)
	}
	got := a.strings(`SELECT concat_ws(' ', status, case_id::text, decided_by->>'email') FROM cra_candidates WHERE id = $1`, id)
	if got[0] != "confirmed "+out.ID.String()+" admin@example.test" {
		t.Fatalf("candidate = %q", got)
	}
}

func TestIntegrationCRACandidateConfirmRejects(t *testing.T) {
	a := newCandidateAPI(t)
	id, _ := a.candidate()
	path := "/" + id.String() + "/confirm"
	good := map[string]any{"awareness_at": a.now.Add(-time.Hour), "title": "t"}
	for _, body := range []map[string]any{
		{"awareness_at": a.now.Add(time.Minute), "title": "t"},
		{"title": "t"},
		{"awareness_at": a.now, "title": "  "},
		{"awareness_at": a.now, "title": "t", "extra": 1},
	} {
		a.call("admin", http.MethodPost, path, http.StatusBadRequest, body, nil)
	}
	a.call("writer", http.MethodPost, path, http.StatusForbidden, good, nil)
	a.call("viewer", http.MethodPost, path, http.StatusForbidden, good, nil)
	a.call("admin", http.MethodPost, "/nope/confirm", http.StatusBadRequest, good, nil)
	a.call("admin", http.MethodPost, "/"+uuid.NewString()+"/confirm", http.StatusNotFound, good, nil)
	a.wantNoCase()
	a.exec(`UPDATE cra_candidates SET status = 'dismissed' WHERE id = $1`, id)
	a.call("admin", http.MethodPost, path, http.StatusConflict, good, nil)
	a.wantNoCase()

	id, _ = a.candidate()
	path = "/" + id.String() + "/confirm"
	a.call("admin", http.MethodPost, path, http.StatusCreated, good, nil)
	a.call("admin", http.MethodPost, path, http.StatusConflict, good, nil)
	if n := a.strings(`SELECT count(*)::text FROM cra_cases WHERE org_id = $1`, a.org)[0]; n != "1" {
		t.Fatalf("cases = %s", n)
	}
}

func TestIntegrationCRACandidateConfirmConcurrent(t *testing.T) {
	a := newCandidateAPI(t)
	id, _ := a.candidate()
	body := map[string]any{"awareness_at": a.now.Add(-time.Hour), "title": "t"}
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = a.do("admin", http.MethodPost, "/"+id.String()+"/confirm", body).Code
		}()
	}
	wg.Wait()
	sort.Ints(codes)
	if codes[0] != http.StatusCreated || codes[1] != http.StatusConflict {
		t.Fatalf("codes = %v", codes)
	}
	if n := a.strings(`SELECT count(*)::text FROM cra_cases WHERE org_id = $1`, a.org)[0]; n != "1" {
		t.Fatalf("cases = %s", n)
	}
}

func TestIntegrationCRACandidateConfirmUnlinked(t *testing.T) {
	a := newCandidateAPI(t)
	sha, _ := a.shipped()
	unknown := strings.Repeat("f", 64)
	id, _ := a.candidate(sha, unknown)
	var out confirmedCandidate
	a.call("admin", http.MethodPost, "/"+id.String()+"/confirm", http.StatusCreated,
		map[string]any{"awareness_at": a.now, "title": "t"}, &out)
	if len(out.Links) != 1 || len(out.UnlinkedArtifacts) != 1 || out.UnlinkedArtifacts[0] != unknown {
		t.Fatalf("links = %+v, unlinked = %v", out.Links, out.UnlinkedArtifacts)
	}
}

type listedCandidate struct {
	ID        uuid.UUID       `json:"id"`
	VulnID    string          `json:"vuln_id"`
	Status    string          `json:"status"`
	Reason    string          `json:"decision_reason"`
	DecidedAt *time.Time      `json:"decided_at"`
	DecidedBy json.RawMessage `json:"decided_by"`
}

func TestIntegrationCRACandidateDismiss(t *testing.T) {
	a := newCandidateAPI(t)
	id, _ := a.candidate()
	path := "/" + id.String() + "/dismiss"
	a.call("admin", http.MethodPost, path, http.StatusBadRequest, map[string]any{"reason": "  "}, nil)
	a.call("admin", http.MethodPost, path, http.StatusBadRequest, map[string]any{"reason": strings.Repeat("x", 2001)}, nil)
	a.call("writer", http.MethodPost, path, http.StatusForbidden, map[string]any{"reason": "no"}, nil)
	var out listedCandidate
	a.call("admin", http.MethodPost, path, http.StatusOK, map[string]any{"reason": " not reachable "}, &out)
	if out.Status != "dismissed" || out.Reason != "not reachable" || out.DecidedAt == nil || !out.DecidedAt.Equal(a.now) ||
		!strings.Contains(string(out.DecidedBy), "admin@example.test") {
		t.Fatalf("dismissed = %+v", out)
	}
	a.call("admin", http.MethodPost, path, http.StatusConflict, map[string]any{"reason": "again"}, nil)
	a.wantNoCase()
}

func TestIntegrationCRACandidateListAndTenants(t *testing.T) {
	a := newCandidateAPI(t)
	first, _ := a.candidate()
	second, _ := a.candidate()
	a.exec(`UPDATE cra_candidates SET detected_at = now() - interval '1 hour' WHERE id = $1`, first)
	a.exec(`UPDATE cra_candidates SET status = 'dismissed' WHERE id = $1`, first)

	var items []listedCandidate
	a.call("viewer", http.MethodGet, "", http.StatusOK, nil, &items)
	if len(items) != 2 || items[0].ID != second || items[1].ID != first {
		t.Fatalf("list = %+v", items)
	}
	a.call("viewer", http.MethodGet, "?status=open", http.StatusOK, nil, &items)
	if len(items) != 1 || items[0].ID != second {
		t.Fatalf("open list = %+v", items)
	}
	a.call("viewer", http.MethodGet, "?status=other", http.StatusBadRequest, nil, nil)

	w := a.do("viewer", http.MethodGet, "?limit=1", nil)
	link := w.Header().Get("Link")
	start, end := strings.Index(link, "?"), strings.Index(link, ">")
	if w.Code != http.StatusOK || start < 0 || end < start {
		t.Fatalf("first page = %d, Link %q", w.Code, link)
	}
	a.call("viewer", http.MethodGet, link[start:end], http.StatusOK, nil, &items)
	if len(items) != 1 || items[0].ID != first {
		t.Fatalf("second page = %+v", items)
	}

	a.call("foreign", http.MethodGet, "", http.StatusOK, nil, &items)
	if len(items) != 0 {
		t.Fatalf("foreign list = %+v", items)
	}
	a.call("foreign", http.MethodPost, "/"+second.String()+"/dismiss", http.StatusNotFound, map[string]any{"reason": "x"}, nil)
	a.call("foreign", http.MethodPost, "/"+second.String()+"/confirm", http.StatusNotFound,
		map[string]any{"awareness_at": a.now, "title": "t"}, nil)
	a.wantNoCase()
}
