package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"fides/pkg/auth"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// The tests run on the superuser pool, which bypasses RLS, so every tenant
// filter has to come from the handler's own SQL.
type exposureAPI struct {
	*exposureFixture
	s      *Server
	router http.Handler
}

func newExposureAPI(t *testing.T) *exposureAPI {
	t.Helper()
	f := newExposureFixture(t)
	t.Setenv("FIDES_RLS_ENABLED", "false")
	t.Setenv("FIDES_API_TOKEN", "unused")
	s := NewServer(f.admin, nil, nil)
	return &exposureAPI{exposureFixture: f, s: s, router: s.Routes()}
}

func (a *exposureAPI) do(org uuid.UUID, path string) *httptest.ResponseRecorder {
	a.t.Helper()
	token, err := a.s.Sessions.Create(auth.Principal{OrgID: org, Role: auth.RoleViewer, Kind: "session"}, time.Hour, time.Now())
	if err != nil {
		a.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, r)
	return w
}

func (a *exposureAPI) get(org uuid.UUID, path string, out any) *httptest.ResponseRecorder {
	a.t.Helper()
	w := a.do(org, path)
	if w.Code != http.StatusOK {
		a.t.Fatalf("GET %s = %d: %s", path, w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		a.t.Fatalf("GET %s: %v: %s", path, err, w.Body.String())
	}
	return w
}

func (a *exposureAPI) list(org uuid.UUID, query string) []exposureItem {
	a.t.Helper()
	var out []exposureItem
	a.get(org, "/api/v1/exposure?"+query, &out)
	return out
}

type findingSeed struct {
	source, vuln, pkg, purl, fixed, severity string
	aliases                                  []string
	cvss                                     float64
}

func (a *exposureAPI) finding(org uuid.UUID, sha string, s findingSeed) {
	if s.aliases == nil {
		s.aliases = []string{}
	}
	a.exec(`INSERT INTO vulnerability_findings (org_id, artifact_sha256, vuln_id, aliases, package_name,
		package_purl, installed_version, fixed_version, severity, cvss, source)
		VALUES ($1,$2,$3,$4,$5,$6,'1.0.0',$7,$8,NULLIF($9::numeric,0),$10)`,
		org, sha, s.vuln, pq.Array(s.aliases), s.pkg, s.purl, s.fixed, s.severity, s.cvss, s.source)
}

func (a *exposureAPI) episode(org, env uuid.UUID, service, vuln, pkg, sha string, closedDaysAgo int) {
	a.exec(`INSERT INTO exposure_state (org_id, environment_id, service_name, vuln_id, package_name,
		artifact_sha256, opened_at, closed_at)
		VALUES ($1,$2,$3,$4,$5,$6, now() - interval '200 days',
		CASE WHEN $7::int > 0 THEN now() - make_interval(days => $7::int) END)`,
		org, env, service, vuln, pkg, sha, closedDaysAgo)
}

func byPackage(items []exposureItem) map[string]exposureItem {
	out := map[string]exposureItem{}
	for _, i := range items {
		out[i.PackageName] = i
	}
	return out
}

func packageNames(items []exposureItem) []string {
	out := []string{}
	for _, i := range items {
		out = append(out, i.PackageName)
	}
	slices.Sort(out)
	return out
}

func TestExposureListIntegration(t *testing.T) {
	a := newExposureAPI(t)
	sha := a.artifact(a.org)
	cve := a.cve
	ghsa := a.advisory
	a.finding(a.org, sha, findingSeed{source: "osv", vuln: ghsa, aliases: []string{cve}, pkg: "lodash",
		purl: "pkg:npm/lodash@1.0.0", severity: "HIGH", cvss: 7.5})
	a.finding(a.org, sha, findingSeed{source: "trivy", vuln: cve, pkg: "lodash", fixed: "2.0.0", severity: "CRITICAL", cvss: 9.8})
	a.finding(a.org, sha, findingSeed{source: "trivy", vuln: cve + "-vex", pkg: "vexed", severity: "HIGH"})
	a.finding(a.org, sha, findingSeed{source: "trivy", vuln: cve + "-recent", pkg: "recent", severity: "LOW"})
	a.finding(a.org, sha, findingSeed{source: "trivy", vuln: cve + "-old", pkg: "old", severity: "MEDIUM"})
	a.exec(`INSERT INTO vex_statements (org_id, cve_id, status, product) VALUES ($1,$2,'not_affected','')`, a.org, cve+"-vex")
	a.exec(`INSERT INTO kev_entries (cve_id) VALUES ($1)`, cve)
	a.exec(`INSERT INTO epss_scores (cve_id, score, percentile, score_date) VALUES ($1, 0.5, 0.9, now())`, cve)
	a.t.Cleanup(func() { a.exec(`DELETE FROM epss_scores WHERE cve_id = $1`, cve) })
	a.episode(a.org, a.env, "recent-svc", cve+"-recent", "recent", sha, 30)
	a.episode(a.org, a.env, "old-svc", cve+"-old", "old", sha, 100)

	all := a.list(a.org, "")
	if got := packageNames(all); !slices.Equal(got, []string{"lodash", "old", "recent"}) {
		t.Fatalf("packages = %q", got)
	}
	items := byPackage(all)
	l := items["lodash"]
	if l.MaxSeverity != "CRITICAL" || l.Severity != "HIGH" || l.VulnID != ghsa || l.Fixed != "2.0.0" ||
		l.Purl != "pkg:npm/lodash@1.0.0" || l.SeveritySources["osv"] != "HIGH" || l.SeveritySources["trivy"] != "CRITICAL" ||
		!slices.Equal(l.Aliases, []string{cve}) || l.CVSS == nil || *l.CVSS != 9.8 || !l.KEV || l.EPSS == nil || *l.EPSS != 0.5 ||
		l.ArtifactSHA256 != sha || l.ArtifactName != "app" || l.Accepted || len(l.Exposures) != 0 {
		t.Fatalf("lodash = %+v", l)
	}
	if e := items["recent"].Exposures; len(e) != 1 || e[0].ClosedAt == nil || e[0].Running || e[0].Environment != a.envName {
		t.Fatalf("recent exposures = %+v", e)
	}
	if e := items["old"].Exposures; e == nil || len(e) != 0 {
		t.Fatalf("old exposures = %#v", e)
	}
	if all[0].PackageName != "lodash" || all[2].PackageName != "recent" {
		t.Fatalf("order = %q %q %q", all[0].PackageName, all[1].PackageName, all[2].PackageName)
	}

	for query, want := range map[string][]string{
		"severity=critical":                 {"lodash"},
		"severity=HIGH":                     {},
		"kev=true":                          {"lodash"},
		"kev=false":                         {"old", "recent"},
		"fixable=true":                      {"lodash"},
		"fixable=false":                     {"old", "recent"},
		"vuln=" + url.QueryEscape(cve):      {"lodash"},
		"vuln=" + url.QueryEscape(ghsa):     {"lodash"},
		"environment=" + a.env.String():     {"recent"},
		"environment=" + uuid.NewString():   {},
		"tier=production":                   {"recent"},
		"tier=dev":                          {},
		"running=true":                      {},
		"running=false":                     {"recent"},
		"tier=production&running=true":      {},
		"severity=LOW&tier=production":      {"recent"},
		"severity=CRITICAL&tier=production": {},
	} {
		if got := packageNames(a.list(a.org, query)); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}
	for _, bad := range []string{"severity=nope", "tier=prod", "kev=1", "running=yes", "fixable=", "environment=abc"} {
		if w := a.do(a.org, "/api/v1/exposure?"+bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, w.Code)
		}
	}
}

func TestExposureRunningWithoutJobIntegration(t *testing.T) {
	a := newExposureAPI(t)
	first, second := a.artifact(a.org), a.artifact(a.org)
	for _, sha := range []string{first, second} {
		a.finding(a.org, sha, findingSeed{source: "trivy", vuln: a.cve, pkg: "nopurl", severity: "HIGH"})
	}
	snap := uuid.New()
	a.exec(`INSERT INTO environment_snapshots (id, environment_id) VALUES ($1,$2)`, snap, a.env)
	for _, sha := range []string{first, second} {
		a.exec(`INSERT INTO snapshot_artifacts (snapshot_id, artifact_sha256, service_name, runtime_digest) VALUES ($1,$2,'api','sha256:r')`, snap, sha)
	}
	items := a.list(a.org, "running=true")
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	for _, i := range items {
		if len(i.Exposures) != 1 || !i.Exposures[0].Running || i.Exposures[0].OpenedAt != nil || i.Exposures[0].Service != "api" {
			t.Fatalf("exposures = %+v", i.Exposures)
		}
	}

	// An open episode names one digest and applies to every digest running now.
	a.episode(a.org, a.env, "api", a.cve, "nopurl", first, 0)
	for _, i := range a.list(a.org, "") {
		if len(i.Exposures) != 1 || i.Exposures[0].OpenedAt == nil || !i.Exposures[0].Running {
			t.Fatalf("with episode = %+v", i.Exposures)
		}
	}
}

func TestExposureTenantIsolationIntegration(t *testing.T) {
	a := newExposureAPI(t)
	other, otherEnv := a.newOrg()
	a.exec(`UPDATE environments SET name = $2 WHERE id = $1`, otherEnv, "secret-"+a.tag)
	sha := a.artifact(a.org)
	a.finding(a.org, sha, findingSeed{source: "trivy", vuln: a.cve, pkg: "shared", severity: "HIGH"})
	a.snapshot(a.env, map[string]string{"mine": sha})
	a.snapshot(otherEnv, map[string]string{"theirs": sha})
	// A row that points across tenants must not leak the environment's name.
	a.episode(a.org, otherEnv, "theirs", a.cve, "shared", sha, 0)

	w := a.do(a.org, "/api/v1/exposure")
	if body := w.Body.String(); strings.Contains(body, "secret-") || strings.Contains(body, "theirs") || strings.Contains(body, otherEnv.String()) {
		t.Fatalf("org A sees org B: %s", body)
	}
	if items := a.list(a.org, ""); len(items) != 1 || len(items[0].Exposures) != 1 || items[0].Exposures[0].Service != "mine" {
		t.Fatalf("org A = %+v", items)
	}
	if items := a.list(other, ""); len(items) != 0 {
		t.Fatalf("org B = %+v", items)
	}
}

func TestExposurePagingIntegration(t *testing.T) {
	a := newExposureAPI(t)
	sha := a.artifact(a.org)
	want := []string{"a", "b", "c", "d"}
	for i, pkg := range want {
		a.finding(a.org, sha, findingSeed{source: "trivy", vuln: a.cve, pkg: pkg, severity: []string{"HIGH", "HIGH", "LOW", "CRITICAL"}[i]})
	}
	a.exec(`UPDATE vulnerability_findings SET first_seen_at = '2026-01-01T00:00:00Z' WHERE org_id = $1`, a.org)
	path, seen := "/api/v1/exposure?limit=1", []string{}
	for path != "" {
		var items []exposureItem
		w := a.get(a.org, path, &items)
		for _, i := range items {
			seen = append(seen, i.PackageName)
		}
		link := w.Header().Get("Link")
		path = ""
		if link != "" {
			path = strings.TrimSuffix(strings.TrimPrefix(link, "<"), `>; rel="next"`)
		}
		if len(seen) > len(want) {
			break
		}
	}
	if len(seen) != 4 || seen[0] != "d" || seen[3] != "c" {
		t.Fatalf("walk = %q", seen)
	}
	slices.Sort(seen)
	if !slices.Equal(seen, want) {
		t.Fatalf("walk = %q", seen)
	}
}

func TestExposureCoverageIntegration(t *testing.T) {
	a := newExposureAPI(t)
	other, otherEnv := a.newOrg()
	withSBOM, bare := a.artifact(a.org), a.artifact(a.org)
	a.component(a.org, withSBOM, "lodash", "pkg:npm/lodash@1.0.0")
	a.component(a.org, withSBOM, "odd", "pkg:generic/odd@1.0.0")
	a.snapshot(a.env, map[string]string{"one": withSBOM, "two": bare, "third": ""})
	theirs := a.artifact(other)
	a.component(other, theirs, "odd", "pkg:generic/theirs@1.0.0")
	a.snapshot(otherEnv, map[string]string{"x": theirs, "y": withSBOM})
	feed := "test:" + a.tag
	a.exec(`INSERT INTO vuln_feed_state (feed, revision) VALUES ($1,'r1')`, feed)
	a.t.Cleanup(func() { a.exec(`DELETE FROM vuln_feed_state WHERE feed = $1`, feed) })

	var got exposureCoverage
	a.get(a.org, "/api/v1/exposure/coverage", &got)
	if got.RunningDigests != 3 || got.WithSBOM != 1 || got.WithoutSBOM != 2 || got.ThirdParty != 1 ||
		got.UnsupportedComponents != 1 || got.LastMatchAt != nil ||
		!slices.ContainsFunc(got.Feeds, func(f exposureFeed) bool { return f.Feed == feed && f.Revision == "r1" }) {
		t.Fatalf("coverage = %+v", got)
	}
	a.exec(`UPDATE vuln_match_orgs SET last_matched_at = now() WHERE org_id = $1`, a.org)
	a.get(a.org, "/api/v1/exposure/coverage", &got)
	if got.LastMatchAt == nil {
		t.Fatalf("last_match_at = %+v", got)
	}

	empty, _ := a.newOrg()
	got = exposureCoverage{}
	a.get(empty, "/api/v1/exposure/coverage", &got)
	if got.RunningDigests != 0 || got.UnsupportedComponents != 0 || got.LastMatchAt != nil {
		t.Fatalf("empty = %+v", got)
	}
}

func TestExposurePackagesIntegration(t *testing.T) {
	a := newExposureAPI(t)
	other, otherEnv := a.newOrg()
	a.exec(`UPDATE environments SET name = $2 WHERE id = $1`, otherEnv, "secret-"+a.tag)
	name := "@scope/" + a.pkg
	live, gone, newer, odd := a.artifact(a.org), a.artifact(a.org), a.artifact(a.org), a.artifact(a.org)
	a.component(a.org, live, name, "pkg:npm/"+name+"@1.0.0")
	a.component(a.org, gone, name, "pkg:npm/%40scope/"+a.pkg+"@1.1.0")
	a.component(a.org, newer, name, "pkg:npm/"+name+"@3.0.0")
	a.component(a.org, odd, name, "pkg:npm/"+name+"@weird")
	a.component(a.org, newer, name+"x", "pkg:npm/"+name+"x@1.0.0")
	a.snapshot(a.env, map[string]string{"api": gone})
	a.snapshot(a.env, map[string]string{"api": live})
	a.snapshot(otherEnv, map[string]string{"api": live})
	theirs := a.artifact(other)
	a.component(other, theirs, name, "pkg:npm/"+name+"@1.0.0")

	lookup := func(org uuid.UUID, query string) (packageExposure, string) {
		var out packageExposure
		w := a.get(org, "/api/v1/exposure/packages?"+query, &out)
		return out, w.Body.String()
	}
	q := "purl=" + url.QueryEscape("pkg:npm/"+name)
	got, body := lookup(a.org, q+"&below=2.0.0")
	by := map[string]packageArtifact{}
	for _, p := range got.Artifacts {
		by[p.ArtifactSHA256] = p
	}
	if len(by) != 3 || got.Truncated || len(got.Warnings) != 1 {
		t.Fatalf("got = %s", body)
	}
	if p := by[live]; len(p.RunningNow) != 1 || p.RunningNow[0].Environment != a.envName || len(p.EverRan) != 1 {
		t.Fatalf("live = %+v", p)
	}
	if p := by[gone]; len(p.RunningNow) != 0 || p.RunningNow == nil || len(p.EverRan) != 1 {
		t.Fatalf("gone = %+v", p)
	}
	if p := by[odd]; len(p.Components) != 1 || len(p.EverRan) != 0 || p.EverRan == nil {
		t.Fatalf("odd = %+v", p)
	}
	if strings.Contains(body, "secret-") || strings.Contains(body, theirs) {
		t.Fatalf("org A sees org B: %s", body)
	}
	if got, body := lookup(a.org, q+"&below=junk"); len(got.Artifacts) != 4 || len(got.Warnings) != 1 {
		t.Fatalf("bad below = %s", body)
	}
	if got, body := lookup(other, q); len(got.Artifacts) != 1 || got.Artifacts[0].ArtifactSHA256 != theirs {
		t.Fatalf("org B = %s", body)
	}
	for _, bad := range []string{"", "purl=lodash", "purl=pkg:" + strings.Repeat("a", 512)} {
		if w := a.do(a.org, "/api/v1/exposure/packages?"+bad); w.Code != http.StatusBadRequest {
			t.Errorf("%q = %d, want 400", bad, w.Code)
		}
	}
}
