package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"fides/pkg/auth"

	"github.com/google/uuid"
)

func (a *exposureAPI) send(org uuid.UUID, role, method, path, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	token, err := a.s.Sessions.Create(auth.Principal{OrgID: org, Role: role, Kind: "session", Email: "sla@example.com"}, time.Hour, time.Now())
	if err != nil {
		a.t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, r)
	return w
}

func TestExposureSLASettingsIntegration(t *testing.T) {
	a := newExposureAPI(t)
	org := a.org
	other, _ := a.newOrg()
	const path = "/api/v1/exposure/slas"
	const none = `{"critical_days":null,"high_days":null,"medium_days":null,"low_days":null}`
	expect := func(org uuid.UUID, want string) {
		t.Helper()
		w := a.send(org, auth.RoleViewer, http.MethodGet, path, "")
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("GET = %d %s, want %s", w.Code, w.Body.String(), want)
		}
	}
	put := func(role, body string, status int) {
		t.Helper()
		if w := a.send(org, role, http.MethodPut, path, body); w.Code != status {
			t.Fatalf("PUT %s as %s = %d: %s, want %d", body, role, w.Code, w.Body.String(), status)
		}
	}
	expect(org, none)
	set := `{"critical_days":1,"high_days":30,"medium_days":3650,"low_days":null}`
	put(auth.RoleAdmin, set, http.StatusOK)
	expect(org, set)
	for _, body := range []string{
		`{"critical_days":0,"high_days":30,"medium_days":90,"low_days":1}`,
		`{"critical_days":-1,"high_days":30,"medium_days":90,"low_days":1}`,
		`{"critical_days":3651,"high_days":30,"medium_days":90,"low_days":1}`,
		`{"critical_days":7,"high_days":30,"medium_days":90}`,
		`{"critical_days":7,"high_days":30,"medium_days":90,"lowdays":1}`,
		`{"critical_days":7,"high_days":30,"medium_days":90,"low_days":1,"extra":1}`,
		`{"critical_days":"7","high_days":30,"medium_days":90,"low_days":1}`,
		set + set,
		`null`,
		``,
	} {
		put(auth.RoleAdmin, body, http.StatusBadRequest)
	}
	put(auth.RoleWriter, set, http.StatusForbidden)
	put(auth.RoleViewer, set, http.StatusForbidden)
	expect(org, set)
	replaced := `{"critical_days":null,"high_days":5,"medium_days":null,"low_days":null}`
	put(auth.RoleAdmin, replaced, http.StatusOK)
	expect(org, replaced)
	expect(other, none)
	var by string
	if err := a.admin.QueryRow(`SELECT updated_by FROM remediation_slas WHERE org_id = $1`, org).Scan(&by); err != nil {
		t.Fatal(err)
	}
	if by != "session:sla@example.com" {
		t.Errorf("updated_by = %q", by)
	}
}

const day = 24 * time.Hour

// slaSeed is a finding first seen knownDays ago with an episode opened
// openedDays ago, closed closedDays ago (0 is still open).
type slaSeed struct {
	vuln, pkg, sha, severity, service string
	openedDays, knownDays, closedDays int
}

func (a *exposureAPI) seen(org uuid.UUID, sha, source, vuln, pkg, severity string, days int, aliases ...string) {
	a.finding(org, sha, findingSeed{source: source, vuln: vuln, pkg: pkg, severity: severity, aliases: aliases})
	a.exec(`UPDATE vulnerability_findings SET first_seen_at = now() - make_interval(hours => $5::int * 24)
		WHERE org_id = $1 AND artifact_sha256 = $2 AND vuln_id = $3 AND package_name = $4`, org, sha, vuln, pkg, days)
}

func (a *exposureAPI) opened(org, env uuid.UUID, s slaSeed) {
	if s.service == "" {
		s.service = "svc"
	}
	a.exec(`INSERT INTO exposure_state (org_id, environment_id, service_name, vuln_id, package_name,
		artifact_sha256, opened_at, closed_at)
		VALUES ($1,$2,$3,$4,$5,$6, now() - make_interval(hours => $7::int * 24),
		CASE WHEN $8::int > 0 THEN now() - make_interval(hours => $8::int * 24) END)`,
		org, env, s.service, s.vuln, s.pkg, s.sha, s.openedDays, s.closedDays)
}

func (a *exposureAPI) exposed(org, env uuid.UUID, s slaSeed) {
	a.seen(org, s.sha, "trivy", s.vuln, s.pkg, s.severity, s.knownDays)
	a.opened(org, env, s)
}

func (a *exposureAPI) slas(org uuid.UUID, body string) {
	a.t.Helper()
	if w := a.send(org, auth.RoleAdmin, http.MethodPut, "/api/v1/exposure/slas", body); w.Code != http.StatusOK {
		a.t.Fatalf("PUT slas = %d: %s", w.Code, w.Body.String())
	}
}

func TestExposureSLAClockIntegration(t *testing.T) {
	a := newExposureAPI(t)
	org, sha, unjobbed := a.org, a.artifact(a.org), a.artifact(a.org)
	staging := uuid.New()
	a.exec(`INSERT INTO environments (id, org_id, name, type, tier) VALUES ($1,$2,$3,'k8s','staging')`, staging, org, "staging-"+a.tag)
	id := func(n string) string { return a.cve + "-" + n }

	type want struct {
		severity                   string
		days, knownDays, clockDays int
		state                      string // "" is sla: null
		openedDays, closedDays     int
	}
	cases := map[string]want{
		"late":         {severity: "CRITICAL", openedDays: 180, knownDays: 2, days: 7, clockDays: 2, state: "open"},
		"normal":       {severity: "HIGH", openedDays: 10, knownDays: 20, days: 30, clockDays: 10, state: "open"},
		"breached":     {severity: "CRITICAL", openedDays: 10, knownDays: 10, days: 7, clockDays: 10, state: "breached"},
		"rebuild":      {severity: "CRITICAL", openedDays: 30, knownDays: 30, days: 7, clockDays: 30, state: "breached"},
		"met":          {severity: "CRITICAL", openedDays: 20, knownDays: 20, closedDays: 17, days: 7, clockDays: 20, state: "met"},
		"missed":       {severity: "CRITICAL", openedDays: 20, knownDays: 20, closedDays: 11, days: 7, clockDays: 20, state: "missed"},
		"staging":      {severity: "CRITICAL", openedDays: 10, knownDays: 10},
		"low":          {severity: "LOW", openedDays: 10, knownDays: 10},
		"snapshotonly": {severity: "CRITICAL", knownDays: 10},
		"alias":        {severity: "CRITICAL", openedDays: 30, knownDays: 20, days: 7, clockDays: 20, state: "breached"},
		"otherorg":     {severity: "CRITICAL", openedDays: 10, knownDays: 2, days: 7, clockDays: 2, state: "open"},
		"published":    {severity: "CRITICAL", openedDays: 10, knownDays: 10, days: 7, clockDays: 10, state: "breached"},
	}
	for name, c := range cases {
		s := slaSeed{vuln: id(name), pkg: name, sha: sha, severity: c.severity, service: name,
			openedDays: c.openedDays, knownDays: c.knownDays, closedDays: c.closedDays}
		switch name {
		case "staging":
			a.exposed(org, staging, s)
		case "snapshotonly":
			a.seen(org, unjobbed, "trivy", s.vuln, s.pkg, s.severity, s.knownDays)
		case "rebuild":
			// The episode outlives the artifact: the rebuild was first seen 3 days ago.
			a.seen(org, a.artifact(org), "trivy", s.vuln, s.pkg, s.severity, 30)
			s.knownDays = 3
			a.exposed(org, a.env, s)
		case "alias":
			s.vuln = "GHSA-" + a.tag + "-alias"
			a.seen(org, a.artifact(org), "trivy", id("alias-cve"), s.pkg, s.severity, 20)
			a.seen(org, sha, "osv", s.vuln, s.pkg, s.severity, 2, id("alias-cve"))
			a.opened(org, a.env, s)
		default:
			a.exposed(org, a.env, s)
		}
	}
	a.snapshot(a.env, map[string]string{"snapshotonly": unjobbed})

	other, otherEnv := a.newOrg()
	a.exposed(other, otherEnv, slaSeed{vuln: id("otherorg"), pkg: "otherorg", sha: a.artifact(other), severity: "CRITICAL", openedDays: 300, knownDays: 300})
	a.slas(other, `{"critical_days":1,"high_days":1,"medium_days":1,"low_days":1}`)
	published := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	a.exec(`INSERT INTO osv_advisories (id, ecosystem, published, modified) VALUES ($1,'npm',$2,now())`, id("published"), published)
	t.Cleanup(func() { a.exec(`DELETE FROM osv_advisories WHERE id = $1`, id("published")) })

	for _, i := range a.list(org, "limit=500") {
		for _, e := range i.Exposures {
			if e.SLA != nil {
				t.Errorf("%s without settings: sla = %+v", i.PackageName, e.SLA)
			}
		}
	}
	a.slas(org, `{"critical_days":7,"high_days":30,"medium_days":90,"low_days":null}`)

	// "rebuild" and "alias" also have an item on the older digest, without exposures.
	items := map[string]exposureItem{}
	for _, i := range a.list(org, "limit=500") {
		if i.ArtifactSHA256 == sha || i.ArtifactSHA256 == unjobbed {
			items[i.PackageName] = i
		}
	}
	near := func(got time.Time, daysAgo int) bool {
		return got.Sub(time.Now().Add(-time.Duration(daysAgo)*day)).Abs() < time.Minute
	}
	for name, c := range cases {
		e := items[name].Exposures
		if len(e) != 1 {
			t.Errorf("%s: exposures = %+v", name, e)
			continue
		}
		got := e[0].SLA
		if c.state == "" {
			if got != nil {
				t.Errorf("%s: sla = %+v, want null", name, got)
			}
			continue
		}
		if got == nil {
			t.Errorf("%s: sla = null, want %s", name, c.state)
			continue
		}
		if got.Days != c.days || got.State != c.state || !near(got.FirstKnown, c.knownDays) ||
			!near(got.ClockStart, c.clockDays) || got.DueAt.Sub(got.ClockStart) != time.Duration(c.days)*day {
			t.Errorf("%s: sla = %+v, want %+v", name, got, c)
		}
		if name == "published" {
			if got.PublishedAt == nil || !got.PublishedAt.Equal(published) {
				t.Errorf("published_at = %v, want %v", got.PublishedAt, published)
			}
		} else if got.PublishedAt != nil {
			t.Errorf("%s: published_at = %v, want null", name, got.PublishedAt)
		}
	}
}

func TestExposureSLAFilterIntegration(t *testing.T) {
	a := newExposureAPI(t)
	org, sha := a.org, a.artifact(a.org)
	second := uuid.New()
	a.exec(`INSERT INTO environments (id, org_id, name, type, tier) VALUES ($1,$2,$3,'k8s','production')`, second, org, "second-"+a.tag)
	a.slas(org, `{"critical_days":7,"high_days":null,"medium_days":null,"low_days":null}`)

	// "two" is breached in env and still open in second.
	a.exposed(org, a.env, slaSeed{vuln: a.cve + "-two", pkg: "two", sha: sha, severity: "CRITICAL", openedDays: 10, knownDays: 30})
	a.opened(org, second, slaSeed{vuln: a.cve + "-two", pkg: "two", sha: sha, openedDays: 1})
	a.exposed(org, a.env, slaSeed{vuln: a.cve + "-b", pkg: "b", sha: sha, severity: "CRITICAL", openedDays: 10, knownDays: 10})
	a.exposed(org, a.env, slaSeed{vuln: a.cve + "-c", pkg: "c", sha: sha, severity: "CRITICAL", openedDays: 20, knownDays: 20})
	a.exposed(org, a.env, slaSeed{vuln: a.cve + "-fresh", pkg: "fresh", sha: sha, severity: "CRITICAL", openedDays: 1, knownDays: 1})

	for query, want := range map[string][]string{
		"sla=breached": {"b", "c", "two"},
		"sla=breached&environment=" + a.env.String():  {"b", "c", "two"},
		"sla=breached&environment=" + second.String(): {},
		"sla=breached&tier=production&running=true":   {"b", "c", "two"},
		"sla=breached&running=false":                  {},
		"environment=" + second.String():              {"two"},
	} {
		if got := packageNames(a.list(org, query)); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}
	if two := byPackage(a.list(org, "sla=breached"))["two"]; len(two.Exposures) != 2 {
		t.Errorf("the filter trimmed the exposures: %+v", two.Exposures)
	}
	for _, bad := range []string{"sla=open", "sla=", "sla=breached&sla=breached"} {
		if w := a.do(org, "/api/v1/exposure?"+bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, w.Code)
		}
	}
	seen := []string{}
	for path, pages := "/api/v1/exposure?sla=breached&limit=1", 0; path != ""; pages++ {
		if pages > 5 {
			t.Fatal("paging does not end")
		}
		var out []exposureItem
		w := a.get(org, path, &out)
		seen = append(seen, packageNames(out)...)
		path, _, _ = strings.Cut(strings.TrimPrefix(w.Header().Get("Link"), "<"), ">")
	}
	slices.Sort(seen)
	if !slices.Equal(seen, []string{"b", "c", "two"}) {
		t.Errorf("paged = %q", seen)
	}

	// With acceptances (#591): "b" everywhere, "two" only where it is not breached.
	a.accept(org, map[string]any{"vuln_id": a.cve + "-b"})
	a.accept(org, map[string]any{"vuln_id": a.cve + "-two", "environment_id": second})
	b := byPackage(a.list(org, ""))["b"]
	if len(b.Exposures) != 1 || !b.Accepted || !b.Exposures[0].Accepted ||
		b.Exposures[0].SLA == nil || b.Exposures[0].SLA.State != "breached" {
		t.Errorf("accepted and breached = %+v", b)
	}
	for query, want := range map[string][]string{
		"sla=breached&accepted=true":                  {"b"},
		"sla=breached&accepted=false":                 {"c", "two"},
		"sla=breached&accepted=true&tier=production":  {"b"},
		"sla=breached&accepted=false&tier=production": {"c", "two"},
		"accepted=true&tier=production":               {"b", "two"},
	} {
		if got := packageNames(a.list(org, query)); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}
}
