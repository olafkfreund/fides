package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"fides/pkg/auth"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// An accepted vulnerability must never waive a control, not even one that is
// keyed like the default control_key.
func TestIntegrationVulnExceptionDoesNotWaiveControls(t *testing.T) {
	a := newExposureAPI(t)
	flow, trail := uuid.New(), uuid.New()
	a.exec(`INSERT INTO flows (id,org_id,name,description) VALUES ($1,$2,'f','')`, flow, a.org)
	a.exec(`INSERT INTO trails (id,flow_id,name) VALUES ($1,$2,'t')`, trail, flow)
	a.exec(`INSERT INTO attestations (id,trail_id,name,type_name,payload,is_compliant) VALUES ($1,$2,'junit','junit','{}',false)`, uuid.New(), trail)
	keys := []string{"vulnerability", "OTHER-CTRL"}
	for _, key := range keys {
		a.exec(`INSERT INTO controls (id,org_id,key,name,required_types) VALUES ($1,$2,$3,$3,$4)`,
			uuid.New(), a.org, key, pq.Array([]string{"junit"}))
		a.exec(`INSERT INTO control_exceptions (org_id,control_key,reason,expires_at,vuln_id)
			VALUES ($1,$2,'accepted',now() + interval '1 day',$3)`, a.org, key, a.cve)
	}

	out, err := a.s.computeChangeGate(a.ctx, a.org, trail)
	if err != nil {
		t.Fatal(err)
	}
	if got := out["waived"].([]map[string]any); len(got) != 0 {
		t.Errorf("waived = %+v, want none", got)
	}
	if got := out["failed"].([]map[string]any); len(got) != len(keys) {
		t.Errorf("failed = %+v, want both controls", got)
	}
}

func (a *exposureAPI) post(org uuid.UUID, role, path, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	token, err := a.s.Sessions.Create(auth.Principal{OrgID: org, Role: role, Kind: "session"}, time.Hour, time.Now())
	if err != nil {
		a.t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	w := httptest.NewRecorder()
	a.router.ServeHTTP(w, r)
	return w
}

// accept creates an exception from the given fields and returns its id.
func (a *exposureAPI) accept(org uuid.UUID, fields map[string]any) string {
	a.t.Helper()
	body := map[string]any{"reason": "accepted", "approved_by": "ciso", "expires_in_days": 1}
	for k, v := range fields {
		body[k] = v
	}
	b, _ := json.Marshal(body)
	w := a.post(org, auth.RoleAdmin, "/api/v1/exceptions", string(b))
	if w.Code != http.StatusCreated {
		a.t.Fatalf("create %s = %d: %s", b, w.Code, w.Body.String())
	}
	var out struct{ ID string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		a.t.Fatal(err)
	}
	return out.ID
}

func TestIntegrationVulnException(t *testing.T) {
	a := newExposureAPI(t)
	other, otherEnv := a.newOrg()

	// Create and validation (D3, D4).
	base := `"reason":"r","approved_by":"ciso","expires_in_days":1`
	for name, body := range map[string]string{
		"no approver":          `{"reason":"r","expires_in_days":1,"vuln_id":"CVE-1"}`,
		"wrong control_key":    `{` + base + `,"vuln_id":"CVE-1","control_key":"OTHER"}`,
		"package without vuln": `{` + base + `,"control_key":"C","package_purl":"pkg:npm/a"}`,
		"env without vuln":     `{` + base + `,"control_key":"C","environment_id":"` + a.env.String() + `"}`,
		"versioned purl":       `{` + base + `,"vuln_id":"CVE-1","package_purl":"pkg:npm/a@1.0.0"}`,
		"qualified purl":       `{` + base + `,"vuln_id":"CVE-1","package_purl":"pkg:npm/a?arch=x"}`,
		"subpath purl":         `{` + base + `,"vuln_id":"CVE-1","package_purl":"pkg:npm/a#src"}`,
		"not a purl":           `{` + base + `,"vuln_id":"CVE-1","package_purl":"a"}`,
		"long vuln":            `{` + base + `,"vuln_id":"` + strings.Repeat("v", 129) + `"}`,
		"nul vuln":             `{` + base + `,"vuln_id":"a\u0000"}`,
		"foreign environment":  `{` + base + `,"vuln_id":"CVE-1","environment_id":"` + otherEnv.String() + `"}`,
		"bad environment":      `{` + base + `,"vuln_id":"CVE-1","environment_id":"x"}`,
	} {
		if w := a.post(a.org, auth.RoleAdmin, "/api/v1/exceptions", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d: %s", name, w.Code, w.Body.String())
		}
	}
	a.accept(a.org, map[string]any{"control_key": "TEST-CTRL"})
	scoped := a.accept(a.org, map[string]any{"vuln_id": "CVE-SCOPED", "package_purl": "pkg:npm/@s/a", "environment_id": a.env})

	var list []map[string]any
	a.get(a.org, "/api/v1/exceptions", &list)
	for _, e := range list {
		if e["id"] == scoped {
			if e["control_key"] != "vulnerability" || e["vuln_id"] != "CVE-SCOPED" || e["package_purl"] != "pkg:npm/%40s/a" ||
				e["environment_id"] != a.env.String() || e["environment_name"] != a.envName {
				t.Errorf("scoped row = %+v", e)
			}
		} else if e["vuln_id"] != nil || e["package_purl"] != nil || e["environment_id"] != nil || e["environment_name"] != nil {
			t.Errorf("waiver row = %+v", e)
		}
	}
	if len(list) != 2 {
		t.Errorf("list = %+v", list)
	}

	// The audit pack keeps acceptances and shows their scope (D2).
	w := a.do(a.org, "/api/v1/audit-pack")
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `"vuln_id":"CVE-SCOPED"`) ||
		!strings.Contains(body, `"package_purl":"pkg:npm/%40s/a"`) {
		t.Errorf("audit pack = %d: %.600s", w.Code, body)
	}
	// Exposure (D5-D9).
	staging := uuid.New()
	a.exec(`INSERT INTO environments (id, org_id, name, type, tier) VALUES ($1,$2,'stg','k8s','staging')`, staging, a.org)
	sha, idle := a.artifact(a.org), a.artifact(a.org)
	seed := func(sha, pkg, vuln, purl string, aliases ...string) {
		source := "trivy"
		if purl == "" {
			source = "snyk"
		}
		a.finding(a.org, sha, findingSeed{source: source, vuln: vuln, pkg: pkg, purl: purl, aliases: aliases, severity: "HIGH"})
	}
	seed(sha, "plain", "CVE-PLAIN", "pkg:npm/plain@1.0.0")
	seed(sha, "expired", "CVE-EXPIRED", "pkg:npm/expired@1.0.0")
	seed(sha, "revoked", "CVE-REVOKED", "pkg:npm/revoked@1.0.0")
	seed(sha, "@s/a", "CVE-PKG", "pkg:npm/@s/a@1.0.0?arch=x#src")
	seed(sha, "@s/a", "CVE-PKG", "")
	seed(sha, "b", "CVE-PKG", "pkg:npm/b@1.0.0")
	seed(sha, "nopurl", "CVE-PKG", "")
	seed(sha, "mixed", "CVE-MIX", "pkg:npm/mixed@1.0.0")
	a.finding(a.org, sha, findingSeed{source: "osv", vuln: "CVE-MIX", pkg: "mixed", purl: "pkg:npm/else@1.0.0", severity: "HIGH"})
	seed(sha, "env", "CVE-ENV", "pkg:npm/env@1.0.0")
	seed(sha, "alias", "GHSA-ALIAS", "pkg:npm/alias@1.0.0", "CVE-ALIAS")
	seed(sha, "foreign", "CVE-FOREIGN", "pkg:npm/foreign@1.0.0")
	seed(idle, "idle", "CVE-PLAIN", "pkg:npm/idle@1.0.0")
	seed(idle, "idle-env", "CVE-ENV", "pkg:npm/idle-env@1.0.0")
	a.snapshot(a.env, map[string]string{"api": sha})
	a.snapshot(staging, map[string]string{"api": sha})

	plain := a.accept(a.org, map[string]any{"vuln_id": "CVE-PLAIN"})
	a.exec(`INSERT INTO control_exceptions (org_id,control_key,reason,expires_at,vuln_id)
		VALUES ($1,'vulnerability','r',now() - interval '1 minute','CVE-EXPIRED')`, a.org)
	revoked := a.accept(a.org, map[string]any{"vuln_id": "CVE-REVOKED"})
	a.exec(`UPDATE control_exceptions SET revoked = true WHERE id = $1`, revoked)
	a.accept(a.org, map[string]any{"vuln_id": "CVE-PKG", "package_purl": "pkg:npm/@s/a"})
	envID := a.accept(a.org, map[string]any{"vuln_id": "CVE-ENV", "environment_id": a.env})
	a.accept(a.org, map[string]any{"vuln_id": "CVE-MIX", "package_purl": "pkg:npm/mixed"})
	a.accept(a.org, map[string]any{"vuln_id": "CVE-ALIAS"})
	a.accept(other, map[string]any{"vuln_id": "CVE-FOREIGN"})

	items := byPackage(a.list(a.org, ""))
	for pkg, want := range map[string]bool{"plain": true, "idle": true, "idle-env": false, "expired": false, "revoked": false,
		"@s/a": true, "b": false, "nopurl": false, "mixed": false, "env": false, "alias": true, "foreign": false} {
		if i := items[pkg]; i.Accepted != want || i.AcceptedBy == nil {
			t.Errorf("%s accepted = %v %v, want %v", pkg, i.Accepted, i.AcceptedBy, want)
		}
	}
	if by := items["plain"].AcceptedBy; len(by) != 1 || by[0] != plain {
		t.Errorf("plain accepted_by = %v", by)
	}
	if by := items["env"].AcceptedBy; len(by) != 1 || by[0] != envID {
		t.Errorf("env accepted_by = %v", by)
	}
	for _, e := range items["env"].Exposures {
		if e.Accepted != (e.EnvironmentID == a.env.String()) {
			t.Errorf("env entry = %+v", e)
		}
	}
	if n := len(items["env"].Exposures); n != 2 {
		t.Errorf("env entries = %d", n)
	}
	accepted := []string{"@s/a", "alias", "idle", "plain"}
	rest := []string{"b", "env", "expired", "foreign", "idle-env", "mixed", "nopurl", "revoked"}
	for query, want := range map[string][]string{
		"accepted=true":  accepted,
		"accepted=false": rest,
		"accepted=true&environment=" + a.env.String():    {"@s/a", "alias", "env", "plain"},
		"accepted=false&environment=" + staging.String(): {"b", "env", "expired", "foreign", "mixed", "nopurl", "revoked"},
		"accepted=true&tier=staging":                     {"@s/a", "alias", "plain"},
		"accepted=false&running=true":                    {"b", "env", "expired", "foreign", "mixed", "nopurl", "revoked"},
	} {
		if got := packageNames(a.list(a.org, query)); !slices.Equal(got, want) {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}
	for _, query := range []string{"accepted=", "accepted=yes", "accepted=true&accepted=false"} {
		if w := a.do(a.org, "/api/v1/exposure?"+query); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", query, w.Code)
		}
	}
}

func TestIntegrationImportSnyk(t *testing.T) {
	a := newExposureAPI(t)
	sha := a.artifact(a.org)
	a.finding(a.org, sha, findingSeed{source: "snyk", vuln: "SNYK-A", pkg: "lodash", severity: "HIGH"})

	const path = "/api/v1/exceptions/import/snyk?approved_by=ciso"
	type result struct {
		Imported int        `json:"imported"`
		Skipped  []snykSkip `json:"skipped"`
		Warnings []string   `json:"warnings"`
	}
	imp := func(body string) result {
		t.Helper()
		w := a.post(a.org, auth.RoleAdmin, path, body)
		if w.Code != http.StatusOK {
			t.Fatalf("import = %d: %s", w.Code, w.Body.String())
		}
		var out result
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := imp(snykFixture); got.Imported != 2 || len(got.Skipped) != 5 || len(got.Warnings) != 1 {
		t.Fatalf("first import = %+v", got)
	}
	if got := imp(snykFixture); got.Imported != 0 || len(got.Skipped) != 7 {
		t.Fatalf("second import = %+v", got)
	}
	if i := byPackage(a.list(a.org, ""))["lodash"]; !i.Accepted {
		t.Fatalf("lodash = %+v", i)
	}
	// A revoke is not undone by importing the same file again.
	a.exec(`UPDATE control_exceptions SET revoked = true WHERE org_id = $1`, a.org)
	if got := imp(snykFixture); got.Imported != 0 {
		t.Fatalf("import after revoke = %+v", got)
	}
	if i := byPackage(a.list(a.org, ""))["lodash"]; i.Accepted {
		t.Fatalf("revoked lodash = %+v", i)
	}
	if got := imp("version: v1\n"); got.Imported != 0 || got.Skipped == nil || got.Warnings == nil {
		t.Fatalf("empty = %+v", got)
	}
	for name, c := range map[string]struct{ path, role, body string }{
		"too large":   {path, auth.RoleAdmin, "#" + strings.Repeat("x", 1<<20)},
		"bad yaml":    {path, auth.RoleAdmin, "ignore: [1"},
		"no approver": {"/api/v1/exceptions/import/snyk?approved_by=+", auth.RoleAdmin, snykFixture},
	} {
		if w := a.post(a.org, c.role, c.path, c.body); w.Code < 400 || w.Code > 499 {
			t.Errorf("%s = %d: %s", name, w.Code, w.Body.String())
		}
	}
	if w := a.post(a.org, auth.RoleWriter, path, snykFixture); w.Code != http.StatusForbidden {
		t.Errorf("writer = %d: %s", w.Code, w.Body.String())
	}
}
