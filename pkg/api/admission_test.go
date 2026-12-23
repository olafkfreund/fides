package api

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"fides/pkg/admission"

	"github.com/google/uuid"
)

func postReview(t *testing.T, s *Server, body string) admission.AdmissionReview {
	t.Helper()
	t.Setenv("FIDES_ADMISSION_TOKEN", "") // the legacy handler 404s once a token is set
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admission/validate", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleAdmissionValidate(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	var out admission.AdmissionReview
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return out
}

func TestAdmissionLegacyPathIsPublic(t *testing.T) {
	if !isPublicPath("/api/v1/admission/validate") {
		t.Fatalf("legacy admission webhook path must be public (the handler applies its own token rule)")
	}
}

func TestAdmissionAllowsWhenOrgUnconfigured(t *testing.T) {
	t.Setenv("FIDES_ADMISSION_ORG_ID", "")
	t.Setenv("FIDES_ADMISSION_MODE", "audit")
	s := newTestServer()
	out := postReview(t, s, `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u1","object":{}}}`)
	if out.Response == nil || out.Response.UID != "u1" || !out.Response.Allowed {
		t.Fatalf("expected allowed response echoing uid u1, got %+v", out.Response)
	}
	if len(out.Response.Warnings) == 0 {
		t.Fatalf("expected a misconfiguration warning")
	}
}

func TestAdmissionEnforceDeniesWhenOrgUnconfigured(t *testing.T) {
	t.Setenv("FIDES_ADMISSION_ORG_ID", "not-a-uuid")
	t.Setenv("FIDES_ADMISSION_MODE", "enforce")
	s := newTestServer() // nil DB: the deny must happen before any checker call
	out := postReview(t, s, `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u3","object":{}}}`)
	if out.Response == nil || out.Response.UID != "u3" || out.Response.Allowed {
		t.Fatalf("enforce mode with no tenant must deny and echo uid u3, got %+v", out.Response)
	}
	if out.Response.Status == nil || !strings.Contains(out.Response.Status.Message, "FIDES_ADMISSION_ORG_ID not configured") {
		t.Fatalf("expected a misconfiguration denial message, got %+v", out.Response.Status)
	}
}

func TestAdmissionAuditAllowsUnpinnedImage(t *testing.T) {
	t.Setenv("FIDES_ADMISSION_ORG_ID", uuid.NewString())
	t.Setenv("FIDES_ADMISSION_MODE", "audit")
	s := newTestServer() // nil DB is fine: un-pinned image never hits the checker
	body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u2","object":{"spec":{"containers":[{"name":"a","image":"nginx:latest"}]}}}}`
	out := postReview(t, s, body)
	if out.Response == nil || !out.Response.Allowed {
		t.Fatalf("audit mode should allow an un-pinned image, got %+v", out.Response)
	}
	if len(out.Response.Warnings) == 0 {
		t.Fatalf("expected a 'not digest-pinned' warning")
	}
}

const wouldDenySuffix = "(would deny with FIDES_ADMISSION_MODE=enforce and FIDES_ADMISSION_STRICT=enforce)"

func TestAdmissionStrictUnpinnedImage(t *testing.T) {
	const line = `admission: would-deny check=unpinned namespace="team-a" image="nginx:latest"`
	body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u5","namespace":"team-a","object":{"spec":{"containers":[{"name":"a","image":"nginx:latest"}]}}}}`
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, tc := range []struct {
		mode, strict string
		allowed      bool
		text         string // in the denial message, or in a warning when allowed
		lines        int
	}{
		{"enforce", "enforce", false, "is not digest-pinned", 0},
		{"enforce", "", true, wouldDenySuffix, 1},
		{"enforce", "bogus", true, wouldDenySuffix, 1},
		{"audit", "enforce", true, wouldDenySuffix, 1},
		{"enforce", "off", true, "is not digest-pinned", 0},
	} {
		buf.Reset()
		t.Setenv("FIDES_ADMISSION_ORG_ID", uuid.NewString())
		t.Setenv("FIDES_ADMISSION_MODE", tc.mode)
		t.Setenv("FIDES_ADMISSION_STRICT", tc.strict)
		resp := postReview(t, newTestServer(), body).Response
		if resp == nil || resp.Allowed != tc.allowed {
			t.Errorf("%s/%s: allowed = %v, want %v (%+v)", tc.mode, tc.strict, resp != nil && resp.Allowed, tc.allowed, resp)
			continue
		}
		got := strings.Join(resp.Warnings, "\n")
		if !tc.allowed {
			got = resp.Status.Message
		}
		if !strings.Contains(got, tc.text) {
			t.Errorf("%s/%s: %q does not contain %q", tc.mode, tc.strict, got, tc.text)
		}
		if tc.lines == 0 && strings.Contains(strings.Join(resp.Warnings, "\n"), "would deny") {
			t.Errorf("%s/%s: unexpected would-deny warning: %v", tc.mode, tc.strict, resp.Warnings)
		}
		if n := strings.Count(buf.String(), line); n != tc.lines || strings.Count(buf.String(), "admission: would-deny") != tc.lines {
			t.Errorf("%s/%s: %d would-deny lines, want %d: %s", tc.mode, tc.strict, n, tc.lines, buf.String())
		}
	}
}

const testAdmissionToken = "0123456789abcdef0123456789abcdef" // 32 chars

// routeAdmission sends a review through the full router, so PathValue and the auth middleware are real.
func routeAdmission(t *testing.T, s *Server, path string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u9","object":{}}}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.URL.Path = path // set raw so unclean paths reach the middleware unchanged
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func expectEmpty404(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	if rec.Code != http.StatusNotFound || rec.Body.Len() != 0 || rec.Header().Get("Location") != "" {
		t.Fatalf("%s: got %d, %d body bytes, Location %q; want 404, empty, none", what, rec.Code, rec.Body.Len(), rec.Header().Get("Location"))
	}
}

func TestAdmissionTokenRoute(t *testing.T) {
	t.Setenv("FIDES_ADMISSION_ORG_ID", "")
	t.Setenv("FIDES_ADMISSION_MODE", "audit")
	t.Setenv("FIDES_ADMISSION_TOKEN", testAdmissionToken)
	s := newTestServer() // nil DB: any review past the token check would still answer, any DB use would panic

	rec := routeAdmission(t, s, "/api/v1/admission/validate/"+testAdmissionToken, nil)
	var out admission.AdmissionReview
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Response == nil || out.Response.UID != "u9" {
		t.Fatalf("correct token: got %d %s", rec.Code, rec.Body.String())
	}
	expectEmpty404(t, routeAdmission(t, s, "/api/v1/admission/validate/wrong"+testAdmissionToken, nil), "wrong token")
	expectEmpty404(t, routeAdmission(t, s, "/api/v1/admission/validate", nil), "legacy path with token set")

	// Valid portal credentials with no portal tenant: if the portal branch ran first it would answer 503.
	t.Setenv("PORTAL_USERNAME", "portal")
	t.Setenv("PORTAL_PASSWORD", "portal-pass")
	t.Setenv("FIDES_API_ORG_ID", "")
	expectEmpty404(t, routeAdmission(t, s, "/api/v1/admission/validate/wrong", func(r *http.Request) {
		r.SetBasicAuth("portal", "portal-pass")
	}), "wrong token with portal Basic Auth")

	for _, p := range []string{
		"/api/v1/admission/validate/",
		"/api/v1/admission/validate/" + testAdmissionToken + "/",
		"/api/v1/admission/validate//" + testAdmissionToken,
		"/api/v1/admission/validate/./" + testAdmissionToken,
		"/api//v1/admission/validate/" + testAdmissionToken,
		"//api/v1/admission/validate/" + testAdmissionToken,
	} {
		expectEmpty404(t, routeAdmission(t, s, p, nil), "unclean path "+p)
	}
}

func TestAdmissionTokenUnsetAndShort(t *testing.T) {
	t.Setenv("FIDES_ADMISSION_ORG_ID", "")
	t.Setenv("FIDES_ADMISSION_MODE", "audit")
	t.Setenv("FIDES_ADMISSION_TOKEN", "")
	s := newTestServer()
	if rec := routeAdmission(t, s, "/api/v1/admission/validate", nil); rec.Code != http.StatusOK {
		t.Fatalf("token unset: legacy path got %d %s", rec.Code, rec.Body.String())
	}
	expectEmpty404(t, routeAdmission(t, s, "/api/v1/admission/validate/"+testAdmissionToken, nil), "token route with token unset")

	short := testAdmissionToken[:31]
	t.Setenv("FIDES_ADMISSION_TOKEN", short)
	expectEmpty404(t, routeAdmission(t, s, "/api/v1/admission/validate/"+short, nil), "31-char token")
	expectEmpty404(t, routeAdmission(t, s, "/api/v1/admission/validate", nil), "legacy path with short token set")

	multibyte := strings.Repeat("\U0001F512", 8) // 32 bytes, 8 characters
	t.Setenv("FIDES_ADMISSION_TOKEN", multibyte)
	if tok, set := admissionToken(); tok != "" || !set {
		t.Fatalf("an 8-character multibyte token must be set but unusable")
	}
}

func TestIsPublicAdmissionPaths(t *testing.T) {
	for p, want := range map[string]bool{
		"/api/v1/admission/validate":   true,
		"/api/v1/admission/validate/x": true,
		"/api/v1/admission/other":      false,
	} {
		if got := isPublicPath(p); got != want {
			t.Errorf("isPublicPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestAdmissionTokenNotInMetrics(t *testing.T) {
	t.Setenv("FIDES_ADMISSION_ORG_ID", "")
	t.Setenv("FIDES_ADMISSION_MODE", "audit")
	t.Setenv("FIDES_ADMISSION_TOKEN", testAdmissionToken)
	s := newTestServer()
	wrong := "rejected" + testAdmissionToken
	routeAdmission(t, s, "/api/v1/admission/validate/"+testAdmissionToken, nil)
	routeAdmission(t, s, "/api/v1/admission/validate/"+wrong, nil)

	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), testAdmissionToken) {
		t.Fatalf("/metrics (HTTP %d) exposes an admission token", rec.Code)
	}
}

func TestWarnAdmissionConfig(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	const enforce, unset, short = "denying every review", "unauthenticated", "shorter than 32"
	for _, tc := range []struct {
		mode, org, token string
		want             []string
	}{
		{"enforce", "", testAdmissionToken, []string{enforce}},
		{"audit", "", "", []string{unset}},
		{"enforce", uuid.NewString(), "tooshort-secret", []string{short}},
		{"audit", uuid.NewString(), testAdmissionToken, nil},
	} {
		buf.Reset()
		t.Setenv("FIDES_ADMISSION_MODE", tc.mode)
		t.Setenv("FIDES_ADMISSION_ORG_ID", tc.org)
		t.Setenv("FIDES_ADMISSION_TOKEN", tc.token)
		WarnAdmissionConfig()
		out := buf.String()
		for _, msg := range []string{enforce, unset, short} {
			want := 0
			for _, w := range tc.want {
				if w == msg {
					want = 1
				}
			}
			if got := strings.Count(out, msg); got != want {
				t.Errorf("%+v: %q logged %d times, want %d: %s", tc, msg, got, want, out)
			}
		}
		if tc.token != "" && strings.Contains(out, tc.token) {
			t.Errorf("%+v: warning printed the token", tc)
		}
	}
}

func TestWarnAdmissionConfigStrict(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	const audit, off, unknown = "logged as would-deny", "FIDES_ADMISSION_STRICT=off;", "is not audit, enforce or off"
	for _, tc := range []struct {
		mode, strict string
		want         []string
	}{
		{"enforce", "", []string{audit}},
		{"enforce", "enforce", nil},
		{"audit", "bogus", []string{unknown}},
		{"enforce", "off", []string{off}},
		{"audit", "off", []string{off}},
		{"audit", "", nil},
	} {
		buf.Reset()
		t.Setenv("FIDES_ADMISSION_MODE", tc.mode)
		t.Setenv("FIDES_ADMISSION_STRICT", tc.strict)
		t.Setenv("FIDES_ADMISSION_ORG_ID", uuid.NewString())
		t.Setenv("FIDES_ADMISSION_TOKEN", testAdmissionToken)
		WarnAdmissionConfig()
		for _, msg := range []string{audit, off, unknown} {
			want := 0
			for _, w := range tc.want {
				if w == msg {
					want = 1
				}
			}
			if got := strings.Count(buf.String(), msg); got != want {
				t.Errorf("%s/%s: %q logged %d times, want %d: %s", tc.mode, tc.strict, msg, got, want, buf.String())
			}
		}
	}
}
