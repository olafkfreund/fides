package telemetry

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTelemetryHidesAdmissionToken(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/admission/validate/SECRET123", nil))

	rec := httptest.NewRecorder()
	Instance.PrometheusExporter(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()
	if strings.Contains(out, "SECRET123") || !strings.Contains(out, "/api/v1/admission/validate/{token}") {
		t.Fatalf("metrics must label the admission token route, not the token:\n%s", out)
	}
}

func TestAdmissionWouldDenyCounter(t *testing.T) {
	c := &MetricsCollector{}
	c.AdmissionWouldDeny("no_evidence")
	c.AdmissionWouldDeny("no_evidence")
	c.AdmissionWouldDeny("unpinned")
	rec := httptest.NewRecorder()
	c.PrometheusExporter(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		"# TYPE fides_admission_would_deny_total counter\n",
		"fides_admission_would_deny_total{check=\"no_evidence\"} 2\n",
		"fides_admission_would_deny_total{check=\"unpinned\"} 1\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}
}
