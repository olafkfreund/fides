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
