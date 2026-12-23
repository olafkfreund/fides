package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"fides/pkg/ai"
	"fides/pkg/auth"
)

// reservedRequest builds a POST /api/v1/attestations request for typeName in
// either body format. The payload and signature carry a sentinel so log tests
// can prove neither is written out.
func reservedRequest(t *testing.T, typeName, trailID string, multipartBody bool) *http.Request {
	t.Helper()
	fields := map[string]string{
		"trail_id":  trailID,
		"name":      "forged",
		"type_name": typeName,
		"payload":   `{"secret":"PAYLOAD-SENTINEL"}`,
		"signature": "SIGNATURE-SENTINEL",
	}
	if !multipartBody {
		b, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/attestations", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/attestations", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func withPrincipal(req *http.Request, p *auth.Principal) *http.Request {
	return req.WithContext(auth.WithPrincipal(context.Background(), p))
}

// The DB is nil: a reserved type must be refused before any query, so any
// database access here would panic and fail the test.
func TestReportAttestationRejectsReservedTypes(t *testing.T) {
	org := uuid.New()
	principals := map[string]*auth.Principal{
		"admin":  {OrgID: org, Role: auth.RoleAdmin, Kind: "service", KeyID: uuid.New()},
		"writer": {OrgID: org, Role: auth.RoleWriter, Kind: "service", KeyID: uuid.New()},
	}
	for _, typeName := range []string{
		SegregationOfDutiesAttestationType,
		FlagChangedAttestationType,
		ServiceNowChangeAttestationType,
		BranchProtectionAttestationType,
		CRASubmissionAttestationType,
	} {
		for pname, p := range principals {
			for _, mp := range []bool{false, true} {
				srv := newTestServer()
				rec := httptest.NewRecorder()
				srv.handleReportAttestation(rec, withPrincipal(reservedRequest(t, typeName, uuid.NewString(), mp), p))
				if rec.Code != http.StatusForbidden {
					t.Errorf("%s/%s/multipart=%v: status %d, want 403 (%s)", typeName, pname, mp, rec.Code, rec.Body.String())
					continue
				}
				if !strings.Contains(rec.Body.String(), `"`+typeName+`"`) {
					t.Errorf("%s: body %q does not name the type", typeName, rec.Body.String())
				}
			}
		}
	}
}

func TestReportAttestationReservedCheckIsExact(t *testing.T) {
	p := &auth.Principal{OrgID: uuid.New(), Role: auth.RoleWriter, Kind: "service", KeyID: uuid.New()}
	for _, typeName := range []string{"Segregation-Of-Duties", "slsa-provenance"} {
		rec := httptest.NewRecorder()
		newTestServer().handleReportAttestation(rec, withPrincipal(reservedRequest(t, typeName, "not-a-uuid", false), p))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid trail_id") {
			t.Errorf("%s: got %d %q, want 400 invalid trail_id (not reserved)", typeName, rec.Code, rec.Body.String())
		}
	}
}

func TestReportAttestationReservedNeedsAuthFirst(t *testing.T) {
	rec := httptest.NewRecorder()
	newTestServer().handleReportAttestation(rec, reservedRequest(t, SegregationOfDutiesAttestationType, uuid.NewString(), false))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 before the reserved-type check", rec.Code)
	}
}

func TestReservedRejectionLog(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	org := uuid.New()
	k1, k2 := uuid.New(), uuid.New()
	var lines []string
	for _, k := range []uuid.UUID{k1, k2} {
		buf.Reset()
		p := &auth.Principal{OrgID: org, Role: auth.RoleWriter, Kind: "service", KeyID: k}
		newTestServer().handleReportAttestation(httptest.NewRecorder(),
			withPrincipal(reservedRequest(t, SegregationOfDutiesAttestationType, uuid.NewString(), false), p))
		line := buf.String()
		for _, want := range []string{SegregationOfDutiesAttestationType, org.String(), "key:" + k.String()} {
			if !strings.Contains(line, want) {
				t.Errorf("log %q missing %q", line, want)
			}
		}
		for _, leak := range []string{"PAYLOAD-SENTINEL", "SIGNATURE-SENTINEL"} {
			if strings.Contains(line, leak) {
				t.Errorf("log %q leaks %s", line, leak)
			}
		}
		lines = append(lines, line)
	}
	if lines[0] == lines[1] {
		t.Errorf("two keys produced the same log line: %q", lines[0])
	}
}

func TestPrincipalLabel(t *testing.T) {
	k, u := uuid.New(), uuid.New()
	cases := []struct {
		p    *auth.Principal
		want string
	}{
		{&auth.Principal{Kind: "service", KeyID: k, Email: "x@y"}, "key:" + k.String()},
		{&auth.Principal{Kind: "session", Email: "a@b"}, "session:a@b"},
		{&auth.Principal{Kind: "session", UserID: u}, "session:" + u.String()},
		{&auth.Principal{Kind: "service"}, "static-token"},
	}
	for _, c := range cases {
		if got := principalLabel(c.p); got != c.want {
			t.Errorf("principalLabel(%+v) = %q, want %q", c.p, got, c.want)
		}
	}
}

func TestReservedConstantsMatchWriters(t *testing.T) {
	want := []string{"segregation-of-duties", "flag.changed", "servicenow-change", "branch-protection", "cra.submission", "vuln-exposure"}
	if len(reservedAttestationTypes) != len(want) {
		t.Fatalf("reserved set has %d types, want %d", len(reservedAttestationTypes), len(want))
	}
	for _, w := range want {
		if !isReservedAttestationType(w) {
			t.Errorf("%q is not reserved", w)
		}
	}
}

// An empty type_name falls back to the name in the GRC sink's control
// matching, so a reserved name with no type is reserved too.
func TestReportAttestationReservedNameWithEmptyType(t *testing.T) {
	p := &auth.Principal{OrgID: uuid.New(), Role: auth.RoleWriter, Kind: "service", KeyID: uuid.New()}
	body := `{"trail_id":"` + uuid.NewString() + `","name":"segregation-of-duties","type_name":"","payload":"{}"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/attestations", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	newTestServer().handleReportAttestation(rec, withPrincipal(req, p))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty type with reserved name: %d %s, want 403", rec.Code, rec.Body.String())
	}
}

// A session email with a line break must not split the audit line.
func TestReservedRejectionLogQuotesPrincipal(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	p := &auth.Principal{OrgID: uuid.New(), Role: auth.RoleWriter, Kind: "session", Email: "a@b\ninjected line"}
	newTestServer().handleReportAttestation(httptest.NewRecorder(),
		withPrincipal(reservedRequest(t, SegregationOfDutiesAttestationType, uuid.NewString(), false), p))
	if n := strings.Count(strings.TrimRight(buf.String(), "\n"), "\n"); n != 0 {
		t.Fatalf("log line was split (%d breaks): %q", n, buf.String())
	}
}

func TestAssessmentModelFitsColumn(t *testing.T) {
	long := strings.Repeat("é", 150)
	_, m := assessmentModel(ai.NewOllamaClient("http://x", long))
	if n := len([]rune(m)); n != 100 {
		t.Fatalf("model has %d characters, want 100", n)
	}
	if p, m := assessmentModel(ai.NewLlamaCppClient("http://x")); p != "llamacpp" || m != "unspecified" {
		t.Fatalf("llama.cpp: %q %q, want llamacpp unspecified", p, m)
	}
}
