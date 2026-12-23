package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"fides/pkg/admission"
)

var wouldDenyChecks = []string{"shadow", "noncompliant", "unpinned", "no_evidence"}

// wouldDenyCounts reads fides_admission_would_deny_total per check from /metrics (0 when absent).
func wouldDenyCounts(t *testing.T, h http.Handler) map[string]int {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics: HTTP %d", rec.Code)
	}
	counts := make(map[string]int)
	for _, check := range wouldDenyChecks {
		m := regexp.MustCompile(`(?m)^fides_admission_would_deny_total\{check="` + check + `"\} (\d+)$`).FindStringSubmatch(rec.Body.String())
		if m != nil {
			counts[check], _ = strconv.Atoi(m[1])
		}
	}
	return counts
}

// TestIntegrationAdmissionPositiveEvidence covers #575: a registered image
// needs at least one attestation and an exactly digest-pinned reference once
// FIDES_ADMISSION_STRICT=enforce, and every would-deny is logged and counted.
func TestIntegrationAdmissionPositiveEvidence(t *testing.T) {
	f := newRouteAuthFixture(t)
	org, flow := f.own["org"], f.own["flow"]

	trail := func(attestations ...bool) string {
		id := uuid.NewString()
		mustExec(t, f.pool, `INSERT INTO trails (id, flow_id, name) VALUES ($1, $2, $3)`, id, flow, "evidence "+id)
		for _, ok := range attestations {
			mustExec(t, f.pool, `INSERT INTO attestations (trail_id, name, type_name, payload, is_compliant)
				VALUES ($1, 'evidence', 'fixture', '{}', $2)`, id, ok)
		}
		return id
	}
	artifact := func(trailID any) string {
		sha := randSHA256()
		mustExec(t, f.pool, `INSERT INTO artifacts (sha256, org_id, trail_id, name, type)
			VALUES ($1, $2, $3, 'fixture', 'docker')`, sha, org, trailID)
		return "images.example.invalid/x@sha256:" + sha
	}
	empty := artifact(trail())
	noTrail := artifact(nil)
	pass := artifact(trail(true))
	fail := artifact(trail(true, false))
	malformed := pass + "x"
	malformedFail := fail + "x" // the prefix names a non-compliant image: the old check must still run
	shadow := "images.example.invalid/x@sha256:" + randSHA256()
	const unpinned = "nginx:latest"

	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	t.Setenv("FIDES_ADMISSION_TOKEN", "") // the legacy route 404s once a token is set
	t.Setenv("FIDES_ADMISSION_ORG_ID", org)

	review := func(t *testing.T, images ...string) *admission.AdmissionResponse {
		t.Helper()
		var containers []string
		for i, img := range images {
			containers = append(containers, fmt.Sprintf(`{"name":"c%d","image":%q}`, i, img))
		}
		body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"evidence","namespace":"team-a",` +
			`"object":{"spec":{"containers":[` + strings.Join(containers, ",") + `]}}}}`
		before := f.snapshot(t)
		rec := serveMutation(t, f.handler, "POST /api/v1/admission/validate", body, nil, 200, "")
		var out admission.AdmissionReview
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Response == nil {
			t.Fatalf("invalid admission response: %s", rec.Body)
		}
		if changed := changedRouteTables(before, f.snapshot(t)); len(changed) > 0 {
			t.Errorf("admission review wrote to %v", changed)
		}
		return out.Response
	}
	line := func(check, image string) string {
		return fmt.Sprintf(`admission: would-deny check=%s namespace="team-a" image=%q`, check, image)
	}

	type expect struct {
		name    string
		images  []string
		allowed bool
		text    string         // in the denial, or in the warnings when allowed ("" = no warnings)
		noWould bool           // no warning may mention "would deny"
		deltas  map[string]int // also the expected would-deny log lines, one per check
		lines   []string
	}
	run := func(mode, strict string, cases []expect) {
		t.Run(mode+"/"+strict, func(t *testing.T) {
			t.Setenv("FIDES_ADMISSION_MODE", mode)
			t.Setenv("FIDES_ADMISSION_STRICT", strict)
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					logs.Reset()
					before := wouldDenyCounts(t, f.handler)
					resp := review(t, c.images...)
					after := wouldDenyCounts(t, f.handler)
					if resp.Allowed != c.allowed {
						t.Fatalf("allowed = %v, want %v: %+v", resp.Allowed, c.allowed, resp)
					}
					warnings := strings.Join(resp.Warnings, "\n")
					switch {
					case !c.allowed && (resp.Status == nil || !strings.Contains(resp.Status.Message, c.text)):
						t.Errorf("denial %+v does not contain %q", resp.Status, c.text)
					case c.allowed && c.text == "" && warnings != "":
						t.Errorf("unexpected warnings: %s", warnings)
					case c.allowed && !strings.Contains(warnings, c.text):
						t.Errorf("warnings %q do not contain %q", warnings, c.text)
					}
					if c.noWould && strings.Contains(warnings, "would deny") {
						t.Errorf("unexpected would-deny warning: %s", warnings)
					}
					for _, check := range wouldDenyChecks {
						if d := after[check] - before[check]; d != c.deltas[check] {
							t.Errorf("%s counter rose by %d, want %d", check, d, c.deltas[check])
						}
					}
					if got := strings.Count(logs.String(), "admission: would-deny"); got != len(c.lines) {
						t.Errorf("%d would-deny log lines, want %d: %s", got, len(c.lines), logs.String())
					}
					for _, l := range c.lines {
						if strings.Count(logs.String(), l+"\n") != 1 {
							t.Errorf("missing log record %s in: %s", l, logs.String())
						}
					}
				})
			}
		})
	}

	run("enforce", "enforce", []expect{
		{name: "empty", images: []string{empty}, text: "has no attestations in Fides"},
		{name: "no-trail", images: []string{noTrail}, text: "has no attestations in Fides"},
		{name: "malformed", images: []string{malformed}, text: "is not digest-pinned"},
		{name: "pass", images: []string{pass}, allowed: true},
		{name: "fail", images: []string{fail}, text: "fails Fides compliance"},
	})
	run("enforce", "", []expect{
		{name: "empty", images: []string{empty}, allowed: true, text: wouldDenySuffix,
			deltas: map[string]int{"no_evidence": 1}, lines: []string{line("no_evidence", empty)}},
		{name: "no-trail", images: []string{noTrail}, allowed: true, text: wouldDenySuffix,
			deltas: map[string]int{"no_evidence": 1}, lines: []string{line("no_evidence", noTrail)}},
		{name: "malformed", images: []string{malformed}, allowed: true, text: wouldDenySuffix,
			deltas: map[string]int{"unpinned": 1}, lines: []string{line("unpinned", malformed)}},
		{name: "pass", images: []string{pass}, allowed: true},
		{name: "malformed-fail", images: []string{malformedFail}, text: "fails Fides compliance",
			deltas: map[string]int{"unpinned": 1}, lines: []string{line("unpinned", malformedFail)}},
	})
	run("enforce", "off", []expect{
		{name: "malformed", images: []string{malformed}, allowed: true, noWould: true},
		{name: "malformed-fail", images: []string{malformedFail}, text: "fails Fides compliance", noWould: true},
		{name: "empty", images: []string{empty}, allowed: true, noWould: true},
	})
	run("audit", "", []expect{
		{name: "four-images", images: []string{shadow, fail, empty, unpinned}, allowed: true, text: wouldDenySuffix,
			deltas: map[string]int{"shadow": 1, "noncompliant": 1, "no_evidence": 1, "unpinned": 1},
			lines:  []string{line("shadow", shadow), line("noncompliant", fail), line("no_evidence", empty), line("unpinned", unpinned)}},
	})
}
