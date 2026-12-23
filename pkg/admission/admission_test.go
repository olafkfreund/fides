package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"fides/pkg/telemetry"
)

func TestExtractDigest(t *testing.T) {
	d := strings.Repeat("a", 64)
	cases := map[string]string{
		"repo@sha256:" + d:                       d,
		"reg.io/ns/img@sha256:" + d:              d,
		"repo:tag":                               "",
		"repo@sha256:short":                      "",
		"repo@sha256:" + strings.Repeat("z", 64): "", // non-hex
	}
	for in, want := range cases {
		if got := extractDigest(in); got != want {
			t.Errorf("extractDigest(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExtractImages(t *testing.T) {
	podJSON := []byte(`{"spec":{
		"initContainers":[{"name":"i","image":"init@sha256:x"}],
		"containers":[{"name":"a","image":"app:1"},{"name":"b","image":"b@sha256:y"}],
		"ephemeralContainers":[{"name":"e","image":"debug:latest"}]
	}}`)
	imgs, err := ExtractImages(podJSON)
	if err != nil {
		t.Fatalf("ExtractImages: %v", err)
	}
	if len(imgs) != 4 {
		t.Fatalf("expected 4 images, got %v", imgs)
	}
}

type fakeChecker map[string]ImageStatus

func (f fakeChecker) CheckImage(_ context.Context, _ uuid.UUID, sha string) (ImageStatus, error) {
	return f[sha], nil // unknown digest -> zero value (Registered=false)
}

func TestEvaluateEnforceDeniesShadowAndNonCompliant(t *testing.T) {
	good := strings.Repeat("a", 64)
	bad := strings.Repeat("b", 64)
	shadow := strings.Repeat("c", 64)
	checker := fakeChecker{
		good: {Registered: true, Compliant: true, Attested: true},
		bad:  {Registered: true, Compliant: false},
		// shadow is absent -> Registered:false
	}
	rv := &Reviewer{Checker: checker, Mode: ModeEnforce}

	// Compliant only -> allowed.
	if d := rv.Evaluate(context.Background(), uuid.New(), []string{"r@sha256:" + good}); !d.Allowed {
		t.Fatalf("compliant image should be allowed: %+v", d)
	}
	// Non-compliant -> denied.
	if d := rv.Evaluate(context.Background(), uuid.New(), []string{"r@sha256:" + bad}); d.Allowed {
		t.Fatalf("non-compliant image should be denied")
	}
	// Shadow -> denied with a reason mentioning shadow.
	d := rv.Evaluate(context.Background(), uuid.New(), []string{"r@sha256:" + shadow})
	if d.Allowed || !strings.Contains(d.Message, "shadow") {
		t.Fatalf("shadow image should be denied with a shadow reason: %+v", d)
	}
}

func TestEvaluateAuditAllowsButWarns(t *testing.T) {
	shadow := strings.Repeat("c", 64)
	rv := &Reviewer{Checker: fakeChecker{}, Mode: ModeAudit}
	d := rv.Evaluate(context.Background(), uuid.New(), []string{"r@sha256:" + shadow})
	if !d.Allowed {
		t.Fatalf("audit mode must allow")
	}
	if len(d.Warnings) == 0 {
		t.Fatalf("audit mode should warn about the shadow image")
	}
}

func TestEvaluateUnpinnedImageWarnsNotDenied(t *testing.T) {
	rv := &Reviewer{Checker: fakeChecker{}, Mode: ModeEnforce}
	d := rv.Evaluate(context.Background(), uuid.New(), []string{"repo:latest"})
	if !d.Allowed {
		t.Fatalf("un-pinned image should not be denied (can't verify), got %+v", d)
	}
	if len(d.Warnings) == 0 {
		t.Fatalf("un-pinned image should produce a warning")
	}
}

func TestReviewEchoesUID(t *testing.T) {
	good := strings.Repeat("a", 64)
	rv := &Reviewer{Checker: fakeChecker{good: {Registered: true, Compliant: true, Attested: true}}, Mode: ModeEnforce}
	obj, _ := json.Marshal(map[string]any{"spec": map[string]any{
		"containers": []map[string]string{{"name": "a", "image": "r@sha256:" + good}},
	}})
	resp := rv.Review(context.Background(), uuid.New(), &AdmissionRequest{UID: "uid-123", Object: obj})
	if resp.UID != "uid-123" || !resp.Allowed {
		t.Fatalf("expected allowed response echoing uid, got %+v", resp)
	}
}

func TestParseStrict(t *testing.T) {
	for in, want := range map[string]struct {
		s  Strict
		ok bool
	}{
		"": {StrictAudit, true}, "audit": {StrictAudit, true}, "enforce": {StrictEnforce, true},
		"off": {StrictOff, true}, "ENFORCE": {StrictAudit, false}, "bogus": {StrictAudit, false},
	} {
		if s, ok := ParseStrict(in); s != want.s || ok != want.ok {
			t.Errorf("ParseStrict(%q) = %q, %v; want %q, %v", in, s, ok, want.s, want.ok)
		}
	}
}

func TestEvaluateStrictMatrix(t *testing.T) {
	good := strings.Repeat("a", 64)
	empty := strings.Repeat("e", 64)
	checker := fakeChecker{
		good:  {Registered: true, Compliant: true, Attested: true},
		empty: {Registered: true, Compliant: true},
	}
	const tag = "nginx:latest"
	malformed := "r@sha256:" + good + "x" // valid prefix of a good digest
	zero := "r@sha256:" + empty
	for _, tc := range []struct {
		mode    Mode
		strict  Strict
		image   string
		allowed bool
		text    string // denial message, or joined warnings when allowed
		would   []WouldDeny
	}{
		{ModeEnforce, StrictEnforce, tag, false, "is not digest-pinned", nil},
		{ModeEnforce, StrictEnforce, malformed, false, "is not digest-pinned", nil},
		{ModeEnforce, StrictEnforce, zero, false, "has no attestations", nil},
		{ModeEnforce, StrictEnforce, "r@sha256:" + good, true, "", nil},
		{ModeEnforce, "", tag, true, wouldDenySuffix, []WouldDeny{{"unpinned", tag}}},
		{ModeEnforce, StrictAudit, malformed, true, wouldDenySuffix, []WouldDeny{{"unpinned", malformed}}},
		{ModeEnforce, StrictAudit, zero, true, wouldDenySuffix, []WouldDeny{{"no_evidence", zero}}},
		{ModeAudit, StrictEnforce, tag, true, wouldDenySuffix, []WouldDeny{{"unpinned", tag}}},
		{ModeAudit, StrictEnforce, zero, true, wouldDenySuffix, []WouldDeny{{"no_evidence", zero}}},
		{ModeEnforce, StrictOff, tag, true, "is not digest-pinned", nil},
		{ModeEnforce, StrictOff, malformed, true, "", nil}, // looked up by its prefix, as before #575
		{ModeEnforce, StrictOff, zero, true, "", nil},
	} {
		rv := &Reviewer{Checker: checker, Mode: tc.mode, Strict: tc.strict}
		d := rv.Evaluate(context.Background(), uuid.New(), []string{tc.image})
		got := strings.Join(d.Warnings, "\n")
		if !tc.allowed {
			got = d.Message
		}
		name := string(tc.mode) + "/" + string(tc.strict) + "/" + tc.image
		switch {
		case d.Allowed != tc.allowed:
			t.Errorf("%s: allowed = %v, want %v (%+v)", name, d.Allowed, tc.allowed, d)
		case tc.text == "" && got != "":
			t.Errorf("%s: unexpected text %q", name, got)
		case !strings.Contains(got, tc.text):
			t.Errorf("%s: %q does not contain %q", name, got, tc.text)
		}
		if len(d.WouldDeny) != len(tc.would) || (len(tc.would) == 1 && d.WouldDeny[0] != tc.would[0]) {
			t.Errorf("%s: WouldDeny = %v, want %v", name, d.WouldDeny, tc.would)
		}
		if tc.strict == StrictOff && strings.Contains(got, "would deny") {
			t.Errorf("%s: off must not report would-deny: %q", name, got)
		}
	}
}

type errChecker string

func (e errChecker) CheckImage(_ context.Context, _ uuid.UUID, sha string) (ImageStatus, error) {
	if sha == string(e) {
		return ImageStatus{}, errors.New("database down")
	}
	return ImageStatus{Registered: true, Compliant: true, Attested: true}, nil
}

func TestReviewWouldDenySurvivesCheckError(t *testing.T) {
	failing := strings.Repeat("f", 64)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	metric := func(check string) int {
		rec := httptest.NewRecorder()
		telemetry.Instance.PrometheusExporter(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		prefix := `fides_admission_would_deny_total{check="` + check + `"} `
		for _, l := range strings.Split(rec.Body.String(), "\n") {
			if n, ok := strings.CutPrefix(l, prefix); ok {
				v, _ := strconv.Atoi(n)
				return v
			}
		}
		return 0
	}
	checks := []string{"shadow", "noncompliant", "unpinned", "no_evidence"}
	before := map[string]int{}
	for _, c := range checks {
		before[c] = metric(c)
	}
	obj, _ := json.Marshal(map[string]any{"spec": map[string]any{"containers": []map[string]string{
		{"name": "a", "image": "nginx:latest"}, {"name": "b", "image": "r@sha256:" + failing},
	}}})
	rv := &Reviewer{Checker: errChecker(failing), Mode: ModeEnforce, Strict: StrictAudit}
	resp := rv.Review(context.Background(), uuid.New(), &AdmissionRequest{UID: "u", Namespace: "team-a", Object: obj})
	if resp.Allowed || resp.Status == nil || !strings.Contains(resp.Status.Message, "compliance check failed") {
		t.Fatalf("expected a check-error denial, got %+v", resp)
	}
	if w := strings.Join(resp.Warnings, "\n"); !strings.Contains(w, `image "nginx:latest" is not digest-pinned`) || !strings.Contains(w, wouldDenySuffix) {
		t.Errorf("the earlier image's warning was dropped: %v", resp.Warnings)
	}
	const want = `admission: would-deny check=unpinned namespace="team-a" image="nginx:latest"`
	if strings.Count(buf.String(), "admission: would-deny") != 1 || !strings.Contains(buf.String(), want) {
		t.Errorf("want exactly %s, got: %s", want, buf.String())
	}
	for _, c := range checks {
		want := 0
		if c == "unpinned" {
			want = 1
		}
		if d := metric(c) - before[c]; d != want {
			t.Errorf("%s counter rose by %d, want %d", c, d, want)
		}
	}
}
