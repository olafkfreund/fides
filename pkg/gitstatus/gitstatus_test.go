package gitstatus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"fides/pkg/events"
)

func TestParseRepo(t *testing.T) {
	cases := []struct {
		in   string
		host string
		path string
	}{
		{"https://github.com/acme/widgets.git", "github.com", "acme/widgets"},
		{"https://github.com/acme/widgets", "github.com", "acme/widgets"},
		{"git@github.com:acme/widgets.git", "github.com", "acme/widgets"},
		{"https://gitlab.com/group/sub/project.git", "gitlab.com", "group/sub/project"},
		{"git@gitlab.example.com:group/sub/project.git", "gitlab.example.com", "group/sub/project"},
		{"ssh://git@gitlab.com/group/project.git", "gitlab.com", "group/project"},
	}
	for _, c := range cases {
		r, err := ParseRepo(c.in)
		if err != nil {
			t.Errorf("ParseRepo(%q): %v", c.in, err)
			continue
		}
		if r.Host != c.host || r.Path != c.path {
			t.Errorf("ParseRepo(%q) = {%s %s}, want {%s %s}", c.in, r.Host, r.Path, c.host, c.path)
		}
	}
	// Malformed scp-style remotes are errors, not panics (stored trail input, #574).
	for _, bad := range []string{"user:pw@host-without-colon", "a:b@", "x:@y"} {
		if _, err := ParseRepo(bad); err == nil {
			t.Errorf("ParseRepo(%q) should fail", bad)
		}
	}
	if _, err := ParseRepo(""); err == nil {
		t.Errorf("empty url should error")
	}
}

func TestOwnerRepo(t *testing.T) {
	r := Repo{Host: "github.com", Path: "acme/widgets"}
	or, err := r.OwnerRepo()
	if err != nil || or != "acme/widgets" {
		t.Fatalf("OwnerRepo = %q, %v", or, err)
	}
}

func TestPostGitHubStatus(t *testing.T) {
	var gotPath, gotAuth, gotState, gotContext string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		var body map[string]string
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		gotState = body["state"]
		gotContext = body["context"]
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	err := PostStatus(context.Background(), srv.Client(), ProviderGitHub, srv.URL, "tok",
		Repo{Host: "github.com", Path: "acme/widgets"}, "abc123",
		Verdict{Compliant: false, Context: "fides/compliance"})
	if err != nil {
		t.Fatalf("PostStatus: %v", err)
	}
	if gotPath != "/repos/acme/widgets/statuses/abc123" {
		t.Fatalf("path = %s", gotPath)
	}
	if gotAuth != "Bearer tok" {
		t.Fatalf("auth = %s", gotAuth)
	}
	if gotState != "failure" {
		t.Fatalf("non-compliant should map to github 'failure', got %s", gotState)
	}
	if gotContext != "fides/compliance" {
		t.Fatalf("context = %s", gotContext)
	}
}

func TestPostGitLabStatus(t *testing.T) {
	var gotPath, gotToken, gotState string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		gotToken = r.Header.Get("PRIVATE-TOKEN")
		var body map[string]string
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		gotState = body["state"]
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := PostStatus(context.Background(), srv.Client(), ProviderGitLab, srv.URL, "glpat",
		Repo{Host: "gitlab.com", Path: "group/sub/project"}, "def456",
		Verdict{Compliant: true, Context: "fides/compliance"})
	if err != nil {
		t.Fatalf("PostStatus: %v", err)
	}
	// GitLab project path must be URL-encoded.
	if gotPath != "/projects/group%2Fsub%2Fproject/statuses/def456" {
		t.Fatalf("path = %s", gotPath)
	}
	if gotToken != "glpat" {
		t.Fatalf("token header = %s", gotToken)
	}
	if gotState != "success" {
		t.Fatalf("compliant should map to gitlab 'success', got %s", gotState)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestPostStatusAdditionalProviders(t *testing.T) {
	const apiBase = "https://scm.example.test/enterprise/"
	for _, tc := range []struct {
		provider, requestURI, state string
	}{
		{ProviderBitbucket, "/enterprise/repositories/team/widget/commit/abc123/statuses/build", "SUCCESSFUL"},
		{ProviderAzureDevOps, "/enterprise/team/_apis/git/repositories/widget/commits/abc123/statuses?api-version=7.1", "succeeded"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || r.URL.Scheme != "https" || r.URL.Host != "scm.example.test" || r.URL.RequestURI() != tc.requestURI {
					t.Errorf("request = %s %s, want POST %s", r.Method, r.URL, tc.requestURI)
				}
				if tc.provider == ProviderBitbucket {
					if r.Header.Get("Authorization") != "Bearer fake-token" {
						t.Error("missing Bitbucket bearer token")
					}
				} else if user, pat, ok := r.BasicAuth(); !ok || user != "" || pat != "fake-token" {
					t.Error("expected Azure DevOps PAT as Basic authentication with an empty username")
				}
				defer r.Body.Close()
				var body struct{ State string }
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					return nil, fmt.Errorf("decode status request: %w", err)
				}
				if body.State != tc.state {
					t.Errorf("state = %q, want %q", body.State, tc.state)
				}
				return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(""))}, nil
			})}
			err := PostStatus(t.Context(), client, tc.provider, apiBase, "fake-token", Repo{Path: "team/widget"}, "abc123", Verdict{Compliant: true})
			if err != nil {
				t.Fatalf("PostStatus: %v", err)
			}
		})
	}
}

// fakeLoader drives the sink without a DB.
type fakeLoader struct {
	providers []ProviderConfig
	trail     TrailGit
}

func (f fakeLoader) Providers(context.Context, uuid.UUID) ([]ProviderConfig, error) {
	return f.providers, nil
}
func (f fakeLoader) TrailGit(context.Context, uuid.UUID, uuid.UUID) (TrailGit, error) {
	return f.trail, nil
}

func TestSinkPostsStatusForMatchingHost(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	loader := fakeLoader{
		providers: []ProviderConfig{{Provider: ProviderGitHub, Host: "github.com", APIBase: srv.URL, Token: "t"}},
		trail:     TrailGit{Repository: "https://github.com/acme/widgets.git", Commit: "abc"},
	}
	sink := NewSink(loader, "https://fides.example.com")

	trailID := uuid.New()
	payload, _ := json.Marshal(map[string]any{"trail_id": trailID.String(), "compliant": false})
	ev := events.Event{ID: uuid.New(), OrgID: uuid.New(), Type: EventType, Payload: payload}

	if err := sink.Deliver(context.Background(), ev); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if !hit {
		t.Fatalf("expected the sink to POST a commit status")
	}
}

func TestSinkIgnoresUnrelatedEventsAndHosts(t *testing.T) {
	loader := fakeLoader{
		providers: []ProviderConfig{{Provider: ProviderGitHub, Host: "github.com", APIBase: "http://unused", Token: "t"}},
		trail:     TrailGit{Repository: "https://bitbucket.org/x/y.git", Commit: "abc"},
	}
	sink := NewSink(loader, "https://fides.example.com")

	// Wrong event type -> no-op.
	if err := sink.Deliver(context.Background(), events.Event{Type: "other", Payload: []byte("{}")}); err != nil {
		t.Fatalf("unrelated event should be a no-op: %v", err)
	}
	// Matching event but unconfigured host -> no-op (no panic, no error).
	payload, _ := json.Marshal(map[string]any{"trail_id": uuid.New().String(), "compliant": true})
	if err := sink.Deliver(context.Background(), events.Event{OrgID: uuid.New(), Type: EventType, Payload: payload}); err != nil {
		t.Fatalf("unconfigured host should be a no-op: %v", err)
	}
}

// postedStatus is one commit-status request seen by a fake provider.
type postedStatus struct{ context, state, description string }

// recordingProvider is a GitHub or GitLab fake that records every status post.
func recordingProvider(t *testing.T, provider string) (*httptest.Server, *[]postedStatus) {
	t.Helper()
	var got []postedStatus
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		ctxKey := "context"
		if provider == ProviderGitLab {
			ctxKey = "name"
		}
		got = append(got, postedStatus{body[ctxKey], body["state"], body["description"]})
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func gateSink(srv *httptest.Server, provider string, gate GatePublisher) *Sink {
	host, repo := "github.com", "https://github.com/acme/widgets.git"
	if provider == ProviderGitLab {
		host, repo = "gitlab.com", "https://gitlab.com/acme/widgets.git"
	}
	s := NewSink(fakeLoader{
		providers: []ProviderConfig{{Provider: provider, Host: host, APIBase: srv.URL, Token: "t"}},
		trail:     TrailGit{Repository: repo, Commit: "abc"},
	}, "https://fides.example.com")
	s.Gate = gate
	return s
}

func fixedGate(g GateResult, called *int) GatePublisher {
	return func(_ context.Context, _, _ uuid.UUID, _ string, publish func(GateResult) error) error {
		if called != nil {
			*called++
		}
		return publish(g)
	}
}

func trailEvent(eventType string, extra map[string]any) events.Event {
	p := map[string]any{"trail_id": uuid.New().String()}
	for k, v := range extra {
		p[k] = v
	}
	payload, _ := json.Marshal(p)
	return events.Event{ID: uuid.New(), OrgID: uuid.New(), Type: eventType, Payload: payload}
}

func TestSinkGateStatus(t *testing.T) {
	for _, tc := range []struct{ provider, fail string }{
		{ProviderGitHub, "failure"},
		{ProviderGitLab, "failed"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			srv, got := recordingProvider(t, tc.provider)
			held := gateSink(srv, tc.provider, fixedGate(GateResult{Trails: 1, Held: 1, Failed: 1, NoApproval: 1}, nil))
			if err := held.Deliver(context.Background(), trailEvent(TrailChangedEventType, nil)); err != nil {
				t.Fatalf("Deliver: %v", err)
			}
			ok := gateSink(srv, tc.provider, fixedGate(GateResult{Approved: true, Trails: 1}, nil))
			if err := ok.Deliver(context.Background(), trailEvent(TrailChangedEventType, nil)); err != nil {
				t.Fatalf("Deliver: %v", err)
			}
			want := []postedStatus{
				{"fides/gate", tc.fail, "Fides gate on hold: 1 failed control(s), 1 trail(s) without human approval"},
				{"fides/gate", "success", "Fides: change gate approved"},
			}
			if fmt.Sprint(*got) != fmt.Sprint(want) {
				t.Fatalf("posted %v, want %v", *got, want)
			}
		})
	}
}

func TestSinkComplianceUnchanged(t *testing.T) {
	srv, got := recordingProvider(t, ProviderGitHub)
	calls := 0
	s := gateSink(srv, ProviderGitHub, fixedGate(GateResult{Approved: true, Trails: 1}, &calls))
	if err := s.Deliver(context.Background(), trailEvent(EventType, map[string]any{"compliant": false})); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	want := []postedStatus{{"fides/compliance", "failure", "Fides: compliance gate failed"}}
	if fmt.Sprint(*got) != fmt.Sprint(want) || calls != 0 {
		t.Fatalf("posted %v (gate calls %d), want %v and no gate call", *got, calls, want)
	}
}

func TestSinkWithoutGate(t *testing.T) {
	srv, got := recordingProvider(t, ProviderGitHub)
	s := gateSink(srv, ProviderGitHub, nil)
	if err := s.Deliver(context.Background(), trailEvent(TrailChangedEventType, nil)); err != nil {
		t.Fatalf("Deliver trail.changed: %v", err)
	}
	if len(*got) != 0 {
		t.Fatalf("nil Gate posted %v", *got)
	}
	if err := s.Deliver(context.Background(), trailEvent(EventType, map[string]any{"compliant": true})); err != nil {
		t.Fatalf("Deliver compliance.evaluated: %v", err)
	}
	if len(*got) != 1 || (*got)[0].context != "fides/compliance" {
		t.Fatalf("posted %v, want one fides/compliance", *got)
	}
}

func TestSinkGateErrorFails(t *testing.T) {
	srv, got := recordingProvider(t, ProviderGitHub)
	boom := fmt.Errorf("gate unavailable")
	s := gateSink(srv, ProviderGitHub, func(context.Context, uuid.UUID, uuid.UUID, string, func(GateResult) error) error { return boom })
	if err := s.Deliver(context.Background(), trailEvent(TrailChangedEventType, nil)); !errors.Is(err, boom) {
		t.Fatalf("Deliver = %v, want %v", err, boom)
	}
	if len(*got) != 0 {
		t.Fatalf("posted %v on a gate error", *got)
	}
}

func TestGateDescription(t *testing.T) {
	for _, tc := range []struct {
		g    GateResult
		want string
	}{
		{GateResult{Approved: true, Trails: 1}, "Fides: change gate approved"},
		{GateResult{Trails: 1, Held: 1, Failed: 2}, "Fides gate on hold: 2 failed control(s)"},
		{GateResult{Trails: 1, Held: 1, Missing: 3}, "Fides gate on hold: 3 control(s) missing evidence"},
		{GateResult{Trails: 1, Held: 1, NoApproval: 1}, "Fides gate on hold: 1 trail(s) without human approval"},
		{GateResult{Trails: 3, Held: 2, Failed: 1, Missing: 2, NoApproval: 2},
			"Fides gate on hold (2 of 3 trails): 1 failed control(s), 2 control(s) missing evidence, 2 trail(s) without human approval"},
	} {
		if got := gateDescription(tc.g); got != tc.want {
			t.Errorf("gateDescription(%+v) = %q, want %q", tc.g, got, tc.want)
		}
	}
	big := gateDescription(GateResult{Trails: 999999, Held: 999999, Failed: 999999999, Missing: 999999999, NoApproval: 999999})
	if len(big) > 140 {
		t.Fatalf("description is %d characters, over GitHub's 140: %q", len(big), big)
	}
}

func TestStatusKey(t *testing.T) {
	for _, tc := range []struct{ provider, remote, want string }{
		{ProviderGitHub, "https://GitHub.com/Acme/App.git", "github.com/acme/app"},
		{ProviderGitHub, "https://github.com/acme/app/extra.git", "github.com/acme/app"}, // client posts to owner/repo
		{ProviderAzureDevOps, "https://dev.azure.com/org/proj/_git/repo", "dev.azure.com/org/proj"},
		{ProviderGitLab, "https://gitlab.com/group/sub/project.git", "gitlab.com/group/sub/project"},
	} {
		r, err := ParseRepo(tc.remote)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := r.StatusKey(tc.provider); err != nil || got != tc.want {
			t.Errorf("StatusKey(%s, %s) = %q, %v; want %q", tc.provider, tc.remote, got, err, tc.want)
		}
	}
	r, _ := ParseRepo("https://github.com/solo")
	if _, err := r.StatusKey(ProviderGitHub); err == nil {
		t.Error("a one-segment GitHub path has no status key")
	}
}

func TestSinkGateMixedCaseHost(t *testing.T) {
	srv, got := recordingProvider(t, ProviderGitHub)
	var gotProvider string
	s := NewSink(fakeLoader{
		providers: []ProviderConfig{{Provider: ProviderGitHub, Host: "github.com", APIBase: srv.URL, Token: "t"}},
		trail:     TrailGit{Repository: "https://GitHub.COM/acme/widgets.git", Commit: "abc"},
	}, "https://fides.example.com")
	s.Gate = func(_ context.Context, _, _ uuid.UUID, provider string, publish func(GateResult) error) error {
		gotProvider = provider
		return publish(GateResult{Trails: 1, Held: 1, Failed: 1})
	}
	if err := s.Deliver(context.Background(), trailEvent(TrailChangedEventType, nil)); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(*got) != 1 || (*got)[0].context != "fides/gate" || gotProvider != ProviderGitHub {
		t.Fatalf("mixed-case host: posted %v, provider %q; want one fides/gate via github", *got, gotProvider)
	}
}
