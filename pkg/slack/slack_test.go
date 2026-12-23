package slack

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"fides/pkg/events"
)

type fakeLoader struct {
	url     string
	enabled bool
}

func (f fakeLoader) SlackWebhook(context.Context, uuid.UUID) (string, bool, error) {
	return f.url, f.enabled, nil
}

func TestSlackSinkPostsMessage(t *testing.T) {
	var got map[string]string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := NewSink(fakeLoader{url: srv.URL, enabled: true})
	sink.http = srv.Client() // trust the test TLS cert

	ev := events.Event{OrgID: uuid.New(), Type: "compliance.evaluated", Payload: []byte(`{"trail_id":"t1","compliant":false}`)}
	if err := sink.Deliver(context.Background(), ev); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if !strings.Contains(got["text"], "NON-COMPLIANT") || !strings.Contains(got["text"], "t1") {
		t.Fatalf("unexpected slack text: %q", got["text"])
	}
}

func TestSlackSinkSkips(t *testing.T) {
	var called bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()

	// disabled tenant
	d := NewSink(fakeLoader{url: srv.URL, enabled: false})
	d.http = srv.Client()
	_ = d.Deliver(context.Background(), events.Event{Type: "compliance.evaluated", Payload: []byte(`{}`)})

	// unrelated event type
	u := NewSink(fakeLoader{url: srv.URL, enabled: true})
	u.http = srv.Client()
	_ = u.Deliver(context.Background(), events.Event{Type: "other", Payload: []byte(`{}`)})

	if called {
		t.Fatalf("Slack must not be called for disabled/unrelated events")
	}
}

func TestSlackSinkSkipsPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("plain HTTP webhook reached the server")
	}))
	defer srv.Close()

	sink := NewSink(fakeLoader{url: srv.URL, enabled: true})
	ev := events.Event{Type: "compliance.evaluated", Payload: []byte(`{}`)}
	if err := sink.Deliver(t.Context(), ev); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
}

func TestFormatMessage(t *testing.T) {
	shadow := formatMessage(events.Event{Type: "snapshot.noncompliant", Payload: []byte(`{"environment_id":"e1","shadows":["a"],"drifts":[]}`)})
	if !strings.Contains(shadow, "non-compliant snapshot") || !strings.Contains(shadow, "e1") {
		t.Fatalf("shadow message wrong: %q", shadow)
	}
	if formatMessage(events.Event{Type: "irrelevant"}) != "" {
		t.Fatalf("irrelevant events must produce no message")
	}
}

func TestCRADeadlineMessage(t *testing.T) {
	ev := events.Event{Type: events.CRADeadlineOverdue, Payload: []byte(`{
		"case_id":"d90baabe-29a9-4069-84c9-2f16211b3ebd",
		"stage":"final","revision":1,"due_at":"2026-11-01T12:00:00Z","private":"restricted"
	}`)}
	text := formatMessage(ev)
	if !strings.Contains(text, "final overdue") || !strings.Contains(text, "2026-11-01T12:00:00Z") || strings.Contains(text, "restricted") {
		t.Fatalf("unexpected reminder %q", text)
	}
}

func TestCRACandidateMessage(t *testing.T) {
	payload := []byte(`{"candidate_id":"d90baabe-29a9-4069-84c9-2f16211b3ebd","vuln_id":"CVE-2026-1234",
		"exposures":[{"environment":"secretenv","service":"secretsvc"},{"environment":"secretenv","service":"other"}]}`)
	for eventType, clock := range map[string]bool{events.CRACandidateOpened: true, events.CRACandidateNewExposure: false} {
		text := formatMessage(events.Event{Type: eventType, Payload: payload})
		if !strings.Contains(text, "CVE-2026-1234") || !strings.Contains(text, "d90baabe-29a9-4069-84c9-2f16211b3ebd") ||
			!strings.Contains(text, "2 ") || strings.Contains(text, "secret") ||
			strings.Contains(text, "no CRA clock is running until an admin confirms") != clock {
			t.Errorf("%s message = %q", eventType, text)
		}
		if formatMessage(events.Event{Type: eventType, Payload: []byte(`{`)}) == "" {
			t.Errorf("%s: unreadable payload gave no message", eventType)
		}
	}
}
