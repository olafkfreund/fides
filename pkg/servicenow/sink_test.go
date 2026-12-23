package servicenow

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
	cfg     Config
	enabled bool
}

func (f fakeLoader) ServiceNowConfig(context.Context, uuid.UUID) (Config, bool, error) {
	return f.cfg, f.enabled, nil
}

func snapshotEvent(t *testing.T) events.Event {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"environment_id": "env-1",
		"snapshot_id":    "snap-1",
		"shadows":        []string{"service x running unregistered digest sha256:abc"},
		"drifts":         []string{"service y running drifted artifact"},
	})
	return events.Event{ID: uuid.New(), OrgID: uuid.New(), Type: EventType, Payload: payload}
}

func TestITOMSinkSendsEmEvents(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/global/em/jsonv2" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	sink := NewITOMSink(fakeLoader{
		cfg:     Config{InstanceURL: srv.URL, AuthType: AuthBasic, ClientID: "u", Secret: "p"},
		enabled: true,
	})
	sink.newClient = func(cfg Config) (*Client, error) {
		return testClient(cfg.InstanceURL, cfg.AuthType, srv.Client()), nil
	}

	if err := sink.Deliver(context.Background(), snapshotEvent(t)); err != nil {
		t.Fatalf("Deliver: %v", err)
	}

	recs, _ := body["records"].([]any)
	if len(recs) != 2 {
		t.Fatalf("expected 2 em_events (1 shadow + 1 drift), got %d", len(recs))
	}
	// Verify the shadow event mapped to Critical severity.
	var sawShadowCritical bool
	for _, r := range recs {
		m := r.(map[string]any)
		if m["event_class"] == "ShadowDeployment" && m["severity"] == "1" && m["message_key"] != "" {
			sawShadowCritical = true
		}
	}
	if !sawShadowCritical {
		t.Fatalf("shadow deployment should map to a Critical (1) em_event with a message_key: %+v", recs)
	}
}

func TestITOMSinkSkipsWhenDisabled(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()

	sink := NewITOMSink(fakeLoader{enabled: false})
	sink.newClient = func(cfg Config) (*Client, error) {
		return testClient(srv.URL, AuthBasic, srv.Client()), nil
	}
	if err := sink.Deliver(context.Background(), snapshotEvent(t)); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if called {
		t.Fatalf("disabled tenant must not call ServiceNow")
	}
}

func TestITOMSinkIgnoresUnrelatedEvents(t *testing.T) {
	sink := NewITOMSink(fakeLoader{enabled: true})
	if err := sink.Deliver(context.Background(), events.Event{Type: "other", Payload: []byte("{}")}); err != nil {
		t.Fatalf("unrelated event should be a no-op: %v", err)
	}
}

func TestITOMCRADeadlineUsesStableKeyAndMinimalFields(t *testing.T) {
	var record Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Records []Event `json:"records"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Records) != 1 {
			t.Errorf("expected one CRA event, got %v: %v", body.Records, err)
			http.Error(w, "invalid fixture", http.StatusBadRequest)
			return
		}
		record = body.Records[0]
	}))
	defer srv.Close()
	sink := NewITOMSink(fakeLoader{enabled: true, cfg: Config{InstanceURL: srv.URL, AuthType: AuthBasic}})
	sink.newClient = func(cfg Config) (*Client, error) {
		return testClient(cfg.InstanceURL, cfg.AuthType, srv.Client()), nil
	}
	ev := events.Event{Type: events.CRADeadlineOverdue, Payload: []byte(`{
		"case_id":"d90baabe-29a9-4069-84c9-2f16211b3ebd","stage":"final","revision":2,
		"due_at":"2026-11-01T12:00:00Z","private":"restricted"
	}`)}
	for range 2 {
		if err := sink.Deliver(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
		wantKey := messageKey(ev.Type, "d90baabe-29a9-4069-84c9-2f16211b3ebd", "final:2")
		if record.MessageKey != wantKey || record.Severity != "2" || strings.Contains(record.AdditionalInfo, "restricted") {
			t.Fatalf("unexpected CRA ITOM record: %+v", record)
		}
	}
}

type failLoader struct{ t *testing.T }

func (f failLoader) ServiceNowConfig(context.Context, uuid.UUID) (Config, bool, error) {
	f.t.Error("config loaded for an event type that is not routed to ServiceNow")
	return Config{}, false, nil
}

func TestITOMSinkExposureRouting(t *testing.T) {
	var raw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ = io.ReadAll(r.Body)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	sink := NewITOMSink(fakeLoader{
		cfg:     Config{InstanceURL: srv.URL, AuthType: AuthBasic, ClientID: "u", Secret: "p"},
		enabled: true,
	})
	sink.newClient = func(cfg Config) (*Client, error) {
		return testClient(cfg.InstanceURL, cfg.AuthType, srv.Client()), nil
	}

	id := uuid.New()
	exposure, _ := json.Marshal(events.Exposure{
		ExposureID: id, EnvironmentName: "prod", ServiceName: "api",
		VulnID: "CVE-1", PackageName: "SECRET-PKG", KEV: true,
	})
	candidate, _ := json.Marshal(events.CRACandidate{
		CandidateID: id, VulnID: "CVE-1",
		Exposures: []events.CRACandidateExposure{{ExposureID: uuid.New(), Environment: "prod", Service: "api"}},
	})
	for _, c := range []struct {
		typ     string
		payload []byte
		want    Event
	}{
		{events.ExposureKEVListed, exposure, Event{
			EventClass: "ActivelyExploitedExposure", Node: "prod", Resource: "api",
			Description: "Actively exploited: CVE-1 in prod/api. Fix now",
		}},
		{events.CRACandidateOpened, candidate, Event{
			EventClass: "CRATriageCandidate", Node: id.String(),
			Description: "CRA triage needed: CVE-1 (KEV) in production. Confirm or dismiss within 24h of awareness",
		}},
	} {
		raw = nil
		if err := sink.Deliver(context.Background(), events.Event{OrgID: uuid.New(), Type: c.typ, Payload: c.payload}); err != nil {
			t.Fatalf("%s: Deliver: %v", c.typ, err)
		}
		if strings.Contains(string(raw), "SECRET-PKG") || strings.Contains(string(raw), `\"package\"`) {
			t.Errorf("%s: package leaked: %s", c.typ, raw)
		}
		var body struct{ Records []Event }
		if err := json.Unmarshal(raw, &body); err != nil || len(body.Records) != 1 {
			t.Errorf("%s: want one record, got %q", c.typ, raw)
			continue
		}
		got := body.Records[0]
		if !strings.Contains(got.AdditionalInfo, "CVE-1") || !strings.Contains(got.AdditionalInfo, id.String()) {
			t.Errorf("%s: additional_info = %q", c.typ, got.AdditionalInfo)
		}
		c.want.Source, c.want.MetricName, c.want.Severity = "Fides-Compliance", "CVE-1", "2"
		c.want.MessageKey = messageKey(c.typ, id.String(), "CVE-1")
		c.want.AdditionalInfo = got.AdditionalInfo
		if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.typ, got, c.want)
		}
	}

	quiet := NewITOMSink(failLoader{t})
	for _, typ := range []string{events.ExposureOpened, events.ExposureClosed} {
		if err := quiet.Deliver(context.Background(), events.Event{OrgID: uuid.New(), Type: typ, Payload: exposure}); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}
