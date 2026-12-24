// Package slack delivers Fides compliance events to a tenant's Slack channel via
// an incoming webhook.
package slack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"fides/pkg/events"
)

// Loader resolves a tenant's Slack incoming-webhook URL (the URL is a secret,
// fetched via the secrets provider) and whether notifications are enabled.
type Loader interface {
	SlackWebhook(ctx context.Context, orgID uuid.UUID) (url string, enabled bool, err error)
}

// Sink posts Fides events to Slack.
type Sink struct {
	loader Loader
	http   *http.Client
}

func NewSink(loader Loader) *Sink {
	return &Sink{loader: loader, http: &http.Client{Timeout: 10 * time.Second}}
}

func (s *Sink) Name() string { return "slack" }

// Deliver formats relevant events as a Slack message and posts them.
func (s *Sink) Deliver(ctx context.Context, ev events.Event) error {
	text := formatMessage(ev)
	if text == "" {
		return nil // event type we don't notify on
	}
	url, enabled, err := s.loader.SlackWebhook(ctx, ev.OrgID)
	if err != nil {
		return err
	}
	if !enabled || !strings.HasPrefix(url, "https://") {
		return nil
	}
	body, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drained so the connection can be reused; a failure here says nothing.
	//nolint:errcheck // deliberate drain
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack: webhook returned %d", resp.StatusCode)
	}
	return nil
}

// mrkdwn neutralises text from snapshot reporters: no <!channel>, links or extra lines.
var mrkdwn = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r\n", " ", "\n", " ", "\r", " ")

func formatMessage(ev events.Event) string {
	switch ev.Type {
	case events.CRADeadlineDueSoon, events.CRADeadlineOverdue:
		var deadline events.CRADeadline
		if err := json.Unmarshal(ev.Payload, &deadline); err != nil {
			return "*Fides: CRA deadline* (details unreadable)"
		}
		status := "due soon"
		if ev.Type == events.CRADeadlineOverdue {
			status = "overdue"
		}
		return fmt.Sprintf("*Fides: CRA %s %s* for case `%s` (deadline %s).",
			deadline.Stage, status, deadline.CaseID, deadline.DueAt.UTC().Format(time.RFC3339))
	case events.ExposureOpened, events.ExposureKEVListed, events.ExposureClosed:
		// The package name is deliberately never sent to Slack.
		var x events.Exposure
		if err := json.Unmarshal(ev.Payload, &x); err != nil {
			return "*Fides: exposure* (details unreadable)"
		}
		vuln := mrkdwn.Replace(x.VulnID)
		where := mrkdwn.Replace(x.EnvironmentName) + "/" + mrkdwn.Replace(x.ServiceName)
		switch ev.Type {
		case events.ExposureKEVListed:
			return fmt.Sprintf(":rotating_light: Actively exploited: %s in %s. Fix now", vuln, where)
		case events.ExposureClosed:
			return fmt.Sprintf(":white_check_mark: %s no longer running in %s", vuln, where)
		}
		return fmt.Sprintf(":warning: %s now running in %s", vuln, where)
	case events.CRACandidateOpened, events.CRACandidateNewExposure:
		var c events.CRACandidate
		if err := json.Unmarshal(ev.Payload, &c); err != nil {
			return "*Fides: CRA triage candidate* (details unreadable)"
		}
		vuln, id := mrkdwn.Replace(c.VulnID), mrkdwn.Replace(c.CandidateID.String())
		if ev.Type == events.CRACandidateNewExposure {
			return fmt.Sprintf("*Fides: %d new production exposure(s)* for the already decided CRA candidate `%s` (%s).",
				len(c.Exposures), id, vuln)
		}
		return fmt.Sprintf("*Fides: CRA triage candidate %s* (`%s`): %d production exposure(s); no CRA clock is running until an admin confirms.",
			vuln, id, len(c.Exposures))
	case "snapshot.noncompliant":
		var p struct {
			EnvironmentID string   `json:"environment_id"`
			Shadows       []string `json:"shadows"`
			Drifts        []string `json:"drifts"`
		}
		// A zero-filled alert would read as "0 shadows, 0 drifts", which is the
		// opposite of what this event means.
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return ":rotating_light: *Fides:* non-compliant snapshot (details unreadable)"
		}
		return fmt.Sprintf(":rotating_light: *Fides: non-compliant snapshot* in environment `%s` — %d shadow(s), %d drift(s).",
			p.EnvironmentID, len(p.Shadows), len(p.Drifts))
	case "compliance.evaluated":
		var p struct {
			TrailID   string `json:"trail_id"`
			Compliant bool   `json:"compliant"`
		}
		// A zero-filled alert would read as "0 shadows, 0 drifts", which is the
		// opposite of what this event means.
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return ":rotating_light: *Fides:* non-compliant snapshot (details unreadable)"
		}
		icon := ":white_check_mark:"
		state := "compliant"
		if !p.Compliant {
			icon, state = ":x:", "NON-COMPLIANT"
		}
		return fmt.Sprintf("%s *Fides: trail %s is %s*", icon, p.TrailID, state)
	default:
		return ""
	}
}
