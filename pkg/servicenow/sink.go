package servicenow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"fides/pkg/events"
)

// EventType is the integration event the ITOM sink reacts to.
const EventType = "snapshot.noncompliant"

// Loader resolves a tenant's ServiceNow connection (with the credential already
// fetched from the secrets provider) and whether the integration is enabled.
type Loader interface {
	ServiceNowConfig(ctx context.Context, orgID uuid.UUID) (cfg Config, enabled bool, err error)
}

// ITOMSink forwards Fides shadow/drift findings to ServiceNow Event Management
// (em_event). It is an events.Sink consumed by the dispatcher.
type ITOMSink struct {
	loader    Loader
	newClient func(Config) (*Client, error) // overridable in tests
}

// NewITOMSink builds the ITOM sink.
func NewITOMSink(loader Loader) *ITOMSink {
	return &ITOMSink{loader: loader, newClient: New}
}

func (s *ITOMSink) Name() string { return "servicenow-itom" }

type snapshotPayload struct {
	EnvironmentID string   `json:"environment_id"`
	SnapshotID    string   `json:"snapshot_id"`
	Shadows       []string `json:"shadows"`
	Drifts        []string `json:"drifts"`
}

// Deliver emits one em_event per shadow/drift finding for the event's tenant.
func (s *ITOMSink) Deliver(ctx context.Context, ev events.Event) error {
	cra := ev.Type == events.CRADeadlineDueSoon || ev.Type == events.CRADeadlineOverdue
	exposure := ev.Type == events.ExposureKEVListed || ev.Type == events.CRACandidateOpened
	if ev.Type != EventType && !cra && !exposure {
		return nil
	}
	cfg, enabled, err := s.loader.ServiceNowConfig(ctx, ev.OrgID)
	if err != nil {
		return err
	}
	if !enabled {
		return nil // ServiceNow not configured for this tenant
	}

	if cra {
		return s.sendCRADeadline(ctx, cfg, ev)
	}
	if exposure {
		return s.sendExposure(ctx, cfg, ev)
	}

	var p snapshotPayload
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		return err
	}

	node := p.EnvironmentID
	addInfo := fmt.Sprintf(`{"environment_id":%q,"snapshot_id":%q}`, p.EnvironmentID, p.SnapshotID)

	var em []Event
	for _, sh := range p.Shadows {
		em = append(em, Event{
			Source: "Fides-Compliance", EventClass: "ShadowDeployment", Node: node,
			MetricName: "UnregisteredImage", Severity: "1", // Critical
			Description: "CRITICAL: " + sh, AdditionalInfo: addInfo,
			MessageKey: messageKey("ShadowDeployment", p.EnvironmentID, sh),
		})
	}
	for _, dr := range p.Drifts {
		em = append(em, Event{
			Source: "Fides-Compliance", EventClass: "RuntimeDrift", Node: node,
			MetricName: "ComplianceDrift", Severity: "3", // Minor
			Description: dr, AdditionalInfo: addInfo,
			MessageKey: messageKey("RuntimeDrift", p.EnvironmentID, dr),
		})
	}
	if len(em) == 0 {
		return nil
	}

	client, err := s.newClient(cfg)
	if err != nil {
		return err
	}
	return client.SendEvents(ctx, em...)
}

func (s *ITOMSink) sendCRADeadline(ctx context.Context, cfg Config, ev events.Event) error {
	var deadline events.CRADeadline
	if err := json.Unmarshal(ev.Payload, &deadline); err != nil {
		return err
	}
	info, err := json.Marshal(deadline)
	if err != nil {
		return err
	}
	client, err := s.newClient(cfg)
	if err != nil {
		return err
	}
	status, severity := "due soon", "4"
	if ev.Type == events.CRADeadlineOverdue {
		status, severity = "overdue", "2"
	}
	return client.SendEvents(ctx, Event{
		Source: "Fides-Compliance", EventClass: "CRAReportingDeadline", Node: deadline.CaseID.String(),
		MetricName: deadline.Stage, Severity: severity, AdditionalInfo: string(info),
		Description: fmt.Sprintf("CRA %s %s (deadline %s)", deadline.Stage, status, deadline.DueAt.UTC().Format(time.RFC3339)),
		MessageKey:  messageKey(ev.Type, deadline.CaseID.String(), fmt.Sprintf("%s:%d", deadline.Stage, deadline.Revision)),
	})
}

// sendExposure raises an alert for an actively exploited exposure or a CRA triage
// candidate. The package name is deliberately never sent to ServiceNow.
func (s *ITOMSink) sendExposure(ctx context.Context, cfg Config, ev events.Event) error {
	em := Event{Source: "Fides-Compliance", Severity: "2"}
	var id uuid.UUID
	var info any
	if ev.Type == events.ExposureKEVListed {
		var x events.Exposure
		if err := json.Unmarshal(ev.Payload, &x); err != nil {
			return err
		}
		id = x.ExposureID
		em.EventClass, em.Node, em.Resource, em.MetricName = "ActivelyExploitedExposure", x.EnvironmentName, x.ServiceName, x.VulnID
		em.Description = fmt.Sprintf("Actively exploited: %s in %s/%s. Fix now", x.VulnID, x.EnvironmentName, x.ServiceName)
		// An allowlist, so a field added to the payload is not sent by default.
		info = map[string]any{
			"exposure_id": x.ExposureID, "environment_id": x.EnvironmentID, "environment": x.EnvironmentName,
			"tier": x.Tier, "service": x.ServiceName, "vuln_id": x.VulnID, "artifact_sha256": x.ArtifactSHA256,
			"kev": x.KEV, "at": x.At, "opened_at": x.OpenedAt,
		}
	} else {
		var c events.CRACandidate
		if err := json.Unmarshal(ev.Payload, &c); err != nil {
			return err
		}
		id, info = c.CandidateID, c
		em.EventClass, em.Node, em.MetricName = "CRATriageCandidate", c.CandidateID.String(), c.VulnID
		em.Description = fmt.Sprintf("CRA triage needed: %s (KEV) in production. Confirm or dismiss within 24h of awareness", c.VulnID)
	}
	raw, err := json.Marshal(info)
	if err != nil {
		return err
	}
	em.AdditionalInfo = string(raw)
	em.MessageKey = messageKey(ev.Type, id.String(), em.MetricName)
	client, err := s.newClient(cfg)
	if err != nil {
		return err
	}
	return client.SendEvents(ctx, em)
}

// messageKey is a stable de-dup key so repeated snapshots update the same alert
// instead of creating new ones.
func messageKey(class, env, desc string) string {
	sum := sha256.Sum256([]byte(class + "|" + env + "|" + desc))
	return "fides-" + hex.EncodeToString(sum[:])[:16]
}
