package gitstatus

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"fides/pkg/events"
)

// EventType triggers the fides/compliance status (one attestation's result).
const EventType = "compliance.evaluated"

// TrailChangedEventType triggers the fides/gate status. It is enqueued with
// every attestation and approval, so the gate rides its own deliveries and
// retries, apart from fides/compliance.
const TrailChangedEventType = "trail.changed"

// ProviderConfig is a tenant's SCM provider connection (secret already resolved).
type ProviderConfig struct {
	Provider string // github / gitlab
	Host     string // git host to match against the trail's remote, e.g. github.com
	APIBase  string // API root, e.g. https://api.github.com or https://gitlab.com/api/v4
	Token    string
}

// TrailGit is the git coordinate of a trail.
type TrailGit struct {
	Repository string
	Commit     string
}

// Loader resolves per-tenant provider configs and a trail's git coordinates.
type Loader interface {
	Providers(ctx context.Context, orgID uuid.UUID) ([]ProviderConfig, error)
	TrailGit(ctx context.Context, orgID, trailID uuid.UUID) (TrailGit, error)
}

// GateResult is the change-gate verdict of a commit, summed over the trails
// that count for it.
type GateResult struct {
	Approved   bool
	Trails     int // trails counted for the commit
	Held       int // counted trails the gate does not approve
	Failed     int // failed controls, summed
	Missing    int // controls missing evidence, summed
	NoApproval int // counted trails without a human approval
}

// GatePublisher computes the gate verdict for the commit of trailID and hands
// it to publish, serialised per commit so an older verdict cannot land last.
// provider is the matched provider, which decides the repository identity
// (Repo.StatusKey) the trails are grouped by.
type GatePublisher func(ctx context.Context, orgID, trailID uuid.UUID, provider string, publish func(GateResult) error) error

// Sink posts commit statuses for compliance.evaluated and trail.changed events.
type Sink struct {
	loader  Loader
	client  *http.Client
	baseURL string // Fides base URL, for the status target link

	// Gate publishes the fides/gate status; nil leaves it off.
	Gate GatePublisher
}

// NewSink builds the commit-status sink. baseURL links the status back to Fides.
func NewSink(loader Loader, baseURL string) *Sink {
	return &Sink{
		loader:  loader,
		client:  &http.Client{Timeout: 10 * time.Second},
		baseURL: baseURL,
	}
}

func (s *Sink) Name() string { return "git-commit-status" }

type compliancePayload struct {
	TrailID   string `json:"trail_id"`
	Compliant bool   `json:"compliant"`
}

// Deliver posts a commit status when the event names a trail whose remote host
// matches a configured provider. Unrelated events and untracked hosts are no-ops.
func (s *Sink) Deliver(ctx context.Context, ev events.Event) error {
	if ev.Type != EventType && (ev.Type != TrailChangedEventType || s.Gate == nil) {
		return nil
	}
	var p compliancePayload
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		return err
	}
	if p.TrailID == "" {
		return nil
	}
	trailID, err := uuid.Parse(p.TrailID)
	if err != nil {
		return err
	}

	tg, err := s.loader.TrailGit(ctx, ev.OrgID, trailID)
	if err != nil {
		return err
	}
	if tg.Repository == "" || tg.Commit == "" {
		return nil // no git coordinate to gate
	}

	repo, err := ParseRepo(tg.Repository)
	if err != nil {
		return err
	}

	providers, err := s.loader.Providers(ctx, ev.OrgID)
	if err != nil {
		return err
	}
	cfg, ok := matchProvider(providers, repo.Host)
	if !ok {
		return nil // no provider configured for this host
	}

	target := s.baseURL + "/?trail=" + p.TrailID
	if ev.Type == TrailChangedEventType {
		return s.Gate(ctx, ev.OrgID, trailID, cfg.Provider, func(g GateResult) error {
			return PostStatus(ctx, s.client, cfg.Provider, cfg.APIBase, cfg.Token, repo, tg.Commit, Verdict{
				Compliant:   g.Approved,
				Context:     "fides/gate",
				Description: gateDescription(g),
				TargetURL:   target,
			})
		})
	}

	v := Verdict{
		Compliant:   p.Compliant,
		Context:     "fides/compliance",
		Description: descriptionFor(p.Compliant),
		TargetURL:   target,
	}
	return PostStatus(ctx, s.client, cfg.Provider, cfg.APIBase, cfg.Token, repo, tg.Commit, v)
}

func matchProvider(providers []ProviderConfig, host string) (ProviderConfig, bool) {
	for _, p := range providers {
		if strings.EqualFold(p.Host, host) { // hostnames are case-insensitive
			return p, true
		}
	}
	return ProviderConfig{}, false
}

func descriptionFor(compliant bool) string {
	if compliant {
		return "Fides: all compliance gates passed"
	}
	return "Fides: compliance gate failed"
}

// gateDescription says why the gate holds, within GitHub's 140-character limit.
func gateDescription(g GateResult) string {
	if g.Approved {
		return "Fides: change gate approved"
	}
	head := "Fides gate on hold"
	if g.Trails > 1 {
		head += fmt.Sprintf(" (%d of %d trails)", g.Held, g.Trails)
	}
	var parts []string
	if g.Failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed control(s)", g.Failed))
	}
	if g.Missing > 0 {
		parts = append(parts, fmt.Sprintf("%d control(s) missing evidence", g.Missing))
	}
	if g.NoApproval > 0 {
		parts = append(parts, fmt.Sprintf("%d trail(s) without human approval", g.NoApproval))
	}
	d := head
	if len(parts) > 0 {
		d += ": " + strings.Join(parts, ", ")
	}
	if len(d) > 140 {
		d = d[:137] + "..."
	}
	return d
}
