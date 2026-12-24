// Package events implements a transactional-outbox event core: durable,
// at-least-once delivery of integration events (webhooks, ServiceNow, CI/CD
// gates) to pluggable sinks.
//
// Producers can call Enqueue within the same transaction as the change that caused
// the event, so the event is persisted atomically with that change. A
// background Dispatcher freezes the registered sink set on first scheduling
// and retries each delivery independently until success or dead-letter.
//
// A lost acknowledgement can repeat a send. Sinks can deduplicate by delivery ID.
package events

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Delivery statuses.
const (
	StatusPending   = "pending"
	StatusDelivered = "delivered"
	StatusDead      = "dead"
)

const (
	CRADeadlineDueSoon = "cra.deadline.due_soon"
	CRADeadlineOverdue = "cra.deadline.overdue"
)

// CRADeadline is the minimal payload sent to reminder destinations.
type CRADeadline struct {
	CaseID   uuid.UUID `json:"case_id"`
	Stage    string    `json:"stage"`
	Revision int64     `json:"revision"`
	DueAt    time.Time `json:"due_at"`
}

// Exposure events (#585): a vulnerable package started running, was listed in
// KEV while running, or stopped running.
const (
	ExposureOpened    = "exposure.opened"
	ExposureKEVListed = "exposure.kev_listed"
	ExposureClosed    = "exposure.closed"
)

// CRA triage candidate events (#593). A candidate is not a case: no clock runs
// until an admin confirms it.
const (
	CRACandidateOpened      = "cra.candidate.opened"
	CRACandidateNewExposure = "cra.candidate.new_exposure"
)

// CRAExposure is one exposure behind a candidate, as stored and sent.
type CRAExposure struct {
	ExposureID     uuid.UUID `json:"exposure_id"`
	Environment    string    `json:"environment"`
	Service        string    `json:"service"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
}

// CRACandidate is the payload of both candidate events; Exposures holds only
// the entries this run added.
type CRACandidate struct {
	CandidateID uuid.UUID     `json:"candidate_id"`
	VulnID      string        `json:"vuln_id"`
	Exposures   []CRAExposure `json:"exposures"`
}

// Exposure is the payload of the three exposure events. Tier is "production",
// "staging", "dev" or "" when the environment has none.
// Field names follow issue #585, which #593 and #595 build on.
type Exposure struct {
	ExposureID      uuid.UUID  `json:"exposure_id"`
	EnvironmentID   uuid.UUID  `json:"environment_id"`
	EnvironmentName string     `json:"environment"` // name, so sinks need no DB lookup
	Tier            string     `json:"tier"`
	ServiceName     string     `json:"service"`
	VulnID          string     `json:"vuln_id"`
	PackageName     string     `json:"package"`
	ArtifactSHA256  string     `json:"artifact_sha256"`
	KEV             bool       `json:"kev"`
	At              time.Time  `json:"at"` // when this transition happened
	OpenedAt        time.Time  `json:"opened_at"`
	ClosedAt        *time.Time `json:"closed_at,omitempty"`
}

// Event is one outbox record.
type Event struct {
	ID         uuid.UUID
	DeliveryID string // stable across attempts for this event and sink
	OrgID      uuid.UUID
	Type       string
	Payload    json.RawMessage
	Attempts   int
	CreatedAt  time.Time
}

// Execer is satisfied by *sql.DB, *sql.Tx, and *sql.Conn, so an event can be
// enqueued either standalone or inside an existing transaction.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

const insertSQL = `INSERT INTO integration_events (org_id, event_type, payload) VALUES ($1, $2, $3)`

// Enqueue writes an event to the outbox using x, which may be a *sql.Tx (to make
// the event atomic with the originating change) or a *sql.DB (standalone).
func Enqueue(ctx context.Context, x Execer, orgID uuid.UUID, eventType string, payload any) error {
	if eventType == "" {
		return errors.New("events: event type is required")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("events: marshal payload: %w", err)
	}
	if _, err := x.ExecContext(ctx, insertSQL, orgID, eventType, raw); err != nil {
		return fmt.Errorf("events: enqueue: %w", err)
	}
	return nil
}
