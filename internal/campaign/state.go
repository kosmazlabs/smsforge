package campaign

import (
	"errors"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type State string

const (
	StateDraft          State = "draft"
	StatePreviewing     State = "previewing"
	StateReadyForReview State = "ready_for_review"
	StateApproved       State = "approved"
	StateScheduled      State = "scheduled"
	StateReserving      State = "reserving"
	StateRunning        State = "running"
	StatePaused         State = "paused"
	StateCompleted      State = "completed"
	StateCancelled      State = "cancelled"
	StateFailed         State = "failed"
)

var ErrInvalidTransition = errors.New("campaign: invalid state transition")

type Transition struct {
	From       State
	To         State
	ActorID    string
	ReasonCode string
	OccurredAt time.Time
}

type Aggregate struct {
	TenantID   string
	CampaignID string
	State      State
	Version    uint64
	ArchivedAt *time.Time
	History    []Transition
}

func NewAggregate(tenantID, campaignID string) (Aggregate, error) {
	if tenantID == "" || campaignID == "" {
		return Aggregate{}, ErrInvalidTransition
	}
	return Aggregate{TenantID: tenantID, CampaignID: campaignID, State: StateDraft, Version: 1}, nil
}

func (aggregate *Aggregate) Transition(to State, actorID, reasonCode string, at time.Time) error {
	if aggregate == nil || actorID == "" || reasonCode == "" || at.IsZero() || !allowedTransition(aggregate.State, to) {
		return ErrInvalidTransition
	}
	transition := Transition{From: aggregate.State, To: to, ActorID: actorID, ReasonCode: reasonCode, OccurredAt: at.UTC()}
	aggregate.State = to
	aggregate.Version++
	aggregate.History = append(aggregate.History, transition)
	return nil
}

func (aggregate *Aggregate) Archive(actorID, reasonCode string, at time.Time) error {
	if aggregate == nil || actorID == "" || reasonCode == "" || at.IsZero() || aggregate.ArchivedAt != nil ||
		(aggregate.State != StateCompleted && aggregate.State != StateCancelled && aggregate.State != StateFailed) {
		return ErrInvalidTransition
	}
	value := at.UTC()
	aggregate.ArchivedAt = &value
	aggregate.Version++
	return nil
}

func allowedTransition(from, to State) bool {
	allowed := map[State]map[State]struct{}{
		StateDraft:          {StatePreviewing: {}, StateCancelled: {}},
		StatePreviewing:     {StateDraft: {}, StateReadyForReview: {}, StateFailed: {}, StateCancelled: {}},
		StateReadyForReview: {StateApproved: {}, StateDraft: {}, StateCancelled: {}},
		StateApproved:       {StateScheduled: {}, StateDraft: {}, StateCancelled: {}},
		StateScheduled:      {StateReserving: {}, StatePaused: {}, StateCancelled: {}, StateFailed: {}},
		StateReserving:      {StateRunning: {}, StateFailed: {}, StateCancelled: {}},
		StateRunning:        {StatePaused: {}, StateCompleted: {}, StateFailed: {}, StateCancelled: {}},
		StatePaused:         {StateRunning: {}, StateCancelled: {}, StateFailed: {}},
	}
	_, ok := allowed[from][to]
	return ok
}

type WizardGate struct {
	TemplateApproved  bool
	SnapshotFinalized bool
	ReviewRequired    bool
	ReviewApproved    bool
	AuthorizationID   string
	BudgetQuoteHash   string
}

func (gate WizardGate) ValidateForSchedule() error {
	if !gate.TemplateApproved || !gate.SnapshotFinalized || gate.AuthorizationID == "" || !core.IsSHA256(gate.BudgetQuoteHash) ||
		(gate.ReviewRequired && !gate.ReviewApproved) {
		return ErrInvalidTransition
	}
	return nil
}
