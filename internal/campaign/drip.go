package campaign

import (
	"errors"
	"sort"
	"time"
)

var ErrInvalidDripPlan = errors.New("campaign: invalid drip plan")

const (
	MaxDripSteps = 50
	maxDripDelay = 90 * 24 * time.Hour
)

type DripConditionKind string

const (
	DripAlways       DripConditionKind = "always"
	DripDelivered    DripConditionKind = "delivered"
	DripNotDelivered DripConditionKind = "not_delivered"
	DripClicked      DripConditionKind = "clicked"
	DripNotClicked   DripConditionKind = "not_clicked"
	DripReplied      DripConditionKind = "replied"
	DripNotReplied   DripConditionKind = "not_replied"
)

type DripCondition struct {
	Kind DripConditionKind
}

type RecipientSignals struct {
	DeliveryTerminal  bool
	Delivered         bool
	ClickWindowClosed bool
	Clicked           bool
	ReplyWindowClosed bool
	Replied           bool
}

type DripEligibility string

const (
	DripPending    DripEligibility = "pending"
	DripEligible   DripEligibility = "eligible"
	DripIneligible DripEligibility = "ineligible"
)

// Evaluate distinguishes an authoritatively negative result from a result
// whose observation window is still open. Positive events can make a step
// eligible immediately; their absence is authoritative only after closure.
func (condition DripCondition) Evaluate(signals RecipientSignals) (DripEligibility, error) {
	switch condition.Kind {
	case DripAlways:
		return DripEligible, nil
	case DripDelivered:
		return eligibilityForPositive(signals.Delivered, signals.DeliveryTerminal), nil
	case DripNotDelivered:
		return eligibilityForNegative(signals.Delivered, signals.DeliveryTerminal), nil
	case DripClicked:
		return eligibilityForPositive(signals.Clicked, signals.ClickWindowClosed), nil
	case DripNotClicked:
		return eligibilityForNegative(signals.Clicked, signals.ClickWindowClosed), nil
	case DripReplied:
		return eligibilityForPositive(signals.Replied, signals.ReplyWindowClosed), nil
	case DripNotReplied:
		return eligibilityForNegative(signals.Replied, signals.ReplyWindowClosed), nil
	default:
		return DripPending, ErrInvalidDripPlan
	}
}

func eligibilityForPositive(observed, closed bool) DripEligibility {
	if observed {
		return DripEligible
	}
	if closed {
		return DripIneligible
	}
	return DripPending
}

func eligibilityForNegative(observed, closed bool) DripEligibility {
	if observed {
		return DripIneligible
	}
	if closed {
		return DripEligible
	}
	return DripPending
}

type DripStep struct {
	Sequence          int
	Delay             time.Duration
	TemplateVersionID string
	Condition         DripCondition
}

type DripPlan struct {
	steps []DripStep
}

func NewDripPlan(input []DripStep) (DripPlan, error) {
	if len(input) == 0 || len(input) > MaxDripSteps {
		return DripPlan{}, ErrInvalidDripPlan
	}
	steps := append([]DripStep(nil), input...)
	sort.Slice(steps, func(left, right int) bool { return steps[left].Sequence < steps[right].Sequence })
	for index, step := range steps {
		if step.Sequence != index+1 || !isCanonicalUUID(step.TemplateVersionID) ||
			step.Delay < 0 || step.Delay > maxDripDelay {
			return DripPlan{}, ErrInvalidDripPlan
		}
		if index == 0 && (step.Delay != 0 || step.Condition.Kind != DripAlways) {
			return DripPlan{}, ErrInvalidDripPlan
		}
		if index > 0 && step.Delay < time.Minute {
			return DripPlan{}, ErrInvalidDripPlan
		}
		if _, err := step.Condition.Evaluate(RecipientSignals{}); err != nil {
			return DripPlan{}, ErrInvalidDripPlan
		}
	}
	return DripPlan{steps: steps}, nil
}

func (plan DripPlan) Steps() []DripStep {
	return append([]DripStep(nil), plan.steps...)
}

// ScheduledAt applies each relative delay in order and then moves the result
// forward to the tenant's next legal minute. It never returns a time before the
// requested start.
func (plan DripPlan) ScheduledAt(start time.Time, sequence int, calendar TenantCalendar) (time.Time, error) {
	if start.IsZero() || sequence < 1 || sequence > len(plan.steps) {
		return time.Time{}, ErrInvalidDripPlan
	}
	compiled, err := calendar.Compile()
	if err != nil {
		return time.Time{}, ErrInvalidDripPlan
	}
	candidate := start.UTC()
	for index := 0; index < sequence; index++ {
		candidate = candidate.Add(plan.steps[index].Delay)
		allowed, err := compiled.NextAllowed(candidate)
		if err != nil || allowed.Before(candidate) {
			return time.Time{}, ErrInvalidDripPlan
		}
		candidate = allowed
	}
	return candidate, nil
}

func (plan DripPlan) Evaluate(sequence int, signals RecipientSignals) (DripEligibility, error) {
	if sequence < 1 || sequence > len(plan.steps) {
		return DripPending, ErrInvalidDripPlan
	}
	return plan.steps[sequence-1].Condition.Evaluate(signals)
}

func isCanonicalUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	nonzero := false
	for index := 0; index < len(value); index++ {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		character := value[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
		nonzero = nonzero || character != '0'
	}
	return nonzero
}
