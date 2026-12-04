package webhook

import (
	"context"
	"math"
	"time"
)

type DeliveryState string

const (
	DeliveryPending   DeliveryState = "pending"
	DeliverySucceeded DeliveryState = "succeeded"
	DeliveryRetrying  DeliveryState = "retrying"
	DeliveryDLQ       DeliveryState = "dlq"
	DeliveryDisabled  DeliveryState = "endpoint_disabled"
)

type Delivery struct {
	ID         string
	EndpointID string
	EventID    string
	Attempt    uint32
	FirstAt    time.Time
	NextAt     time.Time
	State      DeliveryState
}

type DeliveryRepository interface {
	Schedule(context.Context, Delivery) error
	Complete(context.Context, string, DeliveryState, time.Time, time.Time) error
}

type JitterSource interface {
	Uint64n(uint64) uint64
}

type RetryPolicy struct {
	Base              time.Duration
	Maximum           time.Duration
	MinimumWindow     time.Duration
	JitterBasisPoints uint32
}

func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{Base: time.Second, Maximum: time.Hour, MinimumWindow: 72 * time.Hour, JitterBasisPoints: 2_000}
}

type ResponseAction string

const (
	ActionSuccess         ResponseAction = "success"
	ActionDisableEndpoint ResponseAction = "disable_endpoint"
	ActionRetry           ResponseAction = "retry"
)

func ClassifyHTTPStatus(status int) (ResponseAction, error) {
	switch {
	case status >= 200 && status <= 299:
		return ActionSuccess, nil
	case status == 410:
		return ActionDisableEndpoint, nil
	case status == 408 || status == 409 || status == 425 || status == 429 || status >= 500:
		return ActionRetry, nil
	case status >= 400 && status <= 499:
		// Customer mistakes are still retried until operator policy/DLQ decides;
		// only 410 has the protocol meaning of permanent endpoint removal.
		return ActionRetry, nil
	default:
		return "", ErrInvalidInput
	}
}

// NextAttempt applies capped exponential backoff with injected deterministic
// jitter. The event ID is unchanged across every attempt and manual replay.
func NextAttempt(delivery Delivery, now time.Time, policy RetryPolicy, jitter JitterSource) (time.Time, error) {
	if !safeID(delivery.ID) || !safeID(delivery.EndpointID) || !safeID(delivery.EventID) || delivery.FirstAt.IsZero() || now.IsZero() ||
		policy.Base <= 0 || policy.Maximum < policy.Base || policy.MinimumWindow < 72*time.Hour || policy.JitterBasisPoints > 10_000 || jitter == nil {
		return time.Time{}, ErrInvalidInput
	}
	if now.Sub(delivery.FirstAt) >= policy.MinimumWindow {
		return time.Time{}, ErrRetryWindowEnded
	}
	delay := policy.Base
	for index := uint32(0); index < delivery.Attempt; index++ {
		if delay >= policy.Maximum/2 {
			delay = policy.Maximum
			break
		}
		delay *= 2
	}
	if delay > policy.Maximum {
		delay = policy.Maximum
	}
	span := uint64(delay) * uint64(policy.JitterBasisPoints) / 10_000
	if span > math.MaxInt64/2 {
		return time.Time{}, ErrInvalidInput
	}
	offset := int64(0)
	if span > 0 {
		offset = int64(jitter.Uint64n(span*2+1)) - int64(span)
	}
	delay += time.Duration(offset)
	if delay < 0 {
		delay = 0
	}
	next := now.Add(delay)
	deadline := delivery.FirstAt.Add(policy.MinimumWindow)
	if next.After(deadline) {
		next = deadline
	}
	return next, nil
}
