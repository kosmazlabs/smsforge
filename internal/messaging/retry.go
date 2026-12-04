package messaging

import (
	"context"
	"math"
	"sync"
	"time"
)

// JitterSource must be deterministic in tests. Production may bind a
// cryptographically seeded process-local source; it must not use request data.
type JitterSource interface {
	Uint64n(uint64) uint64
}

type BackoffPolicy struct {
	Base              time.Duration
	Maximum           time.Duration
	MaxAttempts       uint32
	JitterBasisPoints uint32
}

func (p BackoffPolicy) Delay(attempt uint32, jitter JitterSource) (time.Duration, error) {
	if attempt == 0 || p.Base <= 0 || p.Maximum < p.Base || p.MaxAttempts == 0 || attempt > p.MaxAttempts || p.JitterBasisPoints > 10_000 || jitter == nil {
		return 0, ErrInvalidInput
	}
	delay := p.Base
	for index := uint32(1); index < attempt; index++ {
		if delay >= p.Maximum/2 {
			delay = p.Maximum
			break
		}
		delay *= 2
	}
	if delay > p.Maximum {
		delay = p.Maximum
	}
	span := uint64(delay) * uint64(p.JitterBasisPoints) / 10_000
	if span == 0 {
		return delay, nil
	}
	// Symmetric deterministic jitter in [-span,+span].
	rangeSize := span*2 + 1
	if rangeSize < span || rangeSize > math.MaxInt64 {
		return 0, ErrInvalidInput
	}
	offset := int64(jitter.Uint64n(rangeSize)) - int64(span)
	result := int64(delay) + offset
	if result < 0 {
		result = 0
	}
	if result > int64(p.Maximum) {
		result = int64(p.Maximum)
	}
	return time.Duration(result), nil
}

// AIMD implements the documented provider throttle: halve immediately on a
// throttle/queue-full signal and add IncreaseStep after SuccessThreshold successes.
type AIMD struct {
	mu               sync.Mutex
	current          uint32
	minimum          uint32
	maximum          uint32
	increaseStep     uint32
	successThreshold uint32
	successes        uint32
}

func NewAIMD(initial, minimum, maximum, increaseStep, successThreshold uint32) (*AIMD, error) {
	if minimum == 0 || initial < minimum || maximum < initial || increaseStep == 0 || successThreshold == 0 {
		return nil, ErrInvalidInput
	}
	return &AIMD{current: initial, minimum: minimum, maximum: maximum, increaseStep: increaseStep, successThreshold: successThreshold}, nil
}

func (a *AIMD) Throttled() uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.current /= 2
	if a.current < a.minimum {
		a.current = a.minimum
	}
	a.successes = 0
	return a.current
}

func (a *AIMD) Succeeded() uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.successes++
	if a.successes >= a.successThreshold {
		a.successes = 0
		if a.increaseStep >= a.maximum-a.current {
			a.current = a.maximum
		} else {
			a.current += a.increaseStep
		}
	}
	return a.current
}

func (a *AIMD) Current() uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.current
}

type RetryExecutor interface {
	Execute(context.Context) error
}
