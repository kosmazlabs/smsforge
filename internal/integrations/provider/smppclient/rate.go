package smppclient

import "sync"

const (
	effectiveTPSMinimum          uint32 = 1
	effectiveTPSIncreaseStep     uint32 = 5
	effectiveTPSSuccessThreshold uint32 = 100
)

// effectiveTPSLimiter is independent of the SMPP in-flight window. The
// window bounds concurrency; this limiter bounds the actual submit pacing.
// Its own mutex keeps Stats reads and response observations race-free, while
// Client.rateMu orders rate changes with slot reservations.
type effectiveTPSLimiter struct {
	mu        sync.Mutex
	current   uint32
	maximum   uint32
	successes uint32
}

func newEffectiveTPSLimiter(maximum uint32) *effectiveTPSLimiter {
	if maximum < effectiveTPSMinimum {
		return nil
	}
	return &effectiveTPSLimiter{current: maximum, maximum: maximum}
}

func (limiter *effectiveTPSLimiter) Current() uint32 {
	if limiter == nil {
		return 0
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	return limiter.current
}

func (limiter *effectiveTPSLimiter) Throttled() uint32 {
	if limiter == nil {
		return 0
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.current /= 2
	if limiter.current < effectiveTPSMinimum {
		limiter.current = effectiveTPSMinimum
	}
	limiter.successes = 0
	return limiter.current
}

func (limiter *effectiveTPSLimiter) Succeeded() uint32 {
	if limiter == nil {
		return 0
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.current >= limiter.maximum {
		limiter.successes = 0
		return limiter.maximum
	}
	limiter.successes++
	if limiter.successes < effectiveTPSSuccessThreshold {
		return limiter.current
	}
	limiter.successes = 0
	remaining := limiter.maximum - limiter.current
	if effectiveTPSIncreaseStep >= remaining {
		limiter.current = limiter.maximum
	} else {
		limiter.current += effectiveTPSIncreaseStep
	}
	return limiter.current
}
