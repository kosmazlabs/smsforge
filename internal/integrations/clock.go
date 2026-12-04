package integrations

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Clock makes all fake timing deterministic.
type Clock interface {
	Now() time.Time
}

// ManualClock is a concurrency-safe deterministic clock for local fixtures and tests.
type ManualClock struct {
	mu  sync.RWMutex
	now time.Time
}

func NewManualClock(now time.Time) *ManualClock {
	return &ManualClock{now: now.UTC()}
}

func (c *ManualClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *ManualClock) Advance(duration time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
	return c.now
}

func (c *ManualClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now.UTC()
}

// IDSource returns opaque identifiers without embedding tenant data or other PII.
type IDSource interface {
	NewID(prefix string) string
}

// CounterIDSource derives stable opaque IDs from a private synthetic seed and call
// order. The seed itself is never returned or recorded.
type CounterIDSource struct {
	mu      sync.Mutex
	seed    string
	counter uint64
}

func NewCounterIDSource(seed string) *CounterIDSource {
	return &CounterIDSource{seed: seed}
}

func (s *CounterIDSource) NewID(prefix string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counter++

	safePrefix := sanitisePrefix(prefix)
	digest := sha256.Sum256([]byte(s.seed + "\x00" + safePrefix + "\x00" + strconv.FormatUint(s.counter, 10)))
	return safePrefix + "_" + hex.EncodeToString(digest[:16])
}

func sanitisePrefix(prefix string) string {
	prefix = strings.ToLower(prefix)
	var builder strings.Builder
	for _, character := range prefix {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_' {
			builder.WriteRune(character)
		}
	}
	if builder.Len() == 0 {
		return "id"
	}
	return builder.String()
}
