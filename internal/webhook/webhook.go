package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	MaxWebhookBodyBytes   = 1024 * 1024
	MaxWebhookIDBytes     = 200
	DefaultClockTolerance = 5 * time.Minute
)

var (
	ErrInvalidInput     = errors.New("invalid webhook input")
	ErrInvalidSignature = errors.New("invalid webhook signature")
	ErrStaleTimestamp   = errors.New("webhook timestamp outside tolerance")
	ErrReplay           = errors.New("webhook replay detected")
	ErrEndpointGone     = errors.New("webhook endpoint is gone")
	ErrRetryWindowEnded = errors.New("webhook retry window ended")
)

type Secret struct {
	Version   string
	Key       []byte
	NotBefore time.Time
	NotAfter  time.Time
}

type Headers struct {
	ID        string
	Timestamp string
	Signature string
}

func Sign(eventID string, rawBody []byte, at time.Time, secret Secret) (Headers, error) {
	if !safeID(eventID) || len(rawBody) == 0 || len(rawBody) > MaxWebhookBodyBytes || at.IsZero() || !secretActive(secret, at) {
		return Headers{}, ErrInvalidInput
	}
	timestamp := strconv.FormatInt(at.UTC().Unix(), 10)
	signature := signatureFor(timestamp, rawBody, secret.Key)
	return Headers{ID: eventID, Timestamp: timestamp, Signature: "v1=" + signature}, nil
}

type ReplayStore interface {
	Claim(context.Context, string, string, time.Time) (bool, error)
}

type VerifyRequest struct {
	EndpointID string
	Headers    Headers
	RawBody    []byte
	Now        time.Time
	Tolerance  time.Duration
	Secrets    []Secret
}

// Verify checks timestamp and all active rotation secrets before taking a durable
// replay claim. Invalid signatures therefore cannot poison the replay store.
func Verify(ctx context.Context, replay ReplayStore, request VerifyRequest) error {
	if replay == nil || !safeID(request.EndpointID) || !safeID(request.Headers.ID) || len(request.RawBody) == 0 ||
		len(request.RawBody) > MaxWebhookBodyBytes || request.Now.IsZero() || len(request.Secrets) == 0 || len(request.Secrets) > 4 {
		return ErrInvalidInput
	}
	tolerance := request.Tolerance
	if tolerance == 0 {
		tolerance = DefaultClockTolerance
	}
	if tolerance < 0 || tolerance > 15*time.Minute {
		return ErrInvalidInput
	}
	timestamp, err := strconv.ParseInt(request.Headers.Timestamp, 10, 64)
	if err != nil {
		return ErrInvalidInput
	}
	signedAt := time.Unix(timestamp, 0).UTC()
	if request.Now.Sub(signedAt) > tolerance || signedAt.Sub(request.Now) > tolerance {
		return ErrStaleTimestamp
	}
	provided, err := parseSignature(request.Headers.Signature)
	if err != nil {
		return err
	}
	valid := false
	for _, secret := range request.Secrets {
		if !secretActive(secret, signedAt) {
			continue
		}
		expected, decodeErr := hex.DecodeString(signatureFor(request.Headers.Timestamp, request.RawBody, secret.Key))
		if decodeErr == nil && hmac.Equal(provided, expected) {
			valid = true
		}
	}
	if !valid {
		return ErrInvalidSignature
	}
	claimed, err := replay.Claim(ctx, request.EndpointID, request.Headers.ID, request.Now.Add(tolerance))
	if err != nil {
		return err
	}
	if !claimed {
		return ErrReplay
	}
	return nil
}

func signatureFor(timestamp string, body, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(timestamp))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func parseSignature(value string) ([]byte, error) {
	if !strings.HasPrefix(value, "v1=") || strings.Count(value, "=") != 1 || len(value) != len("v1=")+sha256.Size*2 {
		return nil, ErrInvalidSignature
	}
	digest := value[len("v1="):]
	if strings.ToLower(digest) != digest {
		return nil, ErrInvalidSignature
	}
	decoded, err := hex.DecodeString(digest)
	if err != nil {
		return nil, ErrInvalidSignature
	}
	return decoded, nil
}

func secretActive(secret Secret, at time.Time) bool {
	return safeID(secret.Version) && len(secret.Key) >= 32 && !secret.NotBefore.IsZero() && !secret.NotAfter.IsZero() &&
		!secret.NotAfter.Before(secret.NotBefore) && !at.Before(secret.NotBefore) && !at.After(secret.NotAfter)
}

type MemoryReplayStore struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func NewMemoryReplayStore(environment core.Environment) (*MemoryReplayStore, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &MemoryReplayStore{entries: make(map[string]time.Time)}, nil
}

func (s *MemoryReplayStore) Claim(ctx context.Context, endpointID, eventID string, expiresAt time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !safeID(endpointID) || !safeID(eventID) || expiresAt.IsZero() {
		return false, ErrInvalidInput
	}
	key := endpointID + "\x00" + eventID
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[key]; exists {
		return false, nil
	}
	s.entries[key] = expiresAt
	return true, nil
}

func safeID(value string) bool {
	if value == "" || len(value) > MaxWebhookIDBytes || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

var _ ReplayStore = (*MemoryReplayStore)(nil)
