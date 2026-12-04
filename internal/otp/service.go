// Package otp owns the trusted OTP challenge workflow. It is deliberately
// separate from the general message endpoint: only this package can request
// server-classified OTP dispatch and its persistence port must atomically bind
// rate limiting, keyed-hash challenge creation, message acceptance, and outbox.
package otp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

const (
	PriorityTopic   = "messages.priority.otp.v1"
	digestDomain    = "sms-platform/otp/challenge/v1\x00"
	recipientDomain = "sms-platform/otp/rate/recipient/v1\x00"
	ipDomain        = "sms-platform/otp/rate/ip/v1\x00"
	deviceDomain    = "sms-platform/otp/rate/device/v1\x00"
)

var (
	ErrInvalidConfig       = errors.New("otp: invalid configuration")
	ErrInvalidInput        = errors.New("otp: invalid input")
	ErrUnavailable         = errors.New("otp: unavailable")
	ErrRateLimited         = errors.New("otp: rate limited")
	ErrIdempotencyConflict = errors.New("otp: idempotency conflict")
	ErrVerificationFailed  = errors.New("otp: verification failed")
)

type Identity struct {
	DeploymentID string
	TenantID     string
	PrincipalID  string
	RequestID    string
}

type Policy struct {
	Version                      int
	CodeLength                   int
	TTL                          time.Duration
	MaxAttempts                  int
	Rate                         messaging.OTPRatePolicy
	ServerClassificationRequired bool
}

type PolicyProvider interface {
	Current(context.Context, Identity) (Policy, error)
}

type RenderedTemplate struct {
	TemplateID        string
	TemplateVersionID string
	BrandID           string
	HeaderID          string
	MessageClass      messaging.ServerMessageClass
	Body              *Secret
}

// TemplateRenderer must select an active, independently approved OTP template
// in the authenticated tenant. The code must be substituted exactly once and
// must never be logged, persisted, or returned independently of Body.
type TemplateRenderer interface {
	RenderVerifiedOTP(
		ctx context.Context,
		identity Identity,
		templateID string,
		headerID string,
		code *Secret,
	) (RenderedTemplate, error)
}

type IssueCommand struct {
	Identity              Identity
	IdempotencyKey        string
	RequestHash           [sha256.Size]byte
	ChallengeID           string
	TemplateID            string
	TemplateVersionID     string
	BrandID               string
	HeaderID              string
	Purpose               string
	Recipient             *Secret
	RenderedBody          *Secret
	DestinationToken      [sha256.Size]byte
	IPToken               [sha256.Size]byte
	DeviceToken           [sha256.Size]byte
	CodeDigest            [sha256.Size]byte
	Salt                  [16]byte
	HMACKeyVersion        int
	PolicyVersion         int
	MaxAttempts           int
	ExpiresAt             time.Time
	Rate                  messaging.OTPRatePolicy
	ServerMessageClass    messaging.ServerMessageClass
	RequiredDispatchTopic string
}

type IssueResult struct {
	ChallengeID string
	ExpiresAt   time.Time
	RetryAt     time.Time
	Replayed    bool
}

type VerifyCommand struct {
	Identity    Identity
	ChallengeID string
	Purpose     string
	Code        *Secret
	RemoteIP    *Secret
	DeviceID    *Secret
	AttemptedAt time.Time
}

type VerifyOutcome string

const (
	VerifySucceeded VerifyOutcome = "verified"
	VerifyRejected  VerifyOutcome = "rejected"
)

type VerifyResult struct {
	Outcome    VerifyOutcome
	VerifiedAt time.Time
}

// Store is a security transaction boundary.
//
// Issue MUST, in one serializable database transaction:
//   - claim endpoint idempotency;
//   - enforce tenant + destination, tenant + IP, and tenant + device windows;
//   - persist only Salt + CodeDigest + HMACKeyVersion (never code/plaintext);
//   - accept exactly one server-classified OTP message; and
//   - append the message acceptance outbox whose downstream dispatch is P0.
//
// Verify MUST row-lock the challenge, obtain its stored versioned HMAC key,
// derive IP/device tokens, compare the code digest in constant time, increment
// attempts, and consume all parallel attempts on the first success.
// Missing/expired/wrong/consumed challenges return rejected without exposing
// which condition occurred. RemoteIP, DeviceID, and Code must never persist.
type Store interface {
	Issue(context.Context, IssueCommand) (IssueResult, error)
	Verify(context.Context, VerifyCommand) (VerifyResult, error)
}

type IDGenerator interface{ NewID() (string, error) }
type Clock interface{ Now() time.Time }

type Config struct {
	Keys     apikey.KeyMaterialProvider
	Policies PolicyProvider
	Renderer TemplateRenderer
	Store    Store
	IDs      IDGenerator
	Clock    Clock
	Random   io.Reader
}

type Service struct {
	keys     apikey.KeyMaterialProvider
	policies PolicyProvider
	renderer TemplateRenderer
	store    Store
	ids      IDGenerator
	clock    Clock
	random   io.Reader
}

type SendInput struct {
	Identity       Identity
	IdempotencyKey string
	TemplateID     string
	HeaderID       string
	Recipient      string
	Purpose        string
	DeviceID       string
	RemoteIP       netip.Addr
}

type SendResult struct {
	ChallengeID string    `json:"challenge_id"`
	Status      string    `json:"status"`
	ExpiresAt   time.Time `json:"expires_at"`
	Replayed    bool      `json:"replayed"`
	RetryAt     time.Time `json:"-"`
}

type VerifyInput struct {
	Identity    Identity
	ChallengeID string
	Purpose     string
	Code        *Secret
	DeviceID    string
	RemoteIP    netip.Addr
}

type Verification struct {
	ChallengeID string    `json:"challenge_id"`
	Status      string    `json:"status"`
	VerifiedAt  time.Time `json:"verified_at"`
}

func New(config Config) (*Service, error) {
	if config.Keys == nil || config.Policies == nil || config.Renderer == nil ||
		config.Store == nil || config.IDs == nil {
		return nil, ErrInvalidConfig
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	return &Service{
		keys: config.Keys, policies: config.Policies, renderer: config.Renderer,
		store: config.Store, ids: config.IDs, clock: config.Clock, random: config.Random,
	}, nil
}

func (service *Service) Send(ctx context.Context, input SendInput) (SendResult, error) {
	if service == nil || ctx == nil || ctx.Err() != nil || !validIdentity(input.Identity) ||
		!validUUID(input.TemplateID) || !validUUID(input.HeaderID) || !validPurpose(input.Purpose) ||
		!validIdempotencyKey(input.IdempotencyKey) || !validDevice(input.DeviceID) || !input.RemoteIP.IsValid() {
		return SendResult{}, ErrInvalidInput
	}
	e164, err := smsencoding.NormalizeTR(input.Recipient, smsencoding.PhoneOptions{MobileOnly: true})
	if err != nil {
		return SendResult{}, ErrInvalidInput
	}
	policy, err := service.policies.Current(ctx, input.Identity)
	if err != nil || !validPolicy(policy) {
		return SendResult{}, ErrUnavailable
	}
	challengeID, err := service.ids.NewID()
	if err != nil || !validUUID(challengeID) {
		return SendResult{}, ErrUnavailable
	}
	now := service.clock.Now().UTC()
	if now.IsZero() {
		return SendResult{}, ErrUnavailable
	}
	version, pepper, err := service.keys.CurrentHMACKey(ctx)
	if err != nil || version < 1 || len(pepper) < 32 || len(pepper) > 4096 {
		return SendResult{}, ErrUnavailable
	}
	pepperCopy := append([]byte(nil), pepper...)
	defer clear(pepperCopy)

	var salt [16]byte
	if _, err = io.ReadFull(service.random, salt[:]); err != nil {
		return SendResult{}, ErrUnavailable
	}
	code, err := numericCode(service.random, policy.CodeLength)
	if err != nil {
		return SendResult{}, ErrUnavailable
	}
	defer clear(code)
	codeDigest := keyedDigest(pepperCopy, digestDomain,
		[]byte(input.Identity.TenantID), []byte(challengeID), salt[:], code)
	destinationToken := keyedDigest(pepperCopy, recipientDomain,
		[]byte(input.Identity.TenantID), []byte(e164))
	ipToken := keyedDigest(pepperCopy, ipDomain,
		[]byte(input.Identity.TenantID), []byte(input.RemoteIP.Unmap().String()))
	deviceToken := keyedDigest(pepperCopy, deviceDomain,
		[]byte(input.Identity.TenantID), []byte(input.DeviceID))

	codeSecret := NewSecret(code)
	rendered, err := service.renderer.RenderVerifiedOTP(
		ctx, input.Identity, input.TemplateID, input.HeaderID, codeSecret,
	)
	consumed := codeSecret.Consumed()
	codeSecret.Destroy()
	if err != nil || !consumed ||
		!validRenderedTemplate(rendered, input.TemplateID, input.HeaderID, code) {
		if rendered.Body != nil {
			rendered.Body.Destroy()
		}
		return SendResult{}, ErrUnavailable
	}
	defer rendered.Body.Destroy()
	recipientSecret := NewSecret([]byte(e164))
	defer recipientSecret.Destroy()

	requestHash := sendRequestHash(input, destinationToken)
	issued, err := service.store.Issue(ctx, IssueCommand{
		Identity: input.Identity, IdempotencyKey: input.IdempotencyKey,
		RequestHash: requestHash, ChallengeID: challengeID,
		TemplateID: rendered.TemplateID, TemplateVersionID: rendered.TemplateVersionID,
		BrandID: rendered.BrandID, HeaderID: rendered.HeaderID, Purpose: input.Purpose,
		Recipient: recipientSecret, RenderedBody: rendered.Body,
		DestinationToken: destinationToken, IPToken: ipToken, DeviceToken: deviceToken,
		CodeDigest: codeDigest, Salt: salt, HMACKeyVersion: version,
		PolicyVersion: policy.Version, MaxAttempts: policy.MaxAttempts,
		ExpiresAt: now.Add(policy.TTL), Rate: policy.Rate,
		ServerMessageClass:    messaging.ServerClassOTP,
		RequiredDispatchTopic: PriorityTopic,
	})
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			return SendResult{RetryAt: issued.RetryAt}, ErrRateLimited
		}
		if errors.Is(err, ErrIdempotencyConflict) {
			return SendResult{}, ErrIdempotencyConflict
		}
		return SendResult{}, ErrUnavailable
	}
	if !validUUID(issued.ChallengeID) || issued.ExpiresAt.IsZero() || !issued.ExpiresAt.After(now) ||
		issued.ExpiresAt.After(now.Add(15*time.Minute)) {
		return SendResult{}, ErrUnavailable
	}
	return SendResult{
		ChallengeID: issued.ChallengeID, Status: "accepted",
		ExpiresAt: issued.ExpiresAt.UTC(), Replayed: issued.Replayed,
	}, nil
}

func (service *Service) Verify(ctx context.Context, input VerifyInput) (Verification, error) {
	if service == nil || ctx == nil || ctx.Err() != nil || !validIdentity(input.Identity) ||
		!validUUID(input.ChallengeID) || !validPurpose(input.Purpose) || input.Code == nil ||
		!validDevice(input.DeviceID) || !input.RemoteIP.IsValid() {
		if input.Code != nil {
			input.Code.Destroy()
		}
		return Verification{}, ErrInvalidInput
	}
	defer input.Code.Destroy()
	if !input.Code.ValidNumericLength(6, 8) {
		return Verification{}, ErrVerificationFailed
	}
	now := service.clock.Now().UTC()
	if now.IsZero() {
		return Verification{}, ErrUnavailable
	}
	remoteIP := NewSecret([]byte(input.RemoteIP.Unmap().String()))
	deviceID := NewSecret([]byte(input.DeviceID))
	defer remoteIP.Destroy()
	defer deviceID.Destroy()
	result, err := service.store.Verify(ctx, VerifyCommand{
		Identity: input.Identity, ChallengeID: input.ChallengeID, Purpose: input.Purpose,
		Code: input.Code, RemoteIP: remoteIP, DeviceID: deviceID, AttemptedAt: now,
	})
	if err != nil {
		return Verification{}, ErrUnavailable
	}
	if result.Outcome != VerifySucceeded || result.VerifiedAt.IsZero() || result.VerifiedAt.After(now.Add(time.Minute)) {
		return Verification{}, ErrVerificationFailed
	}
	return Verification{
		ChallengeID: input.ChallengeID, Status: string(VerifySucceeded),
		VerifiedAt: result.VerifiedAt.UTC(),
	}, nil
}

// Secret is a reveal-once in-memory value. Formatting is always redacted.
// It prevents accidental JSON/log exposure and permits deterministic zeroing.
type Secret struct {
	mu    sync.Mutex
	value []byte
}

func NewSecret(value []byte) *Secret {
	return &Secret{value: append([]byte(nil), value...)}
}

func (secret *Secret) Reveal() ([]byte, error) {
	if secret == nil {
		return nil, ErrInvalidInput
	}
	secret.mu.Lock()
	defer secret.mu.Unlock()
	if len(secret.value) == 0 {
		return nil, ErrInvalidInput
	}
	result := append([]byte(nil), secret.value...)
	clear(secret.value)
	secret.value = nil
	return result, nil
}

func (secret *Secret) Destroy() {
	if secret == nil {
		return
	}
	secret.mu.Lock()
	clear(secret.value)
	secret.value = nil
	secret.mu.Unlock()
}

func (secret *Secret) ValidNumericLength(allowed ...int) bool {
	if secret == nil {
		return false
	}
	secret.mu.Lock()
	defer secret.mu.Unlock()
	validLength := false
	for _, length := range allowed {
		validLength = validLength || len(secret.value) == length
	}
	if !validLength {
		return false
	}
	for _, value := range secret.value {
		if value < '0' || value > '9' {
			return false
		}
	}
	return true
}

func (secret *Secret) Consumed() bool {
	if secret == nil {
		return false
	}
	secret.mu.Lock()
	defer secret.mu.Unlock()
	return len(secret.value) == 0
}

func (secret *Secret) ValidRenderedOTP(code []byte) bool {
	if secret == nil || len(code) < 1 {
		return false
	}
	secret.mu.Lock()
	defer secret.mu.Unlock()
	return len(secret.value) >= len(code) && len(secret.value) <= 2000 &&
		utf8.Valid(secret.value) && !bytes.ContainsRune(secret.value, '\x00') &&
		bytes.Count(secret.value, code) == 1
}

func (*Secret) String() string   { return "[REDACTED]" }
func (*Secret) GoString() string { return "[REDACTED]" }

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

func numericCode(random io.Reader, length int) ([]byte, error) {
	if random == nil || (length != 6 && length != 8) {
		return nil, ErrInvalidInput
	}
	result := make([]byte, length)
	buffer := []byte{0}
	for index := range result {
		for {
			if _, err := io.ReadFull(random, buffer); err != nil {
				clear(result)
				return nil, err
			}
			// 250 is the largest multiple of ten below 256; rejection avoids bias.
			if buffer[0] < 250 {
				result[index] = '0' + buffer[0]%10
				break
			}
		}
	}
	return result, nil
}

func keyedDigest(key []byte, domain string, fields ...[]byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(domain))
	var size [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write(field)
	}
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func sendRequestHash(input SendInput, destinationToken [sha256.Size]byte) [sha256.Size]byte {
	return keyedDigest(destinationToken[:], "sms-platform/otp/request/v1\x00",
		[]byte(input.Identity.TenantID), []byte(input.Identity.PrincipalID),
		[]byte(input.TemplateID), []byte(input.HeaderID), []byte(input.Purpose),
		[]byte(input.DeviceID), []byte(input.IdempotencyKey))
}

func validPolicy(policy Policy) bool {
	return policy.Version > 0 && (policy.CodeLength == 6 || policy.CodeLength == 8) &&
		policy.TTL >= time.Minute && policy.TTL <= 15*time.Minute &&
		policy.MaxAttempts >= 1 && policy.MaxAttempts <= 10 &&
		policy.Rate.PerMinute >= 1 && policy.Rate.PerMinute <= 10 &&
		policy.Rate.PerHour >= policy.Rate.PerMinute && policy.Rate.PerHour <= 100 &&
		policy.Rate.PerDay >= policy.Rate.PerHour && policy.Rate.PerDay <= 500 &&
		policy.ServerClassificationRequired
}

func validRenderedTemplate(rendered RenderedTemplate, templateID, headerID string, code []byte) bool {
	return rendered.TemplateID == templateID && rendered.HeaderID == headerID &&
		validUUID(rendered.TemplateVersionID) && validUUID(rendered.BrandID) &&
		rendered.MessageClass == messaging.ServerClassOTP && rendered.Body.ValidRenderedOTP(code)
}

func validIdentity(identity Identity) bool {
	return validUUID(identity.DeploymentID) && validUUID(identity.TenantID) &&
		validUUID(identity.PrincipalID) && validUUID(identity.RequestID)
}

func validPurpose(value string) bool {
	switch value {
	case "login", "transaction", "password_reset", "phone_verification":
		return true
	default:
		return false
	}
}

func validDevice(value string) bool {
	if len(value) < 8 || len(value) > 128 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func validIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 || strings.ContainsAny(value, " \t\r\n\x00") {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}

func (command IssueCommand) String() string {
	return fmt.Sprintf("OTP issue tenant=%s challenge=%s body=%s recipient=%s",
		command.Identity.TenantID, command.ChallengeID, command.RenderedBody, command.Recipient)
}
