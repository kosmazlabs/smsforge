package apikey

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
)

var (
	ErrInvalidConfig       = errors.New("invalid API key configuration")
	ErrInvalidInput        = errors.New("invalid API key input")
	ErrUnauthorized        = errors.New("API key unauthorized")
	ErrUnavailable         = errors.New("API key service unavailable")
	ErrNotFound            = errors.New("API key not found")
	ErrAlreadyRevealed     = errors.New("API key plaintext already revealed")
	ErrIdempotencyConflict = errors.New("API key idempotency conflict")
)

const (
	formatPrefix       = "smsk_v1_"
	digestDomain       = "sms-platform/api-key/v1\x00"
	defaultMaxKeyBytes = 256
	maximumScopes      = 64
	maximumCIDRs       = 64
)

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// KeyMaterialProvider retrieves versioned HMAC peppers from Vault/KMS-backed
// configuration. Implementations must keep old versions available through the
// credential rotation window.
type KeyMaterialProvider interface {
	CurrentHMACKey(ctx context.Context) (version int, key []byte, err error)
	HMACKey(ctx context.Context, version int) ([]byte, error)
}

// Repository is the persistence port. Create must be atomic. MarkLastUsed is a
// security/audit write and authentication fails closed if it cannot be saved.
type Repository interface {
	Create(ctx context.Context, record Record) error
	FindByVisiblePrefix(ctx context.Context, visiblePrefix string) (Record, error)
	MarkLastUsed(ctx context.Context, id string, usedAt time.Time, remoteAddress netip.Addr) error
	Revoke(ctx context.Context, id string, revokedAt time.Time) error
}

type Record struct {
	ID                         string
	TenantID                   string
	PrincipalID                string
	VisiblePrefix              string
	Digest                     []byte
	HMACKeyVersion             int
	Scopes                     []string
	IPAllowlist                []netip.Prefix
	CreatedAt                  time.Time
	ExpiresAt                  *time.Time
	SendAuthorizationExpiresAt *time.Time
	SendAuthorizationSessionID string
	RevokedAt                  *time.Time
}

type CreateInput struct {
	ID                         string
	TenantID                   string
	PrincipalID                string
	Scopes                     []string
	IPAllowlist                []netip.Prefix
	ExpiresAt                  *time.Time
	SendAuthorizationExpiresAt *time.Time
	SendAuthorizationSessionID string
}

type Config struct {
	Keys          KeyMaterialProvider
	Repository    Repository
	Clock         Clock
	Random        io.Reader
	AllowedScopes []string
	SendScopes    []string
	MaxKeyBytes   int
}

type Manager struct {
	keys        KeyMaterialProvider
	repository  Repository
	clock       Clock
	random      io.Reader
	allowed     map[string]struct{}
	sendScopes  map[string]struct{}
	maxKeyBytes int
}

func New(config Config) (*Manager, error) {
	if config.Keys == nil || config.Repository == nil {
		return nil, ErrInvalidConfig
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.MaxKeyBytes == 0 {
		config.MaxKeyBytes = defaultMaxKeyBytes
	}
	if config.MaxKeyBytes < 80 || config.MaxKeyBytes > 4096 {
		return nil, ErrInvalidConfig
	}
	allowed, err := scopeSet(config.AllowedScopes, false)
	if err != nil || len(allowed) == 0 {
		return nil, ErrInvalidConfig
	}
	sendScopes, err := scopeSet(config.SendScopes, true)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	for scope := range sendScopes {
		if _, exists := allowed[scope]; !exists {
			return nil, ErrInvalidConfig
		}
	}
	return &Manager{
		keys:        config.Keys,
		repository:  config.Repository,
		clock:       config.Clock,
		random:      config.Random,
		allowed:     allowed,
		sendScopes:  sendScopes,
		maxKeyBytes: config.MaxKeyBytes,
	}, nil
}

// OneTimeSecret prevents accidental formatting/JSON serialization of an API
// key and permits exactly one plaintext read.
type OneTimeSecret struct {
	mu    sync.Mutex
	value []byte
}

func (secret *OneTimeSecret) Reveal() (string, error) {
	if secret == nil {
		return "", ErrAlreadyRevealed
	}
	secret.mu.Lock()
	defer secret.mu.Unlock()
	if len(secret.value) == 0 {
		return "", ErrAlreadyRevealed
	}
	value := string(secret.value)
	clear(secret.value)
	secret.value = nil
	return value, nil
}

func (secret *OneTimeSecret) Destroy() {
	if secret == nil {
		return
	}
	secret.mu.Lock()
	clear(secret.value)
	secret.value = nil
	secret.mu.Unlock()
}

func (*OneTimeSecret) String() string   { return "[REDACTED]" }
func (*OneTimeSecret) GoString() string { return "[REDACTED]" }

type Created struct {
	VisiblePrefix string
	Secret        *OneTimeSecret
}

// Create persists the digest before releasing the reveal-once plaintext.
func (m *Manager) Create(ctx context.Context, input CreateInput) (Created, error) {
	now := m.clock.Now().UTC()
	scopes, cidrs, err := m.validateCreateInput(input, now)
	if err != nil {
		return Created{}, err
	}
	version, pepper, err := m.keys.CurrentHMACKey(ctx)
	if err != nil || !validPepper(version, pepper) {
		return Created{}, ErrUnavailable
	}
	pepperCopy := append([]byte(nil), pepper...)
	defer clear(pepperCopy)

	prefixRandom := make([]byte, 9)
	secretRandom := make([]byte, 32)
	if _, err := io.ReadFull(m.random, prefixRandom); err != nil {
		return Created{}, ErrUnavailable
	}
	if _, err := io.ReadFull(m.random, secretRandom); err != nil {
		clear(prefixRandom)
		return Created{}, ErrUnavailable
	}
	visiblePrefix := formatPrefix + base64.RawURLEncoding.EncodeToString(prefixRandom)
	plaintext := visiblePrefix + "_" + base64.RawURLEncoding.EncodeToString(secretRandom)
	clear(prefixRandom)
	clear(secretRandom)
	digest := computeDigest(pepperCopy, plaintext)
	record := Record{
		ID:                         input.ID,
		TenantID:                   input.TenantID,
		PrincipalID:                input.PrincipalID,
		VisiblePrefix:              visiblePrefix,
		Digest:                     digest,
		HMACKeyVersion:             version,
		Scopes:                     scopes,
		IPAllowlist:                cidrs,
		CreatedAt:                  now,
		ExpiresAt:                  copyTime(input.ExpiresAt),
		SendAuthorizationExpiresAt: copyTime(input.SendAuthorizationExpiresAt),
		SendAuthorizationSessionID: input.SendAuthorizationSessionID,
	}
	if err := m.repository.Create(ctx, record); err != nil {
		clear(digest)
		if errors.Is(err, ErrAlreadyRevealed) || errors.Is(err, ErrIdempotencyConflict) {
			return Created{}, err
		}
		return Created{}, ErrUnavailable
	}
	return Created{
		VisiblePrefix: visiblePrefix,
		Secret:        &OneTimeSecret{value: []byte(plaintext)},
	}, nil
}

type AuthenticateRequest struct {
	Plaintext                 string
	RemoteAddress             netip.Addr
	RequiredScope             string
	RequiresSendAuthorization bool
}

type Authentication struct {
	Principal platformauth.Principal
	TenantID  string
	KeyID     string
	Scopes    []string
}

// Authenticate derives tenant identity exclusively from the stored key record.
func (m *Manager) Authenticate(ctx context.Context, request AuthenticateRequest) (Authentication, error) {
	if len(request.Plaintext) > m.maxKeyBytes || len(request.Plaintext) < 1 || !request.RemoteAddress.IsValid() {
		return Authentication{}, ErrUnauthorized
	}
	if _, allowed := m.allowed[request.RequiredScope]; !allowed {
		return Authentication{}, ErrUnauthorized
	}
	visiblePrefix, ok := parsePlaintext(request.Plaintext)
	if !ok {
		return Authentication{}, ErrUnauthorized
	}
	record, err := m.repository.FindByVisiblePrefix(ctx, visiblePrefix)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Authentication{}, ErrUnauthorized
		}
		return Authentication{}, ErrUnavailable
	}
	if err := m.validateStoredRecord(record, visiblePrefix); err != nil {
		return Authentication{}, ErrUnauthorized
	}
	pepper, err := m.keys.HMACKey(ctx, record.HMACKeyVersion)
	if err != nil || !validPepper(record.HMACKeyVersion, pepper) {
		return Authentication{}, ErrUnavailable
	}
	pepperCopy := append([]byte(nil), pepper...)
	digest := computeDigest(pepperCopy, request.Plaintext)
	clear(pepperCopy)
	matched := subtle.ConstantTimeCompare(digest, record.Digest) == 1
	clear(digest)
	if !matched {
		return Authentication{}, ErrUnauthorized
	}

	now := m.clock.Now().UTC()
	if record.RevokedAt != nil || expired(record.ExpiresAt, now) ||
		!hasExactScope(record.Scopes, request.RequiredScope) ||
		!addressAllowed(record.IPAllowlist, request.RemoteAddress) {
		return Authentication{}, ErrUnauthorized
	}
	_, isSendScope := m.sendScopes[request.RequiredScope]
	if request.RequiresSendAuthorization || isSendScope {
		if record.SendAuthorizationExpiresAt == nil || expired(record.SendAuthorizationExpiresAt, now) {
			return Authentication{}, ErrUnauthorized
		}
	}
	if err := m.repository.MarkLastUsed(ctx, record.ID, now, request.RemoteAddress.Unmap()); err != nil {
		return Authentication{}, ErrUnavailable
	}
	principal := platformauth.Principal{
		SubjectID:       record.PrincipalID,
		Kind:            platformauth.PrincipalServiceAccount,
		Issuer:          "api-key",
		AuthenticatedAt: now,
	}
	if err := principal.Validate(); err != nil {
		return Authentication{}, ErrUnauthorized
	}
	return Authentication{
		Principal: principal,
		TenantID:  record.TenantID,
		KeyID:     record.ID,
		Scopes:    append([]string(nil), record.Scopes...),
	}, nil
}

func (m *Manager) validateCreateInput(input CreateInput, now time.Time) ([]string, []netip.Prefix, error) {
	if !validID(input.ID) || !validID(input.TenantID) || !validID(input.PrincipalID) {
		return nil, nil, ErrInvalidInput
	}
	if len(input.Scopes) < 1 || len(input.Scopes) > maximumScopes {
		return nil, nil, ErrInvalidInput
	}
	scopes := append([]string(nil), input.Scopes...)
	sort.Strings(scopes)
	for index, scope := range scopes {
		if _, ok := m.allowed[scope]; !ok || (index > 0 && scopes[index-1] == scope) {
			return nil, nil, ErrInvalidInput
		}
	}
	if expired(input.ExpiresAt, now) || expired(input.SendAuthorizationExpiresAt, now) {
		return nil, nil, ErrInvalidInput
	}
	needsSendAuthorization := false
	for _, scope := range scopes {
		if _, ok := m.sendScopes[scope]; ok {
			needsSendAuthorization = true
		}
	}
	if needsSendAuthorization && (input.SendAuthorizationExpiresAt == nil || !validID(input.SendAuthorizationSessionID)) {
		return nil, nil, ErrInvalidInput
	}
	if !needsSendAuthorization && (input.SendAuthorizationExpiresAt != nil || input.SendAuthorizationSessionID != "") {
		return nil, nil, ErrInvalidInput
	}
	if input.ExpiresAt != nil && input.SendAuthorizationExpiresAt != nil && input.SendAuthorizationExpiresAt.After(*input.ExpiresAt) {
		return nil, nil, ErrInvalidInput
	}
	if len(input.IPAllowlist) > maximumCIDRs {
		return nil, nil, ErrInvalidInput
	}
	cidrs := make([]netip.Prefix, len(input.IPAllowlist))
	for index, cidr := range input.IPAllowlist {
		if !cidr.IsValid() {
			return nil, nil, ErrInvalidInput
		}
		cidrs[index] = cidr.Masked()
	}
	return scopes, cidrs, nil
}

func (m *Manager) validateStoredRecord(record Record, prefix string) error {
	if !validID(record.ID) || !validID(record.TenantID) || !validID(record.PrincipalID) ||
		record.VisiblePrefix != prefix || len(record.Digest) != sha256.Size || record.HMACKeyVersion < 1 ||
		len(record.Scopes) < 1 || len(record.Scopes) > maximumScopes || len(record.IPAllowlist) > maximumCIDRs {
		return ErrUnauthorized
	}
	seen := make(map[string]struct{}, len(record.Scopes))
	for _, scope := range record.Scopes {
		if _, allowed := m.allowed[scope]; !allowed {
			return ErrUnauthorized
		}
		if _, duplicate := seen[scope]; duplicate {
			return ErrUnauthorized
		}
		seen[scope] = struct{}{}
	}
	hasSendScope := false
	for scope := range seen {
		if _, sendScope := m.sendScopes[scope]; sendScope {
			hasSendScope = true
			break
		}
	}
	if hasSendScope != (record.SendAuthorizationExpiresAt != nil && validID(record.SendAuthorizationSessionID)) {
		return ErrUnauthorized
	}
	if !hasSendScope && (record.SendAuthorizationExpiresAt != nil || record.SendAuthorizationSessionID != "") {
		return ErrUnauthorized
	}
	for _, cidr := range record.IPAllowlist {
		if !cidr.IsValid() {
			return ErrUnauthorized
		}
	}
	return nil
}

func parsePlaintext(plaintext string) (string, bool) {
	const visiblePrefixLength = len(formatPrefix) + 12
	const plaintextLength = visiblePrefixLength + 1 + 43
	if len(plaintext) != plaintextLength || !strings.HasPrefix(plaintext, formatPrefix) || plaintext[visiblePrefixLength] != '_' {
		return "", false
	}
	encodedPrefix := plaintext[len(formatPrefix):visiblePrefixLength]
	encodedSecret := plaintext[visiblePrefixLength+1:]
	prefixBytes, err := base64.RawURLEncoding.Strict().DecodeString(encodedPrefix)
	if err != nil || len(prefixBytes) != 9 {
		return "", false
	}
	secretBytes, err := base64.RawURLEncoding.Strict().DecodeString(encodedSecret)
	if err != nil || len(secretBytes) != 32 {
		return "", false
	}
	clear(prefixBytes)
	clear(secretBytes)
	return formatPrefix + encodedPrefix, true
}

func computeDigest(key []byte, plaintext string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(digestDomain))
	_, _ = mac.Write([]byte(plaintext))
	return mac.Sum(nil)
}

func validPepper(version int, key []byte) bool {
	return version > 0 && len(key) >= 32 && len(key) <= 256
}

func scopeSet(scopes []string, allowEmpty bool) (map[string]struct{}, error) {
	if (!allowEmpty && len(scopes) < 1) || len(scopes) > maximumScopes {
		return nil, ErrInvalidConfig
	}
	result := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		if !validScope(scope) {
			return nil, ErrInvalidConfig
		}
		if _, duplicate := result[scope]; duplicate {
			return nil, ErrInvalidConfig
		}
		result[scope] = struct{}{}
	}
	return result, nil
}

func validScope(scope string) bool {
	if len(scope) < 3 || len(scope) > 128 || scope[0] == '.' || scope[len(scope)-1] == '.' {
		return false
	}
	for _, character := range scope {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validID(value string) bool {
	return len(value) >= 1 && len(value) <= 128 && !strings.ContainsAny(value, "\x00\r\n\t ")
}

func expired(expiry *time.Time, now time.Time) bool {
	return expiry != nil && !now.Before(expiry.UTC())
}

func hasExactScope(scopes []string, required string) bool {
	for _, scope := range scopes {
		if scope == required {
			return true
		}
	}
	return false
}

func addressAllowed(allowlist []netip.Prefix, address netip.Addr) bool {
	if len(allowlist) == 0 {
		return true
	}
	address = address.Unmap()
	for _, cidr := range allowlist {
		if cidr.Masked().Contains(address) {
			return true
		}
	}
	return false
}

func copyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := value.UTC()
	return &copy
}

var _ fmt.Stringer = (*OneTimeSecret)(nil)
