package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
)

var (
	ErrInvalidConfig = errors.New("invalid session configuration")
	ErrInvalidInput  = errors.New("invalid session input")
	ErrUnauthorized  = errors.New("session unauthorized")
	ErrCSRF          = errors.New("CSRF validation failed")
	ErrUnavailable   = errors.New("session service unavailable")
	ErrNotFound      = errors.New("session not found")
)

const (
	defaultCookieName = "__Host-sms_session"
	defaultTTL        = 8 * time.Hour
	maximumTTL        = 24 * time.Hour
	tokenBytes        = 32
	tokenLength       = 43
	sessionHashDomain = "sms-platform/bff-session/v1\x00"
	csrfHashDomain    = "sms-platform/csrf/v1\x00"
	maximumOrigins    = 32
)

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Repository implementations must make Rotate atomic: exactly one concurrent
// replacement of an active old hash may succeed.
type Repository interface {
	Create(ctx context.Context, record Record) error
	FindBySessionHash(ctx context.Context, hash [sha256.Size]byte) (Record, error)
	Rotate(ctx context.Context, oldHash [sha256.Size]byte, replacement Record) error
	Revoke(ctx context.Context, hash [sha256.Size]byte, revokedAt time.Time, reason string) error
	RevokeSubject(ctx context.Context, subjectID string, revokedAt time.Time, reason string) error
}

// Record contains no browser credential plaintext and deliberately contains no
// tenant identifier. Tenant authorization remains a fresh IAM membership lookup.
type Record struct {
	SessionHash   [sha256.Size]byte
	CSRFHash      [sha256.Size]byte
	SubjectID     string
	AuthSessionID string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	RevokedAt     *time.Time
}

type Config struct {
	Repository     Repository
	Clock          Clock
	Random         io.Reader
	TTL            time.Duration
	CookieName     string
	SameSite       http.SameSite
	AllowedOrigins []string
	Production     bool
}

type Manager struct {
	repository Repository
	clock      Clock
	random     io.Reader
	ttl        time.Duration
	cookieName string
	sameSite   http.SameSite
	origins    map[string]struct{}
}

func New(config Config) (*Manager, error) {
	if config.Repository == nil {
		return nil, ErrInvalidConfig
	}
	if config.Clock == nil {
		config.Clock = systemClock{}
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	if config.TTL == 0 {
		config.TTL = defaultTTL
	}
	if config.TTL <= 0 || config.TTL > maximumTTL {
		return nil, ErrInvalidConfig
	}
	if config.CookieName == "" {
		config.CookieName = defaultCookieName
	}
	if !strings.HasPrefix(config.CookieName, "__Host-") || !validCookieName(config.CookieName) {
		return nil, ErrInvalidConfig
	}
	if config.SameSite == 0 {
		config.SameSite = http.SameSiteStrictMode
	}
	if config.SameSite != http.SameSiteStrictMode && config.SameSite != http.SameSiteLaxMode {
		return nil, ErrInvalidConfig
	}
	if len(config.AllowedOrigins) < 1 || len(config.AllowedOrigins) > maximumOrigins {
		return nil, ErrInvalidConfig
	}
	origins := make(map[string]struct{}, len(config.AllowedOrigins))
	for _, origin := range config.AllowedOrigins {
		if !validOrigin(origin, config.Production) {
			return nil, ErrInvalidConfig
		}
		if _, duplicate := origins[origin]; duplicate {
			return nil, ErrInvalidConfig
		}
		origins[origin] = struct{}{}
	}
	return &Manager{
		repository: config.Repository,
		clock:      config.Clock,
		random:     config.Random,
		ttl:        config.TTL,
		cookieName: config.CookieName,
		sameSite:   config.SameSite,
		origins:    origins,
	}, nil
}

type CreateInput struct {
	SubjectID     string
	AuthSessionID string
}

// Credentials remains process-local and is never accepted by Repository.
// Formatting methods redact both token values.
type Credentials struct {
	sessionToken string
	csrfToken    string
	expiresAt    time.Time
}

func (credentials Credentials) SessionToken() string { return credentials.sessionToken }
func (credentials Credentials) CSRFToken() string    { return credentials.csrfToken }
func (credentials Credentials) ExpiresAt() time.Time { return credentials.expiresAt }
func (Credentials) String() string                   { return "[REDACTED BFF CREDENTIALS]" }
func (Credentials) GoString() string                 { return "[REDACTED BFF CREDENTIALS]" }

func (m *Manager) Create(ctx context.Context, input CreateInput) (Credentials, error) {
	if !validID(input.SubjectID) || !validID(input.AuthSessionID) {
		return Credentials{}, ErrInvalidInput
	}
	credentials, record, err := m.issue(input, m.clock.Now().UTC())
	if err != nil {
		return Credentials{}, err
	}
	if err := m.repository.Create(ctx, record); err != nil {
		return Credentials{}, ErrUnavailable
	}
	return credentials, nil
}

func (m *Manager) Authenticate(ctx context.Context, sessionToken string) (platformauth.Principal, error) {
	record, err := m.activeRecord(ctx, sessionToken)
	if err != nil {
		return platformauth.Principal{}, err
	}
	principal := platformauth.Principal{
		SubjectID:       record.SubjectID,
		Kind:            platformauth.PrincipalUser,
		Issuer:          "bff-session",
		AuthSessionID:   record.AuthSessionID,
		AuthenticatedAt: m.clock.Now().UTC(),
	}
	if err := principal.Validate(); err != nil {
		return platformauth.Principal{}, ErrUnauthorized
	}
	return principal, nil
}

// ValidateMutation enforces an exact configured Origin and a session-bound
// CSRF token before returning an authenticated principal.
func (m *Manager) ValidateMutation(
	ctx context.Context,
	sessionToken string,
	csrfToken string,
	origin string,
) (platformauth.Principal, error) {
	if _, allowed := m.origins[origin]; !allowed {
		return platformauth.Principal{}, ErrCSRF
	}
	if !validToken(csrfToken) {
		return platformauth.Principal{}, ErrCSRF
	}
	record, err := m.activeRecord(ctx, sessionToken)
	if err != nil {
		return platformauth.Principal{}, err
	}
	csrfHash := tokenHash(csrfHashDomain, csrfToken)
	if subtle.ConstantTimeCompare(csrfHash[:], record.CSRFHash[:]) != 1 {
		return platformauth.Principal{}, ErrCSRF
	}
	principal := platformauth.Principal{
		SubjectID:       record.SubjectID,
		Kind:            platformauth.PrincipalUser,
		Issuer:          "bff-session",
		AuthSessionID:   record.AuthSessionID,
		AuthenticatedAt: m.clock.Now().UTC(),
	}
	if err := principal.Validate(); err != nil {
		return platformauth.Principal{}, ErrUnauthorized
	}
	return principal, nil
}

func (m *Manager) Rotate(ctx context.Context, currentSessionToken string) (Credentials, error) {
	record, err := m.activeRecord(ctx, currentSessionToken)
	if err != nil {
		return Credentials{}, err
	}
	now := m.clock.Now().UTC()
	replacementCredentials, replacementRecord, err := m.issue(CreateInput{
		SubjectID: record.SubjectID, AuthSessionID: record.AuthSessionID,
	}, now)
	if err != nil {
		return Credentials{}, err
	}
	oldHash := tokenHash(sessionHashDomain, currentSessionToken)
	if err := m.repository.Rotate(ctx, oldHash, replacementRecord); err != nil {
		if errors.Is(err, ErrNotFound) {
			return Credentials{}, ErrUnauthorized
		}
		return Credentials{}, ErrUnavailable
	}
	return replacementCredentials, nil
}

func (m *Manager) Revoke(ctx context.Context, sessionToken, reason string) error {
	if !validToken(sessionToken) || !validReason(reason) {
		return ErrInvalidInput
	}
	hash := tokenHash(sessionHashDomain, sessionToken)
	if err := m.repository.Revoke(ctx, hash, m.clock.Now().UTC(), reason); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrUnauthorized
		}
		return ErrUnavailable
	}
	return nil
}

func (m *Manager) RevokeSubject(ctx context.Context, subjectID, reason string) error {
	if !validID(subjectID) || !validReason(reason) {
		return ErrInvalidInput
	}
	if err := m.repository.RevokeSubject(ctx, subjectID, m.clock.Now().UTC(), reason); err != nil {
		return ErrUnavailable
	}
	return nil
}

// SessionCookie builds a __Host- cookie: Secure, HttpOnly, Path=/ and no Domain.
func (m *Manager) SessionCookie(credentials Credentials) (*http.Cookie, error) {
	if !validToken(credentials.sessionToken) || !credentials.expiresAt.After(m.clock.Now().UTC()) {
		return nil, ErrInvalidInput
	}
	// Tests and fake clocks are not necessarily wall-clock aligned.
	remaining := credentials.expiresAt.Sub(m.clock.Now().UTC())
	maxAge := int(remaining / time.Second)
	if maxAge < 1 {
		return nil, ErrInvalidInput
	}
	return &http.Cookie{
		Name:     m.cookieName,
		Value:    credentials.sessionToken,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: m.sameSite,
		Expires:  credentials.expiresAt,
		MaxAge:   maxAge,
	}, nil
}

func (m *Manager) ClearSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name:     m.cookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: m.sameSite,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
	}
}

// SetSensitiveResponseHeaders must be applied to login, refresh, session and
// CSRF responses so browser/intermediary caches cannot retain credentials.
func SetSensitiveResponseHeaders(header http.Header) {
	header.Set("Cache-Control", "no-store")
	header.Set("Pragma", "no-cache")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
}

func (m *Manager) activeRecord(ctx context.Context, sessionToken string) (Record, error) {
	if !validToken(sessionToken) {
		return Record{}, ErrUnauthorized
	}
	hash := tokenHash(sessionHashDomain, sessionToken)
	record, err := m.repository.FindBySessionHash(ctx, hash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Record{}, ErrUnauthorized
		}
		return Record{}, ErrUnavailable
	}
	now := m.clock.Now().UTC()
	if record.SessionHash != hash || record.CSRFHash == ([sha256.Size]byte{}) ||
		!validID(record.SubjectID) || !validID(record.AuthSessionID) ||
		record.CreatedAt.After(now) || !record.ExpiresAt.After(now) || record.RevokedAt != nil ||
		record.ExpiresAt.Sub(record.CreatedAt) > maximumTTL {
		return Record{}, ErrUnauthorized
	}
	return record, nil
}

func (m *Manager) issue(input CreateInput, now time.Time) (Credentials, Record, error) {
	sessionToken, err := randomToken(m.random)
	if err != nil {
		return Credentials{}, Record{}, ErrUnavailable
	}
	csrfToken, err := randomToken(m.random)
	if err != nil {
		return Credentials{}, Record{}, ErrUnavailable
	}
	expiresAt := now.Add(m.ttl)
	record := Record{
		SessionHash:   tokenHash(sessionHashDomain, sessionToken),
		CSRFHash:      tokenHash(csrfHashDomain, csrfToken),
		SubjectID:     input.SubjectID,
		AuthSessionID: input.AuthSessionID,
		CreatedAt:     now,
		ExpiresAt:     expiresAt,
	}
	return Credentials{sessionToken: sessionToken, csrfToken: csrfToken, expiresAt: expiresAt}, record, nil
}

func randomToken(random io.Reader) (string, error) {
	buffer := make([]byte, tokenBytes)
	if _, err := io.ReadFull(random, buffer); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buffer)
	clear(buffer)
	return token, nil
}

func validToken(token string) bool {
	if len(token) != tokenLength {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	valid := err == nil && len(decoded) == tokenBytes
	clear(decoded)
	return valid
}

func tokenHash(domain, token string) [sha256.Size]byte {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte(token))
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result
}

func validOrigin(origin string, production bool) bool {
	if len(origin) < 1 || len(origin) > 2048 || origin == "null" || origin == "*" || strings.ContainsAny(origin, "\r\n") {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Opaque != "" || parsed.Path != "" ||
		parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.String() != origin {
		return false
	}
	return !production || parsed.Scheme == "https"
}

func validCookieName(name string) bool {
	if len(name) > 128 {
		return false
	}
	for _, character := range name {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			continue
		}
		return false
	}
	return true
}

func validID(value string) bool {
	return len(value) >= 1 && len(value) <= 128 && !strings.ContainsAny(value, "\x00\r\n\t ")
}

func validReason(reason string) bool {
	return len(reason) >= 1 && len(reason) <= 256 && !strings.ContainsAny(reason, "\x00\r\n")
}

var _ fmt.Stringer = Credentials{}
