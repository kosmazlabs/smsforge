package jwt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
)

var (
	ErrMalformedToken   = errors.New("malformed access token")
	ErrInvalidSignature = errors.New("invalid access token signature")
	ErrInvalidClaims    = errors.New("invalid access token claims")
	ErrUnknownKID       = errors.New("unknown signing key")
	ErrJWKSUnavailable  = errors.New("signing keys unavailable")
	ErrInvalidConfig    = errors.New("invalid JWT verifier configuration")
)

const (
	defaultHTTPTimeout       = 3 * time.Second
	defaultClockSkew         = 30 * time.Second
	defaultCacheTTL          = 5 * time.Minute
	defaultUnknownKIDBackoff = time.Second
	defaultMaxTokenBytes     = 16 << 10
	defaultMaxHeaderBytes    = 4 << 10
	defaultMaxClaimsBytes    = 12 << 10
	defaultMaxJWKSBytes      = 1 << 20
	defaultMaxKeys           = 32
)

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type Config struct {
	Issuer      string
	Audience    string
	JWKSURL     string
	Production  bool
	Transport   http.RoundTripper
	Clock       Clock
	HTTPTimeout time.Duration
	ClockSkew   time.Duration
	CacheTTL    time.Duration

	UnknownKIDRefreshInterval time.Duration
	MaxTokenBytes             int
	MaxHeaderBytes            int
	MaxClaimsBytes            int
	MaxJWKSBytes              int64
	MaxKeys                   int
}

// Claims is the small verified projection required by the platform. Arbitrary
// JWT metadata and tenant claims are intentionally not exposed.
type Claims struct {
	Subject            string
	Issuer             string
	Audience           string
	AuthenticatorLevel string
	ExpiresAt          time.Time
	NotBefore          *time.Time
	IssuedAt           *time.Time
	SessionID          string
}

type Verifier struct {
	issuer     string
	audience   string
	jwksURL    string
	client     *http.Client
	clock      Clock
	clockSkew  time.Duration
	cacheTTL   time.Duration
	refreshGap time.Duration
	maxToken   int
	maxHeader  int
	maxClaims  int
	maxJWKS    int64
	maxKeys    int

	mu          sync.Mutex
	keys        map[string]*ecdsa.PublicKey
	expiresAt   time.Time
	lastAttempt time.Time
	lastErr     error
	refreshDone chan struct{}
}

func New(config Config) (*Verifier, error) {
	applyDefaults(&config)
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	transport := config.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	clock := config.Clock
	if clock == nil {
		clock = systemClock{}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   config.HTTPTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("JWKS redirects are disabled")
		},
	}
	return &Verifier{
		issuer:     config.Issuer,
		audience:   config.Audience,
		jwksURL:    config.JWKSURL,
		client:     client,
		clock:      clock,
		clockSkew:  config.ClockSkew,
		cacheTTL:   config.CacheTTL,
		refreshGap: config.UnknownKIDRefreshInterval,
		maxToken:   config.MaxTokenBytes,
		maxHeader:  config.MaxHeaderBytes,
		maxClaims:  config.MaxClaimsBytes,
		maxJWKS:    config.MaxJWKSBytes,
		maxKeys:    config.MaxKeys,
	}, nil
}

func applyDefaults(config *Config) {
	if config.HTTPTimeout == 0 {
		config.HTTPTimeout = defaultHTTPTimeout
	}
	if config.ClockSkew == 0 {
		config.ClockSkew = defaultClockSkew
	}
	if config.CacheTTL == 0 {
		config.CacheTTL = defaultCacheTTL
	}
	if config.UnknownKIDRefreshInterval == 0 {
		config.UnknownKIDRefreshInterval = defaultUnknownKIDBackoff
	}
	if config.MaxTokenBytes == 0 {
		config.MaxTokenBytes = defaultMaxTokenBytes
	}
	if config.MaxHeaderBytes == 0 {
		config.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	if config.MaxClaimsBytes == 0 {
		config.MaxClaimsBytes = defaultMaxClaimsBytes
	}
	if config.MaxJWKSBytes == 0 {
		config.MaxJWKSBytes = defaultMaxJWKSBytes
	}
	if config.MaxKeys == 0 {
		config.MaxKeys = defaultMaxKeys
	}
}

func validateConfig(config Config) error {
	if len(config.Issuer) < 1 || len(config.Issuer) > 2048 || strings.ContainsAny(config.Issuer, "\r\n") {
		return fmt.Errorf("%w: issuer", ErrInvalidConfig)
	}
	issuerURL, err := url.Parse(config.Issuer)
	if err != nil || issuerURL.Host == "" || issuerURL.User != nil || issuerURL.Fragment != "" || issuerURL.RawQuery != "" ||
		(issuerURL.Scheme != "https" && issuerURL.Scheme != "http") || issuerURL.String() != config.Issuer {
		return fmt.Errorf("%w: issuer URL", ErrInvalidConfig)
	}
	if config.Production && issuerURL.Scheme != "https" {
		return fmt.Errorf("%w: production issuer must use HTTPS", ErrInvalidConfig)
	}
	if len(config.Audience) < 1 || len(config.Audience) > 256 || strings.ContainsAny(config.Audience, "\x00\r\n") {
		return fmt.Errorf("%w: audience", ErrInvalidConfig)
	}
	parsed, err := url.Parse(config.JWKSURL)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return fmt.Errorf("%w: JWKS URL", ErrInvalidConfig)
	}
	if config.Production && parsed.Scheme != "https" {
		return fmt.Errorf("%w: production JWKS URL must use HTTPS", ErrInvalidConfig)
	}
	if config.HTTPTimeout <= 0 || config.HTTPTimeout > 10*time.Second {
		return fmt.Errorf("%w: HTTP timeout", ErrInvalidConfig)
	}
	if config.ClockSkew < 0 || config.ClockSkew > 5*time.Minute {
		return fmt.Errorf("%w: clock skew", ErrInvalidConfig)
	}
	if config.CacheTTL <= 0 || config.CacheTTL > 24*time.Hour {
		return fmt.Errorf("%w: cache TTL", ErrInvalidConfig)
	}
	if config.UnknownKIDRefreshInterval <= 0 || config.UnknownKIDRefreshInterval > time.Minute {
		return fmt.Errorf("%w: unknown kid refresh interval", ErrInvalidConfig)
	}
	if config.MaxTokenBytes < 256 || config.MaxTokenBytes > 64<<10 ||
		config.MaxHeaderBytes < 64 || config.MaxHeaderBytes > 16<<10 ||
		config.MaxClaimsBytes < 128 || config.MaxClaimsBytes > 48<<10 ||
		config.MaxJWKSBytes < 1024 || config.MaxJWKSBytes > 8<<20 ||
		config.MaxKeys < 1 || config.MaxKeys > 256 {
		return fmt.Errorf("%w: size bounds", ErrInvalidConfig)
	}
	return nil
}

// Verify authenticates a compact JWT and returns a tenant-neutral principal.
func (v *Verifier) Verify(ctx context.Context, token string) (platformauth.Principal, Claims, error) {
	headerPart, claimsPart, signaturePart, err := splitCompact(token, v.maxToken)
	if err != nil {
		return platformauth.Principal{}, Claims{}, err
	}
	headerBytes, err := decodeSegment(headerPart, v.maxHeader)
	if err != nil {
		return platformauth.Principal{}, Claims{}, ErrMalformedToken
	}
	claimsBytes, err := decodeSegment(claimsPart, v.maxClaims)
	if err != nil {
		return platformauth.Principal{}, Claims{}, ErrMalformedToken
	}
	header, err := parseHeader(headerBytes)
	if err != nil {
		return platformauth.Principal{}, Claims{}, err
	}
	claims, err := v.parseClaims(claimsBytes)
	if err != nil {
		return platformauth.Principal{}, Claims{}, err
	}

	key, err := v.keyFor(ctx, header.kid)
	if err != nil {
		return platformauth.Principal{}, Claims{}, err
	}
	const coordinateBytes = 32
	signature, err := decodeSegment(signaturePart, 2*coordinateBytes)
	if err != nil || len(signature) != 2*coordinateBytes {
		return platformauth.Principal{}, Claims{}, ErrInvalidSignature
	}
	digest := sha256.Sum256([]byte(headerPart + "." + claimsPart))
	r := new(big.Int).SetBytes(signature[:coordinateBytes])
	s := new(big.Int).SetBytes(signature[coordinateBytes:])
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(key.Params().N) >= 0 || s.Cmp(key.Params().N) >= 0 ||
		!ecdsa.Verify(key, digest[:], r, s) {
		return platformauth.Principal{}, Claims{}, ErrInvalidSignature
	}

	principal := platformauth.Principal{
		SubjectID:       claims.Subject,
		Kind:            platformauth.PrincipalUser,
		Issuer:          claims.Issuer,
		AuthSessionID:   claims.SessionID,
		AuthenticatedAt: v.clock.Now().UTC(),
	}
	if err := principal.Validate(); err != nil {
		return platformauth.Principal{}, Claims{}, ErrInvalidClaims
	}
	return principal, claims, nil
}

type joseHeader struct{ kid string }

func parseHeader(data []byte) (joseHeader, error) {
	object, err := decodeObject(data)
	if err != nil {
		return joseHeader{}, ErrMalformedToken
	}
	if len(object) > 8 {
		return joseHeader{}, ErrMalformedToken
	}
	alg, ok := exactString(object["alg"])
	if !ok || alg != "ES256" {
		return joseHeader{}, ErrMalformedToken
	}
	kid, ok := exactString(object["kid"])
	if !ok || !validKID(kid) {
		return joseHeader{}, ErrMalformedToken
	}
	if raw, exists := object["typ"]; exists {
		typ, ok := exactString(raw)
		if !ok || typ != "JWT" {
			return joseHeader{}, ErrMalformedToken
		}
	}
	for _, forbidden := range []string{"jku", "jwk", "x5u", "x5c", "crit"} {
		if _, exists := object[forbidden]; exists {
			return joseHeader{}, ErrMalformedToken
		}
	}
	return joseHeader{kid: kid}, nil
}

func (v *Verifier) parseClaims(data []byte) (Claims, error) {
	object, err := decodeObject(data)
	if err != nil || len(object) > 64 {
		return Claims{}, ErrInvalidClaims
	}
	issuer, ok := exactString(object["iss"])
	if !ok || issuer != v.issuer {
		return Claims{}, ErrInvalidClaims
	}
	subject, ok := exactString(object["sub"])
	if !ok || !validSubject(subject) {
		return Claims{}, ErrInvalidClaims
	}
	audience, ok := exactAudience(object["aud"])
	if !ok || audience != v.audience {
		return Claims{}, ErrInvalidClaims
	}
	expiresAt, ok := numericDate(object["exp"])
	if !ok {
		return Claims{}, ErrInvalidClaims
	}
	now := v.clock.Now().UTC()
	if !now.Before(expiresAt.Add(v.clockSkew)) {
		return Claims{}, ErrInvalidClaims
	}

	claims := Claims{Subject: subject, Issuer: issuer, Audience: audience, ExpiresAt: expiresAt}
	if raw, exists := object["aal"]; exists {
		value, ok := exactString(raw)
		if !ok || (value != "aal1" && value != "aal2") {
			return Claims{}, ErrInvalidClaims
		}
		claims.AuthenticatorLevel = value
	} else {
		// Supabase documents JWTs without an aal claim as AAL1.  Preserve that
		// compatibility while allowing session exchange to require exact AAL2.
		claims.AuthenticatorLevel = "aal1"
	}
	if raw, exists := object["nbf"]; exists {
		value, ok := numericDate(raw)
		if !ok || now.Add(v.clockSkew).Before(value) {
			return Claims{}, ErrInvalidClaims
		}
		claims.NotBefore = &value
	}
	if raw, exists := object["iat"]; exists {
		value, ok := numericDate(raw)
		if !ok || now.Add(v.clockSkew).Before(value) || !value.Before(expiresAt) {
			return Claims{}, ErrInvalidClaims
		}
		claims.IssuedAt = &value
	}
	if raw, exists := object["session_id"]; exists {
		value, ok := exactString(raw)
		if !ok || len(value) > 256 || strings.ContainsAny(value, "\x00\r\n\t ") {
			return Claims{}, ErrInvalidClaims
		}
		claims.SessionID = value
	}
	return claims, nil
}

func splitCompact(token string, maximum int) (string, string, string, error) {
	if len(token) < 1 || len(token) > maximum || strings.TrimSpace(token) != token {
		return "", "", "", ErrMalformedToken
	}
	if strings.Count(token, ".") != 2 {
		return "", "", "", ErrMalformedToken
	}
	parts := strings.Split(token, ".")
	if parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", ErrMalformedToken
	}
	return parts[0], parts[1], parts[2], nil
}

func decodeSegment(segment string, maximum int) ([]byte, error) {
	if len(segment) > base64.RawURLEncoding.EncodedLen(maximum) {
		return nil, ErrMalformedToken
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil || len(decoded) > maximum {
		return nil, ErrMalformedToken
	}
	return decoded, nil
}

func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.New("expected JSON object")
	}
	result := make(map[string]json.RawMessage)
	for decoder.More() {
		nameToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := nameToken.(string)
		if !ok {
			return nil, errors.New("invalid JSON member")
		}
		if _, duplicate := result[name]; duplicate {
			return nil, errors.New("duplicate JSON member")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		result[name] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return nil, errors.New("unterminated JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON data")
	}
	return result, nil
}

func exactString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var result string
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", false
	}
	return result, true
}

func exactAudience(raw json.RawMessage) (string, bool) {
	if value, ok := exactString(raw); ok {
		return value, true
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil || len(values) != 1 {
		return "", false
	}
	return values[0], true
}

func numericDate(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 {
		return time.Time{}, false
	}
	text := string(raw)
	if strings.ContainsAny(text, ".eE+-") && !strings.HasPrefix(text, "-") {
		return time.Time{}, false
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil || seconds < 0 || seconds > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0).UTC(), true
}

func validSubject(subject string) bool {
	return len(subject) >= 1 && len(subject) <= 128 && !strings.ContainsAny(subject, "\x00\r\n\t ")
}

func validKID(kid string) bool {
	if len(kid) < 1 || len(kid) > 128 {
		return false
	}
	for _, character := range kid {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

func (v *Verifier) keyFor(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	for {
		now := v.clock.Now().UTC()
		v.mu.Lock()
		key, found := v.keys[kid]
		fresh := len(v.keys) > 0 && now.Before(v.expiresAt)
		lastAttempt := v.lastAttempt
		lastErr := v.lastErr
		inFlight := v.refreshDone
		v.mu.Unlock()
		if found && fresh {
			return key, nil
		}
		// Unknown-kid callers that arrive during a refresh join it before the
		// negative-refresh cooldown is evaluated.
		if inFlight != nil {
			select {
			case <-ctx.Done():
				return nil, errors.Join(ErrJWKSUnavailable, ctx.Err())
			case <-inFlight:
				continue
			}
		}
		if fresh && !lastAttempt.IsZero() && now.Sub(lastAttempt) < v.refreshGap {
			return nil, ErrUnknownKID
		}
		if !fresh && lastErr != nil && !lastAttempt.IsZero() && now.Sub(lastAttempt) < v.refreshGap {
			return nil, ErrJWKSUnavailable
		}
		if err := v.refresh(ctx, fresh); err != nil {
			return nil, err
		}
		// Re-evaluate the atomic replacement. If the requested key is still
		// absent, the refresh cooldown will return ErrUnknownKID.
	}
}

func (v *Verifier) refresh(ctx context.Context, force bool) error {
	v.mu.Lock()
	if !force && len(v.keys) > 0 && v.clock.Now().UTC().Before(v.expiresAt) {
		v.mu.Unlock()
		return nil
	}
	if v.refreshDone != nil {
		done := v.refreshDone
		v.mu.Unlock()
		select {
		case <-ctx.Done():
			return errors.Join(ErrJWKSUnavailable, ctx.Err())
		case <-done:
		}
		v.mu.Lock()
		err := v.lastErr
		v.mu.Unlock()
		if err != nil {
			return ErrJWKSUnavailable
		}
		return nil
	}
	done := make(chan struct{})
	v.refreshDone = done
	v.lastAttempt = v.clock.Now().UTC()
	v.mu.Unlock()

	keys, err := v.fetch(ctx)
	v.mu.Lock()
	if err == nil {
		v.keys = keys
		v.expiresAt = v.clock.Now().UTC().Add(v.cacheTTL)
		v.lastErr = nil
	} else {
		v.lastErr = err
	}
	v.refreshDone = nil
	close(done)
	v.mu.Unlock()
	if err != nil {
		return ErrJWKSUnavailable
	}
	return nil
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json, application/jwk-set+json")
	response, err := v.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("unexpected JWKS response")
	}
	if response.ContentLength > v.maxJWKS {
		return nil, errors.New("JWKS response too large")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, v.maxJWKS+1))
	if err != nil || int64(len(body)) > v.maxJWKS {
		return nil, errors.New("invalid JWKS response")
	}
	return parseJWKS(body, v.maxKeys)
}

func parseJWKS(data []byte, maximumKeys int) (map[string]*ecdsa.PublicKey, error) {
	object, err := decodeObject(data)
	if err != nil {
		return nil, err
	}
	var keyObjects []json.RawMessage
	if err := json.Unmarshal(object["keys"], &keyObjects); err != nil || len(keyObjects) < 1 || len(keyObjects) > maximumKeys {
		return nil, errors.New("invalid JWKS keys")
	}
	result := make(map[string]*ecdsa.PublicKey)
	seen := make(map[string]struct{})
	for _, encoded := range keyObjects {
		fields, err := decodeObject(encoded)
		if err != nil {
			return nil, err
		}
		kid, ok := exactString(fields["kid"])
		if !ok || !validKID(kid) {
			return nil, errors.New("invalid JWKS kid")
		}
		if _, duplicate := seen[kid]; duplicate {
			return nil, errors.New("duplicate JWKS kid")
		}
		seen[kid] = struct{}{}
		keyType, ok := exactString(fields["kty"])
		if !ok {
			return nil, errors.New("invalid JWKS key type")
		}
		if keyType != "EC" {
			continue
		}
		algorithm, ok := exactString(fields["alg"])
		if !ok || algorithm != "ES256" {
			continue
		}
		if raw, exists := fields["use"]; exists {
			usage, ok := exactString(raw)
			if !ok || usage != "sig" {
				continue
			}
		}
		curve, ok := exactString(fields["crv"])
		if !ok || curve != "P-256" {
			continue
		}
		x, ok := exactString(fields["x"])
		if !ok {
			return nil, errors.New("invalid EC x coordinate")
		}
		y, ok := exactString(fields["y"])
		if !ok {
			return nil, errors.New("invalid EC y coordinate")
		}
		publicKey, err := ecP256Key(x, y)
		if err != nil {
			return nil, err
		}
		result[kid] = publicKey
	}
	if len(result) == 0 {
		return nil, errors.New("JWKS contains no ES256 keys")
	}
	return result, nil
}

func ecP256Key(encodedX, encodedY string) (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.Strict().DecodeString(encodedX)
	if err != nil || len(xBytes) != 32 {
		return nil, errors.New("invalid EC x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.Strict().DecodeString(encodedY)
	if err != nil || len(yBytes) != 32 {
		return nil, errors.New("invalid EC y coordinate")
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	curve := elliptic.P256()
	if x.Sign() <= 0 || y.Sign() <= 0 || !curve.IsOnCurve(x, y) {
		return nil, errors.New("invalid P-256 public key")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}
