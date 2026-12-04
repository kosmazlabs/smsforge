package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type lockedClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *lockedClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *lockedClock) Advance(duration time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(duration)
	c.mu.Unlock()
}

type jwksFixture struct {
	mu       sync.RWMutex
	keys     map[string]*ecdsa.PublicKey
	requests atomic.Int64
	delay    time.Duration
	status   int
}

func (f *jwksFixture) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	f.requests.Add(1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.status != 0 && f.status != http.StatusOK {
		writer.WriteHeader(f.status)
		return
	}
	writer.Header().Set("Content-Type", "application/jwk-set+json")
	_, _ = writer.Write(jwksDocument(f.keys))
}

func (f *jwksFixture) Set(keys map[string]*ecdsa.PublicKey, status int) {
	f.mu.Lock()
	f.keys = keys
	f.status = status
	f.mu.Unlock()
}

func newTestVerifier(t *testing.T, fixture *jwksFixture, clock *lockedClock, serverURL string) *Verifier {
	t.Helper()
	verifier, err := New(Config{
		Issuer:                    "https://project.supabase.local/auth/v1",
		Audience:                  "authenticated",
		JWKSURL:                   serverURL,
		Clock:                     clock,
		CacheTTL:                  time.Minute,
		UnknownKIDRefreshInterval: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func validClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":        "https://project.supabase.local/auth/v1",
		"aud":        "authenticated",
		"sub":        "user-0001",
		"session_id": "session-0001",
		"aal":        "aal2",
		"iat":        now.Add(-time.Minute).Unix(),
		"nbf":        now.Add(-time.Minute).Unix(),
		"exp":        now.Add(time.Hour).Unix(),
	}
}

func TestVerifyValidES256TokenDoesNotExposeTenantClaim(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	clock := &lockedClock{now: now}
	key := mustECKey(t)
	fixture := &jwksFixture{keys: map[string]*ecdsa.PublicKey{"key-a": &key.PublicKey}}
	server := httptest.NewServer(fixture)
	defer server.Close()
	verifier := newTestVerifier(t, fixture, clock, server.URL)
	claims := validClaims(now)
	claims["tenant_id"] = "attacker-selected-tenant"
	claims["app_metadata"] = map[string]any{"permissions": []string{"platform.*"}}

	principal, verified, err := verifier.Verify(context.Background(), signToken(t, key, "key-a", "ES256", claims))
	if err != nil {
		t.Fatal(err)
	}
	if principal.SubjectID != "user-0001" || principal.AuthSessionID != "session-0001" {
		t.Fatalf("unexpected principal: %#v", principal)
	}
	if verified.Audience != "authenticated" || verified.AuthenticatorLevel != "aal2" || fixture.requests.Load() != 1 {
		t.Fatalf("unexpected claims or fetch count: %#v requests=%d", verified, fixture.requests.Load())
	}
}

func TestVerifyRejectsAlgorithmConfusionAndInjectedKeyReferences(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	clock := &lockedClock{now: now}
	key := mustECKey(t)
	fixture := &jwksFixture{keys: map[string]*ecdsa.PublicKey{"key-a": &key.PublicKey}}
	server := httptest.NewServer(fixture)
	defer server.Close()
	verifier := newTestVerifier(t, fixture, clock, server.URL)
	claims := validClaims(now)

	tests := map[string]string{
		"alg none":       compactRaw(t, map[string]any{"alg": "none", "kid": "key-a", "typ": "JWT"}, claims, []byte("none")),
		"HS confusion":   signToken(t, key, "key-a", "HS256", claims),
		"RS confusion":   signToken(t, key, "key-a", "RS256", claims),
		"missing kid":    compactRaw(t, map[string]any{"alg": "ES256", "typ": "JWT"}, claims, []byte("missing")),
		"injected jku":   compactRaw(t, map[string]any{"alg": "ES256", "kid": "key-a", "jku": "https://attacker.invalid/jwks"}, claims, []byte("jku")),
		"critical field": compactRaw(t, map[string]any{"alg": "ES256", "kid": "key-a", "crit": []string{"b64"}}, claims, []byte("crit")),
	}
	for name, token := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, err := verifier.Verify(context.Background(), token); err == nil {
				t.Fatal("confused token was accepted")
			}
		})
	}
	if fixture.requests.Load() != 0 {
		t.Fatalf("malformed JOSE headers must not trigger JWKS fetch, got %d", fixture.requests.Load())
	}
}

func TestVerifyRejectsInvalidRegisteredClaims(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	clock := &lockedClock{now: now}
	key := mustECKey(t)
	fixture := &jwksFixture{keys: map[string]*ecdsa.PublicKey{"key-a": &key.PublicKey}}
	server := httptest.NewServer(fixture)
	defer server.Close()
	verifier := newTestVerifier(t, fixture, clock, server.URL)

	tests := map[string]func(map[string]any){
		"expired":        func(c map[string]any) { c["exp"] = now.Add(-31 * time.Second).Unix() },
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://attacker.invalid" },
		"wrong audience": func(c map[string]any) { c["aud"] = "anon" },
		"extra audience": func(c map[string]any) { c["aud"] = []string{"authenticated", "anon"} },
		"future nbf":     func(c map[string]any) { c["nbf"] = now.Add(31 * time.Second).Unix() },
		"future iat":     func(c map[string]any) { c["iat"] = now.Add(31 * time.Second).Unix() },
		"iat after exp":  func(c map[string]any) { c["iat"] = now.Add(2 * time.Hour).Unix() },
		"missing exp":    func(c map[string]any) { delete(c, "exp") },
		"invalid aal":    func(c map[string]any) { c["aal"] = "aal3" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			claims := validClaims(now)
			mutate(claims)
			if _, _, err := verifier.Verify(context.Background(), signToken(t, key, "key-a", "ES256", claims)); err == nil {
				t.Fatal("invalid claims were accepted")
			}
		})
	}
}

func TestVerifyTreatsMissingAALAsAAL1(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	clock := &lockedClock{now: now}
	key := mustECKey(t)
	fixture := &jwksFixture{keys: map[string]*ecdsa.PublicKey{"key-a": &key.PublicKey}}
	server := httptest.NewServer(fixture)
	defer server.Close()
	verifier := newTestVerifier(t, fixture, clock, server.URL)
	claims := validClaims(now)
	delete(claims, "aal")
	_, verified, err := verifier.Verify(context.Background(), signToken(t, key, "key-a", "ES256", claims))
	if err != nil || verified.AuthenticatorLevel != "aal1" {
		t.Fatalf("missing aal did not map to aal1: claims=%#v err=%v", verified, err)
	}
}

func TestUnknownKIDRefreshIsSingleFlightAndSupportsRotation(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	clock := &lockedClock{now: now}
	keyA := mustECKey(t)
	keyB := mustECKey(t)
	fixture := &jwksFixture{keys: map[string]*ecdsa.PublicKey{"key-a": &keyA.PublicKey}}
	server := httptest.NewServer(fixture)
	defer server.Close()
	verifier := newTestVerifier(t, fixture, clock, server.URL)
	if _, _, err := verifier.Verify(context.Background(), signToken(t, keyA, "key-a", "ES256", validClaims(now))); err != nil {
		t.Fatal(err)
	}

	fixture.Set(map[string]*ecdsa.PublicKey{"key-b": &keyB.PublicKey}, http.StatusOK)
	fixture.delay = 40 * time.Millisecond
	clock.Advance(2 * time.Second)
	token := signToken(t, keyB, "key-b", "ES256", validClaims(now))
	const callers = 24
	start := make(chan struct{})
	errorsSeen := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, _, err := verifier.Verify(context.Background(), token)
			errorsSeen <- err
		}()
	}
	close(start)
	group.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Errorf("rotation verify failed: %v", err)
		}
	}
	if got := fixture.requests.Load(); got != 2 {
		t.Fatalf("expected initial and one rotation fetch, got %d", got)
	}
	if _, _, err := verifier.Verify(context.Background(), signToken(t, keyA, "key-a", "ES256", validClaims(now))); err == nil {
		t.Fatal("removed key remained usable after atomic JWKS replacement")
	}
}

func TestExpiredCacheFailsClosedWhenJWKSIsUnavailable(t *testing.T) {
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	clock := &lockedClock{now: now}
	key := mustECKey(t)
	fixture := &jwksFixture{keys: map[string]*ecdsa.PublicKey{"key-a": &key.PublicKey}}
	server := httptest.NewServer(fixture)
	defer server.Close()
	verifier := newTestVerifier(t, fixture, clock, server.URL)
	token := signToken(t, key, "key-a", "ES256", validClaims(now))
	if _, _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	fixture.Set(nil, http.StatusServiceUnavailable)
	clock.Advance(2 * time.Minute)
	if _, _, err := verifier.Verify(context.Background(), token); err == nil {
		t.Fatal("stale key was accepted during JWKS outage")
	}
}

func TestVerifierProductionAndBounds(t *testing.T) {
	if _, err := New(Config{Issuer: "https://auth.example", Audience: "authenticated", JWKSURL: "http://auth.example/jwks", Production: true}); err == nil {
		t.Fatal("production HTTP JWKS URL accepted")
	}
	if _, err := New(Config{Issuer: "http://auth.example", Audience: "authenticated", JWKSURL: "https://auth.example/jwks", Production: true}); err == nil {
		t.Fatal("production HTTP issuer accepted")
	}
	verifier, err := New(Config{Issuer: "https://auth.example", Audience: "authenticated", JWKSURL: "http://jwks.local"})
	if err != nil {
		t.Fatal(err)
	}
	oversized := strings.Repeat("a", verifier.maxToken+1)
	if _, _, err := verifier.Verify(context.Background(), oversized); err == nil {
		t.Fatal("oversized token accepted")
	}
}

func TestVerifierRejectsJWKSRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"keys":[]}`))
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL, http.StatusFound)
	}))
	defer redirect.Close()
	clock := &lockedClock{now: time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)}
	key := mustECKey(t)
	verifier, err := New(Config{Issuer: "https://auth.example", Audience: "authenticated", JWKSURL: redirect.URL, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	claims := validClaims(clock.Now())
	claims["iss"] = "https://auth.example"
	if _, _, err := verifier.Verify(context.Background(), signToken(t, key, "key-a", "ES256", claims)); err == nil {
		t.Fatal("redirected JWKS accepted")
	}
}

func TestParseJWKSAcceptsSupabaseES256AndIgnoresLegacySymmetricKey(t *testing.T) {
	t.Parallel()
	key := mustECKey(t)
	document, err := json.Marshal(map[string]any{"keys": []any{
		map[string]string{
			"kty": "oct", "kid": "legacy-hs256", "alg": "HS256", "use": "sig",
			"k": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		},
		ecJWK("session-es256", &key.PublicKey),
	}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := parseJWKS(document, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys["session-es256"] == nil {
		t.Fatalf("unexpected parsed keys: %#v", keys)
	}
}

func TestParseJWKSRejectsInvalidP256Coordinates(t *testing.T) {
	t.Parallel()
	key := mustECKey(t)
	jwk := ecJWK("session-es256", &key.PublicKey)
	jwk["y"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	document, err := json.Marshal(map[string]any{"keys": []any{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseJWKS(document, 8); err == nil {
		t.Fatal("off-curve P-256 key was accepted")
	}
}

func mustECKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signToken(t testing.TB, key *ecdsa.PrivateKey, kid, algorithm string, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": algorithm, "kid": kid, "typ": "JWT"}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	headerPart := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsPart := base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(headerPart + "." + claimsPart))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return headerPart + "." + claimsPart + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func compactRaw(t testing.TB, header, claims map[string]any, signature []byte) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + "." +
		base64.RawURLEncoding.EncodeToString(signature)
}

func jwksDocument(keys map[string]*ecdsa.PublicKey) []byte {
	objects := make([]map[string]string, 0, len(keys))
	for kid, key := range keys {
		objects = append(objects, ecJWK(kid, key))
	}
	document, _ := json.Marshal(map[string]any{"keys": objects})
	return document
}

func ecJWK(kid string, key *ecdsa.PublicKey) map[string]string {
	x := make([]byte, 32)
	y := make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	return map[string]string{
		"kty": "EC",
		"kid": kid,
		"alg": "ES256",
		"use": "sig",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(x),
		"y":   base64.RawURLEncoding.EncodeToString(y),
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func FuzzVerifierRejectsMalformedCompactTokens(f *testing.F) {
	f.Add("")
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIiwia2lkIjoieCJ9.e30.eA")
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"keys":[]}`)),
		}, nil
	})
	verifier, err := New(Config{
		Issuer:    "https://auth.example",
		Audience:  "authenticated",
		JWKSURL:   "http://jwks.local",
		Transport: transport,
		Clock:     &lockedClock{now: time.Unix(10, 0)},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, token string) {
		_, _, _ = verifier.Verify(context.Background(), token)
	})
}
