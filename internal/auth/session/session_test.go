package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type adjustableClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (clock *adjustableClock) Now() time.Time {
	clock.mu.RLock()
	defer clock.mu.RUnlock()
	return clock.now
}

func (clock *adjustableClock) Advance(duration time.Duration) {
	clock.mu.Lock()
	clock.now = clock.now.Add(duration)
	clock.mu.Unlock()
}

type memoryStore struct {
	mu      sync.Mutex
	records map[[32]byte]Record
	fail    error
}

func newMemoryStore() *memoryStore {
	return &memoryStore{records: make(map[[32]byte]Record)}
}

func (store *memoryStore) Create(_ context.Context, record Record) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.fail != nil {
		return store.fail
	}
	if _, exists := store.records[record.SessionHash]; exists {
		return errors.New("duplicate session")
	}
	store.records[record.SessionHash] = cloneRecord(record)
	return nil
}

func (store *memoryStore) FindBySessionHash(_ context.Context, hash [32]byte) (Record, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.fail != nil {
		return Record{}, store.fail
	}
	record, exists := store.records[hash]
	if !exists {
		return Record{}, ErrNotFound
	}
	return cloneRecord(record), nil
}

func (store *memoryStore) Rotate(_ context.Context, oldHash [32]byte, replacement Record) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.fail != nil {
		return store.fail
	}
	old, exists := store.records[oldHash]
	if !exists || old.RevokedAt != nil {
		return ErrNotFound
	}
	revokedAt := replacement.CreatedAt
	old.RevokedAt = &revokedAt
	store.records[oldHash] = old
	store.records[replacement.SessionHash] = cloneRecord(replacement)
	return nil
}

func (store *memoryStore) Revoke(_ context.Context, hash [32]byte, revokedAt time.Time, _ string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[hash]
	if !exists {
		return ErrNotFound
	}
	record.RevokedAt = copyTime(&revokedAt)
	store.records[hash] = record
	return nil
}

func (store *memoryStore) RevokeSubject(_ context.Context, subjectID string, revokedAt time.Time, _ string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	for hash, record := range store.records {
		if record.SubjectID == subjectID {
			record.RevokedAt = copyTime(&revokedAt)
			store.records[hash] = record
		}
	}
	return nil
}

func cloneRecord(record Record) Record {
	record.RevokedAt = copyTime(record.RevokedAt)
	return record
}

func copyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := value.UTC()
	return &copy
}

func newTestManager(t testing.TB) (*Manager, *memoryStore, *adjustableClock) {
	t.Helper()
	store := newMemoryStore()
	clock := &adjustableClock{now: time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)}
	manager, err := New(Config{
		Repository:     store,
		Clock:          clock,
		TTL:            2 * time.Hour,
		AllowedOrigins: []string{"https://panel.example.test", "https://operations.example.test:8443"},
		Production:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return manager, store, clock
}

func createSession(t testing.TB, manager *Manager, subject string) Credentials {
	t.Helper()
	credentials, err := manager.Create(context.Background(), CreateInput{SubjectID: subject, AuthSessionID: "supabase-session-1"})
	if err != nil {
		t.Fatal(err)
	}
	return credentials
}

func TestCreatePersistsHashesAndAuthenticatesTenantNeutralPrincipal(t *testing.T) {
	manager, store, _ := newTestManager(t)
	credentials := createSession(t, manager, "user-a")
	if fmt.Sprint(credentials) != "[REDACTED BFF CREDENTIALS]" {
		t.Fatal("credentials were printable")
	}
	if len(credentials.SessionToken()) != tokenLength || len(credentials.CSRFToken()) != tokenLength {
		t.Fatal("credential entropy encoding is invalid")
	}
	hash := tokenHash(sessionHashDomain, credentials.SessionToken())
	record, err := store.FindBySessionHash(context.Background(), hash)
	if err != nil {
		t.Fatal(err)
	}
	if record.SessionHash != hash || record.CSRFHash == ([32]byte{}) || record.SubjectID != "user-a" {
		t.Fatalf("unexpected hash-only record: %#v", record)
	}
	principal, err := manager.Authenticate(context.Background(), credentials.SessionToken())
	if err != nil {
		t.Fatal(err)
	}
	if principal.SubjectID != "user-a" || principal.AuthSessionID != "supabase-session-1" {
		t.Fatalf("unexpected principal: %#v", principal)
	}
}

func TestValidateMutationRequiresExactOriginAndSessionBoundCSRF(t *testing.T) {
	manager, _, _ := newTestManager(t)
	first := createSession(t, manager, "user-a")
	second := createSession(t, manager, "user-b")
	if _, err := manager.ValidateMutation(context.Background(), first.SessionToken(), first.CSRFToken(), "https://panel.example.test"); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		csrf   string
		origin string
	}{
		{name: "missing origin", csrf: first.CSRFToken(), origin: ""},
		{name: "lookalike origin", csrf: first.CSRFToken(), origin: "https://panel.example.test.attacker.invalid"},
		{name: "origin path", csrf: first.CSRFToken(), origin: "https://panel.example.test/"},
		{name: "cross-session token", csrf: second.CSRFToken(), origin: "https://panel.example.test"},
		{name: "malformed token", csrf: strings.Repeat("a", 4096), origin: "https://panel.example.test"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := manager.ValidateMutation(context.Background(), first.SessionToken(), test.csrf, test.origin); !errors.Is(err, ErrCSRF) {
				t.Fatalf("expected CSRF failure, got %v", err)
			}
		})
	}
}

func TestCookieFlagsAndSensitiveResponseHeaders(t *testing.T) {
	manager, _, _ := newTestManager(t)
	credentials := createSession(t, manager, "user-a")
	cookie, err := manager.SessionCookie(credentials)
	if err != nil {
		t.Fatal(err)
	}
	if cookie.Name != "__Host-sms_session" || cookie.Path != "/" || cookie.Domain != "" ||
		!cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge <= 0 {
		t.Fatalf("unsafe session cookie: %#v", cookie)
	}
	cleared := manager.ClearSessionCookie()
	if cleared.MaxAge != -1 || !cleared.Secure || !cleared.HttpOnly || cleared.Path != "/" || cleared.Domain != "" {
		t.Fatalf("unsafe clear cookie: %#v", cleared)
	}
	header := make(http.Header)
	SetSensitiveResponseHeaders(header)
	if header.Get("Cache-Control") != "no-store" || header.Get("Pragma") != "no-cache" || header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing sensitive response headers: %v", header)
	}
}

func TestRotateIsAtomicAndImmediatelyInvalidatesOldSession(t *testing.T) {
	manager, _, _ := newTestManager(t)
	old := createSession(t, manager, "user-a")
	rotated, err := manager.Rotate(context.Background(), old.SessionToken())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(context.Background(), old.SessionToken()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old session remains valid: %v", err)
	}
	if _, err := manager.Authenticate(context.Background(), rotated.SessionToken()); err != nil {
		t.Fatalf("replacement session invalid: %v", err)
	}

	concurrentBase := createSession(t, manager, "user-b")
	const callers = 12
	start := make(chan struct{})
	results := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, err := manager.Rotate(context.Background(), concurrentBase.SessionToken())
			results <- err
		}()
	}
	close(start)
	group.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrUnauthorized) {
			t.Errorf("unexpected rotation error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("expected one atomic rotation, got %d", successes)
	}
}

func TestRevocationAndExpiryAreCheckedOnEveryRequest(t *testing.T) {
	manager, _, clock := newTestManager(t)
	first := createSession(t, manager, "user-a")
	if err := manager.Revoke(context.Background(), first.SessionToken(), "logout"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(context.Background(), first.SessionToken()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked session accepted: %v", err)
	}
	second := createSession(t, manager, "user-b")
	if err := manager.RevokeSubject(context.Background(), "user-b", "account_suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Authenticate(context.Background(), second.SessionToken()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("subject revocation not applied: %v", err)
	}
	third := createSession(t, manager, "user-c")
	clock.Advance(2 * time.Hour)
	if _, err := manager.Authenticate(context.Background(), third.SessionToken()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired session accepted: %v", err)
	}
}

func TestProductionConfigRejectsWeakCookieAndOrigins(t *testing.T) {
	store := newMemoryStore()
	tests := []Config{
		{Repository: store, AllowedOrigins: []string{"http://panel.example.test"}, Production: true},
		{Repository: store, AllowedOrigins: []string{"*"}, Production: true},
		{Repository: store, AllowedOrigins: []string{"https://panel.example.test/path"}, Production: true},
		{Repository: store, AllowedOrigins: []string{"https://panel.example.test"}, CookieName: "session"},
		{Repository: store, AllowedOrigins: []string{"https://panel.example.test"}, SameSite: http.SameSiteNoneMode},
	}
	for index, config := range tests {
		if _, err := New(config); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("weak config %d accepted: %v", index, err)
		}
	}
}

func FuzzSessionTokensFailClosed(f *testing.F) {
	manager, _, _ := newTestManager(f)
	valid := createSession(f, manager, "user-a")
	f.Add("")
	f.Add("not-a-session")
	f.Add(valid.SessionToken())
	f.Fuzz(func(t *testing.T, token string) {
		_, _ = manager.Authenticate(context.Background(), token)
	})
}
