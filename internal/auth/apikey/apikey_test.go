package apikey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type testClock struct{ now time.Time }

func (clock testClock) Now() time.Time { return clock.now }

type testKeys struct {
	mu      sync.RWMutex
	current int
	keys    map[int][]byte
}

func (keys *testKeys) CurrentHMACKey(context.Context) (int, []byte, error) {
	keys.mu.RLock()
	defer keys.mu.RUnlock()
	key, exists := keys.keys[keys.current]
	if !exists {
		return 0, nil, errors.New("missing key")
	}
	return keys.current, append([]byte(nil), key...), nil
}

func (keys *testKeys) HMACKey(_ context.Context, version int) ([]byte, error) {
	keys.mu.RLock()
	defer keys.mu.RUnlock()
	key, exists := keys.keys[version]
	if !exists {
		return nil, errors.New("missing key")
	}
	return append([]byte(nil), key...), nil
}

type memoryRepository struct {
	mu         sync.Mutex
	records    map[string]Record
	lastUsed   map[string]time.Time
	lastUsedIP map[string]netip.Addr
	markErr    error
	createErr  error
	lookupErr  error
}

func newMemoryRepository() *memoryRepository {
	return &memoryRepository{
		records: make(map[string]Record), lastUsed: make(map[string]time.Time),
		lastUsedIP: make(map[string]netip.Addr),
	}
}

func (repository *memoryRepository) Create(_ context.Context, record Record) error {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.createErr != nil {
		return repository.createErr
	}
	if _, duplicate := repository.records[record.VisiblePrefix]; duplicate {
		return errors.New("duplicate")
	}
	repository.records[record.VisiblePrefix] = cloneRecord(record)
	return nil
}

func (repository *memoryRepository) FindByVisiblePrefix(_ context.Context, prefix string) (Record, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.lookupErr != nil {
		return Record{}, repository.lookupErr
	}
	record, exists := repository.records[prefix]
	if !exists {
		return Record{}, ErrNotFound
	}
	return cloneRecord(record), nil
}

func (repository *memoryRepository) MarkLastUsed(
	_ context.Context,
	id string,
	usedAt time.Time,
	remoteAddress netip.Addr,
) error {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.markErr != nil {
		return repository.markErr
	}
	repository.lastUsed[id] = usedAt
	repository.lastUsedIP[id] = remoteAddress
	return nil
}

func (repository *memoryRepository) Revoke(_ context.Context, id string, revokedAt time.Time) error {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	for prefix, record := range repository.records {
		if record.ID == id {
			record.RevokedAt = copyTime(&revokedAt)
			repository.records[prefix] = record
			return nil
		}
	}
	return ErrNotFound
}

func (repository *memoryRepository) mutate(prefix string, mutate func(*Record)) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	record := repository.records[prefix]
	mutate(&record)
	repository.records[prefix] = record
}

func cloneRecord(record Record) Record {
	record.Digest = append([]byte(nil), record.Digest...)
	record.Scopes = append([]string(nil), record.Scopes...)
	record.IPAllowlist = append([]netip.Prefix(nil), record.IPAllowlist...)
	record.ExpiresAt = copyTime(record.ExpiresAt)
	record.SendAuthorizationExpiresAt = copyTime(record.SendAuthorizationExpiresAt)
	record.RevokedAt = copyTime(record.RevokedAt)
	return record
}

func newTestManager(t testing.TB) (*Manager, *memoryRepository, *testKeys, time.Time) {
	t.Helper()
	now := time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)
	repository := newMemoryRepository()
	keys := &testKeys{current: 1, keys: map[int][]byte{1: []byte(strings.Repeat("a", 32)), 2: []byte(strings.Repeat("b", 32))}}
	manager, err := New(Config{
		Keys:          keys,
		Repository:    repository,
		Clock:         testClock{now: now},
		AllowedScopes: []string{"messages.read", "messages.send", "messages"},
		SendScopes:    []string{"messages.send"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return manager, repository, keys, now
}

func createSendKey(t testing.TB, manager *Manager, now time.Time) (Created, string) {
	t.Helper()
	expires := now.Add(2 * time.Hour)
	sendExpires := now.Add(time.Hour)
	created, err := manager.Create(context.Background(), CreateInput{
		ID:                         "key-0001",
		TenantID:                   "tenant-a",
		PrincipalID:                "service-account-a",
		Scopes:                     []string{"messages.read", "messages.send"},
		IPAllowlist:                []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		ExpiresAt:                  &expires,
		SendAuthorizationExpiresAt: &sendExpires,
		SendAuthorizationSessionID: "85000000-0000-4000-8000-000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := created.Secret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return created, plaintext
}

func TestCreatePersistsOnlyDigestAndPlaintextIsRevealOnce(t *testing.T) {
	manager, repository, _, now := newTestManager(t)
	expires := now.Add(time.Hour)
	created, err := manager.Create(context.Background(), CreateInput{
		ID: "key-0001", TenantID: "tenant-a", PrincipalID: "service-a",
		Scopes: []string{"messages.read"}, ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(created.Secret); got != "[REDACTED]" {
		t.Fatalf("secret formatted as %q", got)
	}
	encoded, err := json.Marshal(created.Secret)
	if err != nil || strings.Contains(string(encoded), "smsk_") {
		t.Fatalf("secret serialized: %q, %v", encoded, err)
	}
	plaintext, err := created.Secret.Reveal()
	if err != nil || !strings.HasPrefix(plaintext, created.VisiblePrefix+"_") {
		t.Fatalf("unexpected reveal: %q, %v", plaintext, err)
	}
	if _, err := created.Secret.Reveal(); !errors.Is(err, ErrAlreadyRevealed) {
		t.Fatalf("second reveal: %v", err)
	}
	record, err := repository.FindByVisiblePrefix(context.Background(), created.VisiblePrefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Digest) != 32 || string(record.Digest) == plaintext || record.HMACKeyVersion != 1 {
		t.Fatalf("invalid persisted projection: %#v", record)
	}
}

func TestOneTimeSecretConcurrentRevealHasSingleWinner(t *testing.T) {
	secret := &OneTimeSecret{value: []byte("sensitive")}
	const callers = 16
	var group sync.WaitGroup
	results := make(chan string, callers)
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			value, _ := secret.Reveal()
			results <- value
		}()
	}
	group.Wait()
	close(results)
	winners := 0
	for value := range results {
		if value == "sensitive" {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("expected one reveal, got %d", winners)
	}
}

func TestAuthenticateUsesStoredTenantExactScopeCIDRAndLastUse(t *testing.T) {
	manager, repository, _, now := newTestManager(t)
	created, plaintext := createSendKey(t, manager, now)
	parsedPrefix, parsed := parsePlaintext(plaintext)
	if !parsed || parsedPrefix != created.VisiblePrefix {
		t.Fatalf("generated key did not parse: parsed=%v prefix=%q expected=%q", parsed, parsedPrefix, created.VisiblePrefix)
	}
	record, err := repository.FindByVisiblePrefix(context.Background(), parsedPrefix)
	validationErr := manager.validateStoredRecord(record, parsedPrefix)
	if err != nil || validationErr != nil {
		t.Fatalf("stored key invalid: record=%#v lookup=%v validation=%v", record, err, validationErr)
	}
	authentication, err := manager.Authenticate(context.Background(), AuthenticateRequest{
		Plaintext: plaintext, RemoteAddress: netip.MustParseAddr("192.0.2.42"), RequiredScope: "messages.send",
	})
	if err != nil {
		t.Fatal(err)
	}
	if authentication.TenantID != "tenant-a" || authentication.Principal.SubjectID != "service-account-a" {
		t.Fatalf("identity was not derived from record: %#v", authentication)
	}
	repository.mu.Lock()
	lastUsed := repository.lastUsed["key-0001"]
	lastUsedIP := repository.lastUsedIP["key-0001"]
	repository.mu.Unlock()
	if !lastUsed.Equal(now) {
		t.Fatalf("last use not persisted: %v", lastUsed)
	}
	if lastUsedIP != netip.MustParseAddr("192.0.2.42") {
		t.Fatalf("last-use IP not persisted in canonical form: %v", lastUsedIP)
	}
	if _, err := manager.Authenticate(context.Background(), AuthenticateRequest{
		Plaintext: plaintext, RemoteAddress: netip.MustParseAddr("192.0.2.42"), RequiredScope: "messages",
	}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("prefix-like scope unexpectedly accepted: %v", err)
	}
}

func TestAuthenticateRejectsCredentialPolicyFailures(t *testing.T) {
	tests := []struct {
		name       string
		remote     string
		scope      string
		mutateKey  func(*Record, time.Time)
		mutateText func(string) string
	}{
		{name: "CIDR", remote: "198.51.100.1", scope: "messages.read"},
		{name: "revoked", remote: "192.0.2.1", scope: "messages.read", mutateKey: func(record *Record, now time.Time) { record.RevokedAt = &now }},
		{name: "expired", remote: "192.0.2.1", scope: "messages.read", mutateKey: func(record *Record, now time.Time) { record.ExpiresAt = &now }},
		{name: "send authorization expired", remote: "192.0.2.1", scope: "messages.send", mutateKey: func(record *Record, now time.Time) { record.SendAuthorizationExpiresAt = &now }},
		{name: "send authorization session missing", remote: "192.0.2.1", scope: "messages.send", mutateKey: func(record *Record, _ time.Time) { record.SendAuthorizationSessionID = "" }},
		{name: "scope removed", remote: "192.0.2.1", scope: "messages.send", mutateKey: func(record *Record, _ time.Time) { record.Scopes = []string{"messages.read"} }},
		{name: "wrong secret", remote: "192.0.2.1", scope: "messages.read", mutateText: func(value string) string {
			replacement := byte('A')
			if value[len(value)-1] == replacement {
				replacement = 'B'
			}
			return value[:len(value)-1] + string(replacement)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manager, repository, _, now := newTestManager(t)
			created, plaintext := createSendKey(t, manager, now)
			if test.mutateKey != nil {
				repository.mutate(created.VisiblePrefix, func(record *Record) { test.mutateKey(record, now) })
			}
			if test.mutateText != nil {
				plaintext = test.mutateText(plaintext)
			}
			_, err := manager.Authenticate(context.Background(), AuthenticateRequest{
				Plaintext: plaintext, RemoteAddress: netip.MustParseAddr(test.remote), RequiredScope: test.scope,
			})
			if !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("expected unauthorized, got %v", err)
			}
		})
	}
}

func TestAuthenticateSupportsVersionedPepperRotation(t *testing.T) {
	manager, _, keys, now := newTestManager(t)
	_, plaintext := createSendKey(t, manager, now)
	keys.mu.Lock()
	keys.current = 2
	keys.mu.Unlock()
	if _, err := manager.Authenticate(context.Background(), AuthenticateRequest{
		Plaintext: plaintext, RemoteAddress: netip.MustParseAddr("192.0.2.10"), RequiredScope: "messages.read",
	}); err != nil {
		t.Fatalf("old version failed inside rotation window: %v", err)
	}
	keys.mu.Lock()
	delete(keys.keys, 1)
	keys.mu.Unlock()
	if _, err := manager.Authenticate(context.Background(), AuthenticateRequest{
		Plaintext: plaintext, RemoteAddress: netip.MustParseAddr("192.0.2.10"), RequiredScope: "messages.read",
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing pepper must fail closed, got %v", err)
	}
}

func TestAuthenticateFailsClosedWhenLastUseCannotPersist(t *testing.T) {
	manager, repository, _, now := newTestManager(t)
	_, plaintext := createSendKey(t, manager, now)
	repository.markErr = errors.New("database unavailable")
	if _, err := manager.Authenticate(context.Background(), AuthenticateRequest{
		Plaintext: plaintext, RemoteAddress: netip.MustParseAddr("192.0.2.10"), RequiredScope: "messages.read",
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("last-use failure did not fail closed: %v", err)
	}
}

func TestCreateRejectsUnknownScopeAndMissingSendAuthorization(t *testing.T) {
	manager, _, _, now := newTestManager(t)
	for name, scopes := range map[string][]string{
		"unknown":      {"messages.*"},
		"duplicate":    {"messages.read", "messages.read"},
		"missing send": {"messages.send"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := manager.Create(context.Background(), CreateInput{ID: "key", TenantID: "tenant", PrincipalID: "service", Scopes: scopes, ExpiresAt: ptr(now.Add(time.Hour))})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("expected invalid input, got %v", err)
			}
		})
	}
}

func TestCreateRequiresExactSendAuthorizationBindingShape(t *testing.T) {
	manager, _, _, now := newTestManager(t)
	sendExpiry := now.Add(time.Hour)
	expires := now.Add(2 * time.Hour)
	base := CreateInput{
		ID: "key", TenantID: "tenant", PrincipalID: "service", ExpiresAt: &expires,
	}
	for name, mutate := range map[string]func(*CreateInput){
		"send expiry without session": func(input *CreateInput) {
			input.Scopes = []string{"messages.send"}
			input.SendAuthorizationExpiresAt = &sendExpiry
		},
		"send session without expiry": func(input *CreateInput) {
			input.Scopes = []string{"messages.send"}
			input.SendAuthorizationSessionID = "85000000-0000-4000-8000-000000000001"
		},
		"non-send expiry": func(input *CreateInput) {
			input.Scopes = []string{"messages.read"}
			input.SendAuthorizationExpiresAt = &sendExpiry
		},
		"non-send session": func(input *CreateInput) {
			input.Scopes = []string{"messages.read"}
			input.SendAuthorizationSessionID = "85000000-0000-4000-8000-000000000001"
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := base
			mutate(&input)
			if _, err := manager.Create(context.Background(), input); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("invalid binding shape accepted: %v", err)
			}
		})
	}
}

func ptr(value time.Time) *time.Time { return &value }

func FuzzAuthenticateMalformedAPIKeys(f *testing.F) {
	manager, _, _, now := newTestManager(f)
	_, valid := createSendKey(f, manager, now)
	f.Add("")
	f.Add("smsk_v1_short_secret")
	f.Add(valid)
	f.Fuzz(func(t *testing.T, plaintext string) {
		_, _ = manager.Authenticate(context.Background(), AuthenticateRequest{
			Plaintext: plaintext, RemoteAddress: netip.MustParseAddr("192.0.2.10"), RequiredScope: "messages.read",
		})
	})
}
