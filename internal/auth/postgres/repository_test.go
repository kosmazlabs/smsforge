package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	"github.com/kosmazlabs/smsforge/internal/auth/session"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeployment = "30000000-0000-4000-8000-000000000001"
	testTenantA    = "40000000-0000-4000-8000-00000000000a"
	testTenantB    = "40000000-0000-4000-8000-00000000000b"
	testSubjectA   = "93000000-0000-4000-8000-00000000000a"
	testSubjectB   = "93000000-0000-4000-8000-00000000000b"
	testSessionID  = "95000000-0000-4000-8000-00000000000a"
	testRequestID  = "97000000-0000-4000-8000-00000000000a"
)

type recordedCall struct {
	query string
	args  []any
}

type recordingRunner struct {
	mu      sync.Mutex
	scopes  []platformpostgres.Scope
	calls   []recordedCall
	rowFunc func(string, []any) Row
}

func (runner *recordingRunner) WithinDeployment(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(transaction) error,
) error {
	runner.mu.Lock()
	runner.scopes = append(runner.scopes, scope)
	runner.mu.Unlock()
	return callback(recordingTransaction{runner: runner})
}

type recordingTransaction struct {
	runner *recordingRunner
}

func (tx recordingTransaction) QueryRow(_ context.Context, query string, args ...any) Row {
	cloned := append([]any(nil), args...)
	tx.runner.mu.Lock()
	tx.runner.calls = append(tx.runner.calls, recordedCall{query: query, args: cloned})
	rowFunc := tx.runner.rowFunc
	tx.runner.mu.Unlock()
	return rowFunc(query, cloned)
}

type valueRow struct {
	values []any
	err    error
}

func (row valueRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(dest) != len(row.values) {
		return errors.New("unexpected scan arity")
	}
	for index, value := range row.values {
		switch target := dest[index].(type) {
		case *bool:
			*target = value.(bool)
		case *string:
			*target = value.(string)
		case **string:
			if value == nil {
				*target = nil
			} else {
				copy := value.(string)
				*target = &copy
			}
		case *int:
			*target = value.(int)
		case *int64:
			*target = value.(int64)
		case *[]byte:
			*target = append([]byte(nil), value.([]byte)...)
		case *[]string:
			*target = append([]string(nil), value.([]string)...)
		case *time.Time:
			*target = value.(time.Time)
		case **time.Time:
			if value == nil {
				*target = nil
			} else {
				copy := value.(time.Time)
				*target = &copy
			}
		default:
			return errors.New("unsupported scan destination")
		}
	}
	return nil
}

func testSessionRecord(now time.Time, marker byte) session.Record {
	var sessionHash, csrfHash [sha256.Size]byte
	for index := range sessionHash {
		sessionHash[index] = marker
		csrfHash[index] = marker + 1
	}
	return session.Record{
		SessionHash:   sessionHash,
		CSRFHash:      csrfHash,
		SubjectID:     testSubjectA,
		AuthSessionID: testSessionID,
		CreatedAt:     now,
		ExpiresAt:     now.Add(time.Hour),
	}
}

func TestSessionRepositoryUsesDeploymentScopedHashRPC(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
		if !strings.Contains(query, "control_bff_session_create") {
			t.Fatalf("unexpected query: %s", query)
		}
		return valueRow{values: []any{true}}
	}}
	repository, err := newSessionRepository(runner, testDeployment)
	if err != nil {
		t.Fatal(err)
	}
	record := testSessionRecord(now, 10)
	if err := repository.Create(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 1 || runner.scopes[0].DeploymentID != testDeployment ||
		runner.scopes[0].ActorID != testSubjectA || runner.scopes[0].TenantID != "" {
		t.Fatalf("unsafe transaction scope: %#v", runner.scopes)
	}
	if len(runner.calls) != 1 || len(runner.calls[0].args) != 6 {
		t.Fatalf("unexpected RPC shape: %#v", runner.calls)
	}
	for _, argument := range runner.calls[0].args[:2] {
		if digest, ok := argument.([]byte); !ok || len(digest) != sha256.Size {
			t.Fatal("repository did not pass fixed-size digests")
		}
	}
}

func TestSessionRepositoryFindRestoresOnlyHashRecord(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	want := testSessionRecord(now, 20)
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		if !strings.Contains(query, "control_bff_session_find") || len(args) != 1 {
			t.Fatalf("lookup is not a bounded equality RPC: %s %#v", query, args)
		}
		return valueRow{values: []any{
			want.SessionHash[:], want.CSRFHash[:], want.SubjectID, want.AuthSessionID,
			want.CreatedAt, want.ExpiresAt, nil,
		}}
	}}
	repository, _ := newSessionRepository(runner, testDeployment)
	got, err := repository.FindBySessionHash(context.Background(), want.SessionHash)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("unexpected session record: %#v", got)
	}
}

func TestSessionRepositoryConcurrentRotateHasOneWinner(t *testing.T) {
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	var consumeMu sync.Mutex
	consumed := false
	runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
		if !strings.Contains(query, "control_bff_session_rotate") {
			t.Fatalf("unexpected query: %s", query)
		}
		consumeMu.Lock()
		winner := !consumed
		consumed = true
		consumeMu.Unlock()
		return valueRow{values: []any{winner}}
	}}
	repository, _ := newSessionRepository(runner, testDeployment)
	old := testSessionRecord(now, 30)
	replacement := testSessionRecord(now.Add(time.Minute), 40)

	const callers = 24
	start := make(chan struct{})
	results := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			results <- repository.Rotate(context.Background(), old.SessionHash, replacement)
		}()
	}
	close(start)
	group.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, session.ErrNotFound) {
			t.Errorf("unexpected rotate result: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("expected exactly one rotation winner, got %d", winners)
	}
}

func TestAPIKeyRepositoryConvertsCIDRsAndRequiresActorForCreate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
		if !strings.Contains(query, "control_api_key_create") {
			t.Fatalf("unexpected query: %s", query)
		}
		return valueRow{values: []any{true}}
	}}
	repository, _ := newAPIKeyRepository(runner, testDeployment)
	record := apikey.Record{
		ID: "96000000-0000-4000-8000-00000000000a", TenantID: testTenantA,
		PrincipalID:   "50000000-0000-4000-8000-00000000000a",
		VisiblePrefix: "smsk_v1_attacka", Digest: make([]byte, 32), HMACKeyVersion: 1,
		Scopes:      []string{"tenant.read"},
		IPAllowlist: []netip.Prefix{netip.MustParsePrefix("192.0.2.42/24")},
		CreatedAt:   now,
	}
	if err := repository.Create(context.Background(), record); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("actorless API key creation was accepted: %v", err)
	}
	ctx, err := WithRequestScope(context.Background(), RequestScope{ActorID: testSubjectA, RequestID: testRequestID})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.Create(ctx, record); err != nil {
		t.Fatal(err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if got := runner.calls[0].args[7].([]string); len(got) != 1 || got[0] != "192.0.2.0/24" {
		t.Fatalf("CIDR was not canonicalized: %#v", got)
	}
	if runner.scopes[0].ActorID != testSubjectA || runner.scopes[0].RequestID != testRequestID {
		t.Fatalf("request context was not transaction scoped: %#v", runner.scopes[0])
	}
}

func TestAPIKeyRepositoryFindRejectsCorruptCIDR(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(string, []any) Row {
		return valueRow{values: []any{
			"96000000-0000-4000-8000-00000000000a", testTenantA,
			"50000000-0000-4000-8000-00000000000a", "smsk_v1_attacka",
			make([]byte, 32), 1, []string{"tenant.read"}, []string{"not-a-cidr"}, nil,
			now, nil, nil, nil,
		}}
	}}
	repository, _ := newAPIKeyRepository(runner, testDeployment)
	if _, err := repository.FindByVisiblePrefix(context.Background(), "smsk_v1_attacka"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt CIDR was accepted: %v", err)
	}
}

func TestMembershipResolverUsesSubjectAsActorAndRejectsTenantSpoof(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		if !strings.Contains(query, "control_resolve_active_membership") || args[1] != testTenantA {
			t.Fatalf("unexpected resolver query: %s %#v", query, args)
		}
		return valueRow{values: []any{
			"94000000-0000-4000-8000-00000000000a", testSubjectA, testTenantA,
			"20000000-0000-4000-8000-000000000001", []string{"tenant.read"}, nil,
		}}
	}}
	resolver, _ := newMembershipResolver(runner, testDeployment)
	membership, err := resolver.ResolveActiveMembership(context.Background(), testSubjectA, testTenantA, now)
	if err != nil {
		t.Fatal(err)
	}
	if membership.SubjectID != testSubjectA || membership.TenantID != testTenantA ||
		len(membership.Permissions) != 1 {
		t.Fatalf("unexpected authoritative membership: %#v", membership)
	}
	runner.mu.Lock()
	if runner.scopes[0].ActorID != testSubjectA || runner.scopes[0].TenantID != "" {
		t.Fatalf("resolver scope trusted tenant input: %#v", runner.scopes[0])
	}
	runner.mu.Unlock()

	spoofed, err := WithRequestScope(context.Background(), RequestScope{ActorID: testSubjectB})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.ResolveActiveMembership(spoofed, testSubjectA, testTenantB, now); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("mismatched actor/subject was accepted: %v", err)
	}
}

func TestMembershipResolverRejectsStoreTenantSubstitution(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	runner := &recordingRunner{rowFunc: func(string, []any) Row {
		return valueRow{values: []any{
			"94000000-0000-4000-8000-00000000000a", testSubjectA, testTenantB,
			"20000000-0000-4000-8000-000000000001", []string{"tenant.read"}, nil,
		}}
	}}
	resolver, _ := newMembershipResolver(runner, testDeployment)
	if _, err := resolver.ResolveActiveMembership(context.Background(), testSubjectA, testTenantA, now); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("substituted tenant record was accepted: %v", err)
	}
}

var _ platformauth.MembershipResolver = (*MembershipResolver)(nil)
