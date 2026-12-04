package postgres

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testTenant     = "20000000-0000-4000-8000-000000000001"
	testPrincipal  = "30000000-0000-4000-8000-000000000001"
	testCredential = "40000000-0000-4000-8000-000000000001"
	testBrand      = "50000000-0000-4000-8000-000000000001"
	testConnection = "60000000-0000-4000-8000-000000000001"
	testHeader     = "70000000-0000-4000-8000-000000000001"
	testMessage    = "80000000-0000-4000-8000-000000000001"
	testEvent      = "90000000-0000-4000-8000-000000000001"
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

func (runner *recordingRunner) run(scope platformpostgres.Scope, callback func(transaction) error) error {
	runner.mu.Lock()
	runner.scopes = append(runner.scopes, scope)
	runner.mu.Unlock()
	return callback(recordingTransaction{runner})
}

func (runner *recordingRunner) WithinDeployment(_ context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.run(scope, callback)
}

func (runner *recordingRunner) WithinTenant(_ context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.run(scope, callback)
}

type recordingTransaction struct{ runner *recordingRunner }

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
		target := reflect.ValueOf(dest[index])
		if target.Kind() != reflect.Pointer || target.IsNil() {
			return errors.New("invalid scan target")
		}
		if value == nil {
			target.Elem().Set(reflect.Zero(target.Elem().Type()))
			continue
		}
		source := reflect.ValueOf(value)
		if !source.Type().AssignableTo(target.Elem().Type()) {
			return errors.New("scan type mismatch")
		}
		target.Elem().Set(source)
	}
	return nil
}

func TestBindUsesDeploymentScopeAndBytePassword(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Add(time.Minute)
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		if !strings.Contains(query, "iam.smpp_bind") || len(args) != 5 {
			t.Fatalf("unbounded bind query: %s %#v", query, args)
		}
		if _, ok := args[1].([]byte); !ok {
			t.Fatalf("password was converted to an immutable/loggable string: %T", args[1])
		}
		return valueRow{values: []any{
			true, stringPointer(testTenant), stringPointer(testPrincipal), stringPointer(testCredential), stringPointer(testBrand),
			stringPointer("transceiver"), int32Pointer(100), int32Pointer(16), []string{"commercial", "otp"}, timePointer(now),
		}}
	}}
	repository, err := newRepository(runner, testDeployment)
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("correct-horse-battery")
	principal, authenticated, err := repository.Bind(context.Background(), smpp.BindRequest{
		DeploymentID: testDeployment, ConnectionID: testConnection, SystemID: "customer-a",
		Password: password, RemoteIP: net.ParseIP("192.0.2.10"), Mode: smpp.BindTransceiver,
	})
	if err != nil || !authenticated || principal.TenantID != testTenant || principal.CredentialID != testCredential || principal.Window != 16 {
		t.Fatalf("principal=%#v authenticated=%v err=%v", principal, authenticated, err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 1 || runner.scopes[0].DeploymentID != testDeployment || runner.scopes[0].TenantID != "" ||
		runner.scopes[0].ActorID != "" || runner.scopes[0].RequestID != testConnection {
		t.Fatalf("unsafe bind scope: %#v", runner.scopes)
	}
}

func TestBindAuthenticationFailureIsGenericAndFailClosed(t *testing.T) {
	t.Parallel()
	for name, values := range map[string][]any{
		"generic": {false, nil, nil, nil, nil, nil, nil, nil, nil, nil},
		"leaky":   {false, stringPointer(testTenant), nil, nil, nil, nil, nil, nil, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &recordingRunner{rowFunc: func(string, []any) Row { return valueRow{values: values} }}
			repository, _ := newRepository(runner, testDeployment)
			_, authenticated, err := repository.Bind(context.Background(), smpp.BindRequest{
				DeploymentID: testDeployment, ConnectionID: testConnection, SystemID: "customer-a",
				Password: []byte("wrong-password"), RemoteIP: net.ParseIP("192.0.2.10"), Mode: smpp.BindTransmitter,
			})
			if name == "generic" && (err != nil || authenticated) {
				t.Fatalf("generic failure authenticated=%v err=%v", authenticated, err)
			}
			if name == "leaky" && !errors.Is(err, ErrCorruptRecord) {
				t.Fatalf("partial identity was accepted: %v", err)
			}
		})
	}
}

func TestAuthorizeSubmitUsesActorTenantAndConnectionScope(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		if !strings.Contains(query, "smpp_authorize_submit") || len(args) != 6 || args[4] != "HEADER" || args[5] != "otp" {
			t.Fatalf("authorization query=%s args=%#v", query, args)
		}
		return valueRow{values: []any{true, stringPointer(testHeader), stringPointer(testBrand)}}
	}}
	repository, _ := newRepository(runner, testDeployment)
	authorization, authorized, err := repository.AuthorizeSubmit(context.Background(), testSMPPPrincipal(), "HEADER", "otp")
	if err != nil || !authorized || authorization.HeaderID != testHeader || authorization.BrandID != testBrand {
		t.Fatalf("authorization=%#v authorized=%v err=%v", authorization, authorized, err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 1 || runner.scopes[0].TenantID != testTenant || runner.scopes[0].ActorID != testPrincipal ||
		runner.scopes[0].RequestID != testConnection {
		t.Fatalf("unsafe authorization scope=%#v", runner.scopes)
	}
}

func TestAuthorizeSubmitRejectsClassOutsideBoundPrincipalWithoutDBCall(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowFunc: func(string, []any) Row { return valueRow{} }}
	repository, _ := newRepository(runner, testDeployment)
	_, _, err := repository.AuthorizeSubmit(context.Background(), testSMPPPrincipal(), "HEADER", "transactional")
	if !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("unauthorized class error=%v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatal("unauthorized class reached database")
	}
}

func TestDeliveryClaimAndSettlementUseExactLeaseIdentity(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		switch {
		case strings.Contains(query, "smpp_claim_delivery_v2"):
			if args[1] != testCredential || args[2] != testConnection || args[3] != int32(17) {
				t.Fatalf("claim args=%#v", args)
			}
			return valueRow{values: []any{true, stringPointer("dlr"), stringPointer(testEvent),
				stringPointer(testMessage), stringPointer("HEADER"), stringPointer("DELIVERED"),
				timePointer(now), nil, nil, nil, int32Pointer(17), int32Pointer(1)}}
		case strings.Contains(query, "smpp_settle_delivery_v2"):
			if args[3] != "dlr" || args[4] != testEvent || args[5] != int32(17) || args[6] != true {
				t.Fatalf("settle args=%#v", args)
			}
			return valueRow{values: []any{true}}
		default:
			return valueRow{err: errors.New("unexpected query")}
		}
	}}
	repository, _ := newRepository(runner, testDeployment)
	delivery, found, err := repository.ClaimDelivery(context.Background(), testSMPPPrincipal(), 17)
	if err != nil || !found || delivery.Kind != smpp.DeliveryReceipt || delivery.MessageID != testMessage || delivery.Sequence != 17 {
		t.Fatalf("delivery=%#v found=%v err=%v", delivery, found, err)
	}
	if err := repository.SettleDelivery(context.Background(), testSMPPPrincipal(), delivery, true, 17); err != nil {
		t.Fatal(err)
	}
}

func TestInboundClaimPreservesEncryptedRefsUntilResolverBoundary(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		switch {
		case strings.Contains(query, "smpp_claim_delivery_v2"):
			return valueRow{values: []any{true, stringPointer("mo"), stringPointer(testEvent), nil,
				stringPointer("12345"), nil, timePointer(now), stringPointer("enc://fixture/source/one"),
				stringPointer("enc://fixture/body/one"), stringPointer("ret"), int32Pointer(19), int32Pointer(1)}}
		case strings.Contains(query, "smpp_settle_delivery_v2"):
			if args[0] != testTenant || args[3] != "mo" || args[4] != testEvent || args[5] != int32(19) {
				t.Fatalf("settle args=%#v", args)
			}
			return valueRow{values: []any{true}}
		default:
			return valueRow{err: errors.New("unexpected query")}
		}
	}}
	repository, _ := newRepository(runner, testDeployment)
	delivery, found, err := repository.ClaimDelivery(context.Background(), testSMPPPrincipal(), 19)
	if err != nil || !found || delivery.Kind != smpp.DeliveryInbound || delivery.MessageID != "" ||
		delivery.SourceAddress != "12345" || delivery.EncryptedBodyRef != "enc://fixture/body/one" {
		t.Fatalf("delivery=%#v found=%v err=%v", delivery, found, err)
	}
	if err := repository.SettleDelivery(context.Background(), testSMPPPrincipal(), delivery, true, 19); err != nil {
		t.Fatal(err)
	}
}

func testSMPPPrincipal() smpp.Principal {
	return smpp.Principal{DeploymentID: testDeployment, TenantID: testTenant, PrincipalID: testPrincipal,
		CredentialID: testCredential, BrandID: testBrand, ConnectionID: testConnection, Mode: smpp.BindTransceiver,
		TPS: 100, Window: 16, AllowedClasses: []string{"commercial", "otp"}, LeaseUntil: time.Now().Add(time.Minute)}
}

func stringPointer(value string) *string     { return &value }
func int32Pointer(value int32) *int32        { return &value }
func timePointer(value time.Time) *time.Time { return &value }
