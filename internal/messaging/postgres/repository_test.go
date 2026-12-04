package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	postgresDeployment = "30000000-0000-4000-8000-000000000001"
	postgresTenant     = "40000000-0000-4000-8000-00000000000a"
	postgresActor      = "50000000-0000-4000-8000-00000000000a"
	postgresRequest    = "a0000000-0000-4000-8000-000000000001"
)

type recordedQuery struct {
	query string
	args  []any
}

type recordingRunner struct {
	mu       sync.Mutex
	scopes   []platformpostgres.Scope
	queries  []recordedQuery
	execs    []recordedQuery
	rowFunc  func(string, []any) Row
	rowsFunc func(string, []any) Rows
	execFunc func(string, []any) (int64, error)
}

func (runner *recordingRunner) run(scope platformpostgres.Scope, callback func(transaction) error) error {
	runner.mu.Lock()
	runner.scopes = append(runner.scopes, scope)
	runner.mu.Unlock()
	return callback(recordingTransaction{runner})
}

func (runner *recordingRunner) WithinTenant(_ context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.run(scope, callback)
}
func (runner *recordingRunner) WithinSerializableTenant(_ context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.run(scope, callback)
}
func (runner *recordingRunner) WithinDeployment(_ context.Context, scope platformpostgres.Scope, callback func(transaction) error) error {
	return runner.run(scope, callback)
}

type recordingTransaction struct{ runner *recordingRunner }

func (tx recordingTransaction) QueryRow(_ context.Context, query string, args ...any) Row {
	copyArgs := append([]any(nil), args...)
	tx.runner.mu.Lock()
	tx.runner.queries = append(tx.runner.queries, recordedQuery{query, copyArgs})
	rowFunc := tx.runner.rowFunc
	tx.runner.mu.Unlock()
	return rowFunc(query, copyArgs)
}

func (tx recordingTransaction) Query(_ context.Context, query string, args ...any) (Rows, error) {
	copyArgs := append([]any(nil), args...)
	tx.runner.mu.Lock()
	tx.runner.queries = append(tx.runner.queries, recordedQuery{query, copyArgs})
	rowsFunc := tx.runner.rowsFunc
	tx.runner.mu.Unlock()
	return rowsFunc(query, copyArgs), nil
}

func (tx recordingTransaction) Exec(_ context.Context, query string, args ...any) (int64, error) {
	copyArgs := append([]any(nil), args...)
	tx.runner.mu.Lock()
	tx.runner.execs = append(tx.runner.execs, recordedQuery{query, copyArgs})
	execFunc := tx.runner.execFunc
	tx.runner.mu.Unlock()
	if execFunc != nil {
		return execFunc(query, copyArgs)
	}
	return 1, nil
}

type valueRow struct {
	values []any
	err    error
}

func (row valueRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	return assignValues(dest, row.values)
}

type valueRows struct {
	rows  [][]any
	index int
	err   error
}

func (rows *valueRows) Next() bool { return rows.index < len(rows.rows) }
func (rows *valueRows) Scan(dest ...any) error {
	if rows.index >= len(rows.rows) {
		return errors.New("scan past rows")
	}
	values := rows.rows[rows.index]
	rows.index++
	return assignValues(dest, values)
}
func (rows *valueRows) Err() error { return rows.err }
func (rows *valueRows) Close()     {}

func assignValues(dest, values []any) error {
	if len(dest) != len(values) {
		return errors.New("unexpected scan arity")
	}
	for index, value := range values {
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

func scopedContext(t *testing.T) context.Context {
	t.Helper()
	ctx, err := WithRequestScope(context.Background(), RequestScope{TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestBatchRepositoryUsesSerializableTenantScopeAndOpaqueArguments(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
		if strings.Contains(query, "claim_idempotency") {
			return valueRow{values: []any{"new", (*int)(nil), []byte(nil), (*string)(nil)}}
		}
		if strings.Contains(query, "complete_idempotency") {
			return valueRow{values: []any{true}}
		}
		return valueRow{err: errors.New("unexpected query")}
	}}
	repository, err := newBatchRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("token"))
	command := worker.PersistCommand{
		Identity: worker.Identity{DeploymentID: postgresDeployment, TenantID: postgresTenant, PrincipalID: postgresActor, RequestID: postgresRequest},
		Endpoint: "/v1/messages", IdempotencyKey: "idem-repository-1", RequestHash: sha256.Sum256([]byte("request")),
		ExpiresAt: time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC),
		BatchID:   "a0000000-0000-4000-8000-000000000010", BrandID: "a0000000-0000-4000-8000-000000000011",
		HeaderID: "a0000000-0000-4000-8000-000000000012", MessageClass: "commercial",
		DuplicatePolicy: "prefer_no_duplicate", TotalSegments: 1, TotalMinor: 7, Currency: "TRY",
		Recipients: []worker.PersistRecipient{{ID: "a0000000-0000-4000-8000-000000000013", Position: 0,
			MessageID: "a0000000-0000-4000-8000-000000000014", Outcome: "accepted", DestinationToken: digest[:],
			EncryptedDestRef: "enc://phase3/destination/ref", EncryptedBodyRef: "enc://phase3/body/ref",
			Encoding: "gsm7", EncodedUnits: 1, Segments: 1, QuoteSnapshotHash: digest[:], RenderedBodyHash: digest[:],
			QuotedAmountMinor: 7, QuotedCurrency: "TRY", RouteID: "route-primary", PriceVersion: "price-v1",
			OutboxID: "a0000000-0000-4000-8000-000000000015", OutboxPayload: []byte(`{"message_id":"a0000000-0000-4000-8000-000000000014"}`)}},
		Response: worker.Response{BatchID: "a0000000-0000-4000-8000-000000000010", AcceptedCount: 1,
			EstimatedTotal: worker.Money{Amount: "7", Currency: "TRY"}, Items: []worker.ResponseItem{{Index: 0, Status: "accepted"}}},
	}
	response, replayed, err := repository.Accept(scopedContext(t), command)
	if err != nil || replayed || response.BatchID != command.BatchID {
		t.Fatalf("response=%#v replayed=%v err=%v", response, replayed, err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.scopes) != 1 || runner.scopes[0].TenantID != postgresTenant || runner.scopes[0].ActorID != postgresActor || len(runner.execs) != 5 {
		t.Fatalf("scope=%#v execs=%d", runner.scopes, len(runner.execs))
	}
	for _, call := range append(append([]recordedQuery(nil), runner.queries...), runner.execs...) {
		for _, argument := range call.args {
			if encoded, ok := argument.(string); ok && (strings.Contains(encoded, "+90555") || strings.Contains(encoded, "plaintext-body")) {
				t.Fatal("plaintext argument reached PostgreSQL")
			}
		}
	}
}

func TestRelayRepositoryUsesPersistedEpoch(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowsFunc: func(_ string, _ []any) Rows {
		epoch := int64(7)
		return &valueRows{rows: [][]any{{
			"a0000000-0000-4000-8000-000000000020", postgresTenant,
			"a0000000-0000-4000-8000-000000000021", "messages.dispatch.v1",
			postgresTenant + ":a0000000-0000-4000-8000-000000000021", []byte(`{"deployment_epoch":7}`),
			&epoch, 0,
		}}}
	}}
	repository, _ := newOutboxRepository(runner, postgresDeployment)
	records, err := repository.Claim(context.Background(), "relay-a", 10, 30*time.Second)
	if err != nil || len(records) != 1 || records[0].DeploymentEpoch != 7 {
		t.Fatalf("records=%#v err=%v", records, err)
	}
}

func TestAcceptedMessageStoresProtectedSourceThroughExactRPC(t *testing.T) {
	t.Parallel()
	const messageID = "a4000000-0000-4000-8000-000000000001"
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	ciphertext := []byte("tenant-message-bound-source-ciphertext")
	ciphertextHash := sha256.Sum256(ciphertext)
	digest := sha256.Sum256([]byte("opaque"))
	runner := &recordingRunner{rowFunc: func(query string, arguments []any) Row {
		if !strings.Contains(query, "messaging.store_protected_payload_v1($1,$2,$3,$4,$5,$6,$7,$8)") ||
			len(arguments) != 8 || arguments[0] != postgresTenant || arguments[1] != messageID ||
			arguments[2] != "message_source_v1" || arguments[3] != "vault://providers/carrier-a/payload/v1" ||
			string(arguments[4].([]byte)) != string(nonce) || string(arguments[5].([]byte)) != string(ciphertext) ||
			string(arguments[6].([]byte)) != string(ciphertextHash[:]) || arguments[7] != postgresActor {
			t.Fatalf("unsafe protected source call: query=%s args=%#v", query, arguments)
		}
		return valueRow{values: []any{"stored"}}
	}}
	command := worker.PersistCommand{
		Identity: worker.Identity{DeploymentID: postgresDeployment, TenantID: postgresTenant, PrincipalID: postgresActor, RequestID: postgresRequest},
		BatchID:  "a4000000-0000-4000-8000-000000000002", BrandID: "a4000000-0000-4000-8000-000000000003",
		HeaderID: "a4000000-0000-4000-8000-000000000004", MessageClass: "transactional",
		DuplicatePolicy: "prefer_no_duplicate", RequestHash: digest,
	}
	recipient := worker.PersistRecipient{
		MessageID: messageID, Position: 0, DestinationToken: digest[:],
		EncryptedDestRef: "enc://routing/source-destination", EncryptedBodyRef: "enc://routing/source-body",
		Encoding: "gsm7", EncodedUnits: 12, Segments: 1, QuoteSnapshotHash: digest[:],
		QuotedAmountMinor: 7, QuotedCurrency: "TRY", RouteID: "route-a", PriceVersion: "price-v1",
		OutboxID: "a4000000-0000-4000-8000-000000000005", OutboxPayload: []byte(`{"event_id":"opaque"}`),
		ProtectedMaterial: &worker.ProtectedPayloadMaterial{
			Format: "message_source_v1", KeyRef: "vault://providers/carrier-a/payload/v1",
			Nonce: append([]byte(nil), nonce...), Ciphertext: append([]byte(nil), ciphertext...), CiphertextHash: ciphertextHash,
		},
	}
	if err := insertAccepted(context.Background(), recordingTransaction{runner: runner}, postgresDeployment, command, recipient); err != nil {
		t.Fatal(err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.queries) != 1 || len(runner.execs) != 3 {
		t.Fatalf("queries=%#v execs=%#v", runner.queries, runner.execs)
	}
}
