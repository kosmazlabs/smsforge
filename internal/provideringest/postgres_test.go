package provideringest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	testDeploymentID = "30000000-0000-4000-8000-000000000001"
	testTenantID     = "40000000-0000-4000-8000-00000000000a"
	testOtherTenant  = "40000000-0000-4000-8000-00000000000b"
	testActorID      = "95000000-0000-4000-8000-00000000000a"
	testRequestID    = "a4800000-0000-4000-8000-000000000001"
)

type postgresFakeRow struct {
	values []any
	err    error
}

func (row postgresFakeRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != len(row.values) {
		return fmt.Errorf("scan destination count: got %d, want %d", len(destinations), len(row.values))
	}
	for index, destination := range destinations {
		switch target := destination.(type) {
		case *string:
			value, ok := row.values[index].(string)
			if !ok {
				return errors.New("scan string type mismatch")
			}
			*target = value
		case *time.Time:
			value, ok := row.values[index].(time.Time)
			if !ok {
				return errors.New("scan time type mismatch")
			}
			*target = value
		case *bool:
			value, ok := row.values[index].(bool)
			if !ok {
				return errors.New("scan bool type mismatch")
			}
			*target = value
		default:
			return fmt.Errorf("unsupported scan destination %T", destination)
		}
	}
	return nil
}

type postgresQueryCall struct {
	query string
	args  []any
}

type postgresFakeTx struct {
	row   pgx.Row
	calls []postgresQueryCall
}

func (tx *postgresFakeTx) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	tx.calls = append(tx.calls, postgresQueryCall{query: query, args: append([]any(nil), args...)})
	return tx.row
}

type postgresFakeRunner struct {
	tx    queryRowTx
	err   error
	scope platformpostgres.Scope
	calls int
}

func (runner *postgresFakeRunner) WithinSerializableTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	operation func(queryRowTx) error,
) error {
	runner.calls++
	runner.scope = scope
	if runner.err != nil {
		return runner.err
	}
	return operation(runner.tx)
}

func TestStoreSecureBlobObservedUsesV2AndReturnsDurableTime(t *testing.T) {
	observedAt := time.Date(2026, time.August, 28, 14, 15, 16, 123000000, time.FixedZone("fixture", 3*60*60))
	tx := &postgresFakeTx{row: postgresFakeRow{values: []any{"stored", observedAt}}}
	runner := &postgresFakeRunner{tx: tx}
	repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
	input := validSecureBlobFixture()

	observation, err := repository.StoreSecureBlobObserved(scopedPostgresContext(t, testTenantID), input)
	if err != nil {
		t.Fatalf("StoreSecureBlobObserved() error = %v", err)
	}
	if observation.Decision != "stored" || !observation.ObservedAt.Equal(observedAt) ||
		observation.ObservedAt.Location() != time.UTC {
		t.Fatalf("observation = %#v, want stored at UTC %s", observation, observedAt.UTC())
	}
	assertPostgresScope(t, runner.scope, testTenantID)
	if runner.calls != 1 || len(tx.calls) != 1 {
		t.Fatalf("transaction/query calls = %d/%d, want 1/1", runner.calls, len(tx.calls))
	}
	call := tx.calls[0]
	if !strings.Contains(call.query, "messaging.store_provider_ingest_blob_v2") ||
		strings.Contains(call.query, "store_provider_ingest_blob_v1") {
		t.Fatalf("query does not exclusively call v2: %s", call.query)
	}
	if len(call.args) != 8 || call.args[0] != input.TenantID || call.args[1] != input.ID ||
		call.args[2] != input.ProviderID || call.args[3] != input.ProviderEventKey || call.args[4] != input.KeyRef {
		t.Fatalf("v2 identity args = %#v", call.args)
	}
}

func TestStoreSecureBlobObservedAcceptsReplayAndRejectsInvalidDatabaseResults(t *testing.T) {
	observedAt := time.Date(2026, time.August, 28, 11, 15, 16, 0, time.UTC)
	for _, testCase := range []struct {
		name      string
		row       pgx.Row
		runnerErr error
		want      SecureBlobObservation
		wantErr   error
	}{
		{name: "replay", row: postgresFakeRow{values: []any{"replay", observedAt}}, want: SecureBlobObservation{Decision: "replay", ObservedAt: observedAt}},
		{name: "unknown decision", row: postgresFakeRow{values: []any{"unknown", observedAt}}, wantErr: ErrUnavailable},
		{name: "missing durable time", row: postgresFakeRow{values: []any{"stored", time.Time{}}}, wantErr: ErrUnavailable},
		{name: "material conflict", row: postgresFakeRow{err: &pgconn.PgError{Code: "23514"}}, wantErr: ErrConflict},
		{name: "runner unavailable", runnerErr: errors.New("database unavailable"), wantErr: ErrUnavailable},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: testCase.row}, err: testCase.runnerErr}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			got, err := repository.StoreSecureBlobObserved(scopedPostgresContext(t, testTenantID), validSecureBlobFixture())
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("error = %v, want %v", err, testCase.wantErr)
			}
			if err == nil && got != testCase.want {
				t.Fatalf("observation = %#v, want %#v", got, testCase.want)
			}
		})
	}
}

func TestStoreSecureBlobObservedRejectsInvalidScopeBeforeTransaction(t *testing.T) {
	input := validSecureBlobFixture()
	for _, testCase := range []struct {
		name  string
		ctx   context.Context
		input SecureBlobInput
	}{
		{name: "nil context", input: input},
		{name: "missing scope", ctx: context.Background(), input: input},
		{name: "cross tenant scope", ctx: scopedPostgresContext(t, testOtherTenant), input: input},
		{name: "invalid provider", ctx: scopedPostgresContext(t, testTenantID), input: withBlobProvider(input, "carrier a")},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: postgresFakeRow{values: []any{"stored", time.Now()}}}}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			_, err := repository.StoreSecureBlobObserved(testCase.ctx, testCase.input)
			if !errors.Is(err, ErrInvalidCallback) || runner.calls != 0 {
				t.Fatalf("error/calls = %v/%d, want ErrInvalidCallback/0", err, runner.calls)
			}
		})
	}
}

func TestLookupSecureBlobObservationReturnsOriginalTimeWithoutMaterial(t *testing.T) {
	observedAt := time.Date(2026, time.August, 28, 14, 30, 0, 0, time.FixedZone("fixture", 3*60*60))
	tx := &postgresFakeTx{row: postgresFakeRow{values: []any{"replay", observedAt}}}
	runner := &postgresFakeRunner{tx: tx}
	repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
	identity := validSecureBlobIdentityFixture()

	observation, found, err := repository.LookupSecureBlobObservation(
		scopedPostgresContext(t, testTenantID), identity,
	)
	if err != nil || !found {
		t.Fatalf("LookupSecureBlobObservation() = %#v, %t, %v", observation, found, err)
	}
	if observation.Decision != "replay" || !observation.ObservedAt.Equal(observedAt) ||
		observation.ObservedAt.Location() != time.UTC {
		t.Fatalf("observation = %#v, want replay at UTC %s", observation, observedAt.UTC())
	}
	assertPostgresScope(t, runner.scope, testTenantID)
	if len(tx.calls) != 1 ||
		!strings.Contains(tx.calls[0].query, "messaging.lookup_provider_ingest_blob_observation_v1") ||
		strings.Contains(tx.calls[0].query, "key_ref") || strings.Contains(tx.calls[0].query, "ciphertext") ||
		len(tx.calls[0].args) != 4 || tx.calls[0].args[0] != identity.TenantID ||
		tx.calls[0].args[1] != identity.ID || tx.calls[0].args[2] != identity.ProviderID ||
		tx.calls[0].args[3] != identity.ProviderEventKey {
		t.Fatalf("lookup query/call = %#v", tx.calls)
	}
}

func TestLookupSecureBlobObservationHandlesAbsenceAndFailsClosed(t *testing.T) {
	identity := validSecureBlobIdentityFixture()
	for _, testCase := range []struct {
		name      string
		row       pgx.Row
		runnerErr error
		wantFound bool
		wantErr   error
	}{
		{name: "absent", row: postgresFakeRow{err: pgx.ErrNoRows}},
		{name: "invalid decision", row: postgresFakeRow{values: []any{"stored", time.Now().UTC()}}, wantErr: ErrUnavailable},
		{name: "missing time", row: postgresFakeRow{values: []any{"replay", time.Time{}}}, wantErr: ErrUnavailable},
		{name: "database unavailable", runnerErr: errors.New("database unavailable"), wantErr: ErrUnavailable},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: testCase.row}, err: testCase.runnerErr}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			observation, found, err := repository.LookupSecureBlobObservation(
				scopedPostgresContext(t, testTenantID), identity,
			)
			if !errors.Is(err, testCase.wantErr) || found != testCase.wantFound {
				t.Fatalf("lookup result = %#v, %t, %v; want found=%t error=%v",
					observation, found, err, testCase.wantFound, testCase.wantErr)
			}
			if !found && observation != (SecureBlobObservation{}) {
				t.Fatalf("absent/error observation = %#v, want zero", observation)
			}
		})
	}

	cancelled, cancel := context.WithCancel(scopedPostgresContext(t, testTenantID))
	cancel()
	for _, testCase := range []struct {
		name     string
		ctx      context.Context
		identity SecureBlobIdentity
	}{
		{name: "nil context", identity: identity},
		{name: "missing scope", ctx: context.Background(), identity: identity},
		{name: "cancelled context", ctx: cancelled, identity: identity},
		{name: "cross tenant scope", ctx: scopedPostgresContext(t, testOtherTenant), identity: identity},
		{name: "invalid id", ctx: scopedPostgresContext(t, testTenantID), identity: SecureBlobIdentity{
			TenantID: identity.TenantID, ID: "bad", ProviderID: identity.ProviderID,
			ProviderEventKey: identity.ProviderEventKey,
		}},
		{name: "invalid provider", ctx: scopedPostgresContext(t, testTenantID), identity: SecureBlobIdentity{
			TenantID: identity.TenantID, ID: identity.ID, ProviderID: "dialogic/smpp",
			ProviderEventKey: identity.ProviderEventKey,
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: postgresFakeRow{err: pgx.ErrNoRows}}}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			_, _, err := repository.LookupSecureBlobObservation(testCase.ctx, testCase.identity)
			if !errors.Is(err, ErrInvalidCallback) || runner.calls != 0 {
				t.Fatalf("error/calls = %v/%d, want ErrInvalidCallback/0", err, runner.calls)
			}
		})
	}
}

func TestProviderMessageBindingExistsUsesScopedRLSQuery(t *testing.T) {
	for _, found := range []bool{true, false} {
		t.Run(fmt.Sprintf("found_%t", found), func(t *testing.T) {
			tx := &postgresFakeTx{row: postgresFakeRow{values: []any{found}}}
			runner := &postgresFakeRunner{tx: tx}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			got, err := repository.ProviderMessageBindingExists(
				scopedPostgresContext(t, testTenantID), testTenantID, "dialogic-smpp", "message-123",
			)
			if err != nil || got != found {
				t.Fatalf("binding result/error = %t/%v, want %t/nil", got, err, found)
			}
			assertPostgresScope(t, runner.scope, testTenantID)
			if len(tx.calls) != 1 || !strings.Contains(tx.calls[0].query, "messaging.provider_message_ids") ||
				!strings.Contains(tx.calls[0].query, "binding.deployment_id = $1") || len(tx.calls[0].args) != 4 ||
				tx.calls[0].args[0] != testDeploymentID || tx.calls[0].args[1] != testTenantID ||
				tx.calls[0].args[2] != "dialogic-smpp" || tx.calls[0].args[3] != "message-123" {
				t.Fatalf("binding query/call = %#v", tx.calls)
			}
		})
	}
}

func TestProviderMessageBindingExistsRejectsInvalidInputAndMapsDatabaseError(t *testing.T) {
	validContext := scopedPostgresContext(t, testTenantID)
	for _, testCase := range []struct {
		name         string
		ctx          context.Context
		tenantID     string
		providerID   string
		normalizedID string
	}{
		{name: "missing scope", ctx: context.Background(), tenantID: testTenantID, providerID: "dialogic-smpp", normalizedID: "message-123"},
		{name: "cross tenant", ctx: scopedPostgresContext(t, testOtherTenant), tenantID: testTenantID, providerID: "dialogic-smpp", normalizedID: "message-123"},
		{name: "bad tenant", ctx: validContext, tenantID: "bad", providerID: "dialogic-smpp", normalizedID: "message-123"},
		{name: "bad provider", ctx: validContext, tenantID: testTenantID, providerID: "dialogic/smpp", normalizedID: "message-123"},
		{name: "bad normalized id", ctx: validContext, tenantID: testTenantID, providerID: "dialogic-smpp", normalizedID: "message 123"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: postgresFakeRow{values: []any{true}}}}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			_, err := repository.ProviderMessageBindingExists(
				testCase.ctx, testCase.tenantID, testCase.providerID, testCase.normalizedID,
			)
			if !errors.Is(err, ErrInvalidCallback) || runner.calls != 0 {
				t.Fatalf("error/calls = %v/%d, want ErrInvalidCallback/0", err, runner.calls)
			}
		})
	}

	runner := &postgresFakeRunner{tx: &postgresFakeTx{row: postgresFakeRow{err: errors.New("query failed")}}}
	repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
	_, err := repository.ProviderMessageBindingExists(
		validContext, testTenantID, "dialogic-smpp", "message-123",
	)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("database error = %v, want ErrUnavailable", err)
	}
}

func TestStoreSecureBlobKeepsLegacyV1Call(t *testing.T) {
	tx := &postgresFakeTx{row: postgresFakeRow{values: []any{"stored"}}}
	runner := &postgresFakeRunner{tx: tx}
	repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
	decision, err := repository.StoreSecureBlob(scopedPostgresContext(t, testTenantID), validSecureBlobFixture())
	if err != nil || decision != "stored" {
		t.Fatalf("StoreSecureBlob() = %q, %v", decision, err)
	}
	if len(tx.calls) != 1 || !strings.Contains(tx.calls[0].query, "store_provider_ingest_blob_v1") ||
		strings.Contains(tx.calls[0].query, "store_provider_ingest_blob_v2") {
		t.Fatalf("legacy query changed: %#v", tx.calls)
	}
}

func validSecureBlobIdentityFixture() SecureBlobIdentity {
	input := validSecureBlobFixture()
	return SecureBlobIdentity{
		TenantID: input.TenantID, ID: input.ID,
		ProviderID: input.ProviderID, ProviderEventKey: input.ProviderEventKey,
	}
}

func validSecureBlobFixture() SecureBlobInput {
	ciphertext := []byte("encrypted-provider-evidence")
	return SecureBlobInput{
		TenantID: testTenantID, ID: "a4800000-0000-4000-8000-000000000033",
		ProviderID: "dialogic-smpp", ProviderEventKey: "deliver-sm-event-123",
		KeyRef: "vault://providers/dialogic-smpp", Nonce: []byte("0123456789ab"),
		Ciphertext: ciphertext, CiphertextHash: sha256.Sum256(ciphertext),
	}
}

func withBlobProvider(input SecureBlobInput, providerID string) SecureBlobInput {
	input.ProviderID = providerID
	return input
}

func scopedPostgresContext(t *testing.T, tenantID string) context.Context {
	t.Helper()
	ctx, err := WithRequestScope(context.Background(), RequestScope{
		TenantID: tenantID, ActorID: testActorID, RequestID: testRequestID,
	})
	if err != nil {
		t.Fatalf("WithRequestScope() error = %v", err)
	}
	return ctx
}

func assertPostgresScope(t *testing.T, scope platformpostgres.Scope, tenantID string) {
	t.Helper()
	want := platformpostgres.Scope{
		DeploymentID: testDeploymentID, TenantID: tenantID,
		ActorID: testActorID, RequestID: testRequestID,
	}
	if scope != want {
		t.Fatalf("scope = %#v, want %#v", scope, want)
	}
}
