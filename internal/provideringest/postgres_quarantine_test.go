package provideringest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestStoreQuarantineUsesScopedRPCAndReturnsDurableObservation(t *testing.T) {
	input := validQuarantineFixture()
	quarantinedAt := input.ObservedAt.Add(2 * time.Minute).In(time.FixedZone("fixture", 3*60*60))
	tx := &postgresFakeTx{row: postgresFakeRow{values: []any{
		"stored", input.ID, input.ObservedAt.In(time.FixedZone("observed", -4*60*60)), quarantinedAt,
	}}}
	runner := &postgresFakeRunner{tx: tx}
	repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}

	observation, err := repository.StoreQuarantine(scopedPostgresContext(t, testTenantID), input)
	if err != nil {
		t.Fatalf("StoreQuarantine() error = %v", err)
	}
	if observation.Decision != "stored" || observation.ResourceID != input.ID ||
		!observation.ObservedAt.Equal(input.ObservedAt) ||
		!observation.QuarantinedAt.Equal(quarantinedAt) ||
		observation.ObservedAt.Location() != time.UTC || observation.QuarantinedAt.Location() != time.UTC {
		t.Fatalf("observation = %#v", observation)
	}
	assertPostgresScope(t, runner.scope, testTenantID)
	if runner.calls != 1 || len(tx.calls) != 1 {
		t.Fatalf("transaction/query calls = %d/%d, want 1/1", runner.calls, len(tx.calls))
	}
	call := tx.calls[0]
	if !strings.Contains(call.query, "messaging.store_provider_ingest_quarantine_v1") ||
		strings.Contains(call.query, "INSERT INTO") || len(call.args) != 10 {
		t.Fatalf("quarantine query/call = %#v", call)
	}
	if call.args[0] != input.TenantID || call.args[1] != input.ID || call.args[2] != input.ProviderID ||
		call.args[3] != input.CallbackKind || call.args[4] != input.ProviderEventKey ||
		call.args[5] != input.BlobID || call.args[6] != input.ReasonCode || call.args[9] != input.OutboxID {
		t.Fatalf("quarantine identity args = %#v", call.args)
	}
	observedArgument, ok := call.args[7].(time.Time)
	if !ok || !observedArgument.Equal(input.ObservedAt) || observedArgument.Location() != time.UTC {
		t.Fatalf("observed_at arg = %#v", call.args[7])
	}
	hashArgument, ok := call.args[8].([]byte)
	if !ok || !bytes.Equal(hashArgument, input.RequestHash[:]) {
		t.Fatalf("request hash arg = %#v", call.args[8])
	}
}

func TestStoreQuarantineAcceptsReplayAndFailsClosedOnDatabaseResults(t *testing.T) {
	input := validQuarantineFixture()
	quarantinedAt := input.ObservedAt.Add(time.Minute)
	for _, testCase := range []struct {
		name      string
		row       pgx.Row
		runnerErr error
		want      QuarantineObservation
		wantErr   error
	}{
		{
			name: "replay", row: postgresFakeRow{values: []any{
				"replay", input.ID, input.ObservedAt, quarantinedAt,
			}},
			want: QuarantineObservation{
				Decision: "replay", ResourceID: input.ID,
				ObservedAt: input.ObservedAt.UTC(), QuarantinedAt: quarantinedAt.UTC(),
			},
		},
		{name: "unknown decision", row: postgresFakeRow{values: []any{"unknown", input.ID, input.ObservedAt, quarantinedAt}}, wantErr: ErrUnavailable},
		{name: "wrong resource", row: postgresFakeRow{values: []any{"stored", input.BlobID, input.ObservedAt, quarantinedAt}}, wantErr: ErrUnavailable},
		{name: "changed observation", row: postgresFakeRow{values: []any{"stored", input.ID, input.ObservedAt.Add(time.Second), quarantinedAt}}, wantErr: ErrUnavailable},
		{name: "missing observation", row: postgresFakeRow{values: []any{"stored", input.ID, time.Time{}, quarantinedAt}}, wantErr: ErrUnavailable},
		{name: "missing quarantine time", row: postgresFakeRow{values: []any{"stored", input.ID, input.ObservedAt, time.Time{}}}, wantErr: ErrUnavailable},
		{name: "quarantine predates evidence", row: postgresFakeRow{values: []any{"stored", input.ID, input.ObservedAt, input.ObservedAt.Add(-time.Second)}}, wantErr: ErrUnavailable},
		{name: "replay conflict", row: postgresFakeRow{err: &pgconn.PgError{Code: "23514"}}, wantErr: ErrConflict},
		{name: "identity collision", row: postgresFakeRow{err: &pgconn.PgError{Code: "23505"}}, wantErr: ErrConflict},
		{name: "database unavailable", runnerErr: errors.New("database unavailable"), wantErr: ErrUnavailable},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: testCase.row}, err: testCase.runnerErr}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			got, err := repository.StoreQuarantine(scopedPostgresContext(t, testTenantID), input)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("error = %v, want %v", err, testCase.wantErr)
			}
			if err == nil && got != testCase.want {
				t.Fatalf("observation = %#v, want %#v", got, testCase.want)
			}
			if err != nil && got != (QuarantineObservation{}) {
				t.Fatalf("error observation = %#v, want zero", got)
			}
		})
	}
}

func TestStoreQuarantineRejectsInvalidScopeAndCanonicalFieldsBeforeTransaction(t *testing.T) {
	valid := validQuarantineFixture()
	cancelled, cancel := context.WithCancel(scopedPostgresContext(t, testTenantID))
	cancel()
	for _, testCase := range []struct {
		name  string
		ctx   context.Context
		input QuarantineInput
	}{
		{name: "nil context", input: valid},
		{name: "missing scope", ctx: context.Background(), input: valid},
		{name: "cancelled context", ctx: cancelled, input: valid},
		{name: "cross tenant scope", ctx: scopedPostgresContext(t, testOtherTenant), input: valid},
		{name: "invalid tenant", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.TenantID = "bad" })},
		{name: "invalid id", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.ID = "bad" })},
		{name: "invalid blob id", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.BlobID = "bad" })},
		{name: "invalid outbox id", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.OutboxID = "bad" })},
		{name: "reused id", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.OutboxID = value.ID })},
		{name: "invalid provider", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.ProviderID = "dialogic/smpp" })},
		{name: "unsafe event key", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.ProviderEventKey = "event key" })},
		{name: "zero observed time", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.ObservedAt = time.Time{} })},
		{name: "zero request hash", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.RequestHash = [sha256.Size]byte{} })},
		{name: "unknown callback kind", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.CallbackKind = "receipt" })},
		{name: "unknown reason", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.ReasonCode = "RAW_PROVIDER_ERROR" })},
		{name: "dlr reason on inbound", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.CallbackKind = "inbound" })},
		{name: "mo reason on delivery", ctx: scopedPostgresContext(t, testTenantID), input: mutateQuarantine(valid, func(value *QuarantineInput) { value.ReasonCode = QuarantineReasonUnsupportedMODataCoding })},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			runner := &postgresFakeRunner{tx: &postgresFakeTx{row: postgresFakeRow{values: []any{
				"stored", valid.ID, valid.ObservedAt, valid.ObservedAt.Add(time.Second),
			}}}}
			repository := &PostgresRepository{runner: runner, deploymentID: testDeploymentID}
			_, err := repository.StoreQuarantine(testCase.ctx, testCase.input)
			if !errors.Is(err, ErrInvalidCallback) || runner.calls != 0 {
				t.Fatalf("error/calls = %v/%d, want ErrInvalidCallback/0", err, runner.calls)
			}
		})
	}

	var nilRepository *PostgresRepository
	if _, err := nilRepository.StoreQuarantine(scopedPostgresContext(t, testTenantID), valid); !errors.Is(err, ErrInvalidCallback) {
		t.Fatalf("nil repository error = %v, want ErrInvalidCallback", err)
	}
}

func TestValidQuarantineInputAllowsOnlyCanonicalReasonKindPairs(t *testing.T) {
	valid := validQuarantineFixture()
	for _, testCase := range []struct {
		kind   string
		reason string
		want   bool
	}{
		{kind: "delivery", reason: QuarantineReasonUnknownDLRStatus, want: true},
		{kind: "inbound", reason: QuarantineReasonUnsupportedMODataCoding, want: true},
		{kind: "delivery", reason: QuarantineReasonInvalidProviderSemantics, want: true},
		{kind: "inbound", reason: QuarantineReasonInvalidProviderSemantics, want: true},
		{kind: "delivery", reason: QuarantineReasonUnsupportedMODataCoding},
		{kind: "inbound", reason: QuarantineReasonUnknownDLRStatus},
	} {
		input := valid
		input.CallbackKind = testCase.kind
		input.ReasonCode = testCase.reason
		if got := validQuarantineInput(input); got != testCase.want {
			t.Fatalf("validQuarantineInput(%q,%q) = %t, want %t", testCase.kind, testCase.reason, got, testCase.want)
		}
	}
}

func validQuarantineFixture() QuarantineInput {
	return QuarantineInput{
		TenantID:         testTenantID,
		ID:               "a4800000-0000-4000-8000-000000000044",
		ProviderID:       "dialogic-smpp",
		CallbackKind:     "delivery",
		ProviderEventKey: "deliver-sm-event-123",
		BlobID:           "a4800000-0000-4000-8000-000000000033",
		ReasonCode:       QuarantineReasonUnknownDLRStatus,
		ObservedAt:       time.Date(2026, time.August, 28, 14, 15, 16, 123000000, time.FixedZone("fixture", 3*60*60)),
		RequestHash:      sha256.Sum256([]byte("canonical-provider-semantic-quarantine")),
		OutboxID:         "a4800000-0000-4000-8000-000000000045",
	}
}

func mutateQuarantine(input QuarantineInput, mutation func(*QuarantineInput)) QuarantineInput {
	mutation(&input)
	return input
}
