package postgres

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

func postgresDispatchEvent() worker.DispatchEvent {
	return worker.DispatchEvent{
		EventID:         "a3800000-0000-4000-8000-000000000101",
		DeploymentID:    postgresDeployment,
		TenantID:        postgresTenant,
		MessageID:       "a3800000-0000-4000-8000-000000000001",
		AttemptID:       "a3800000-0000-4000-8000-000000000011",
		AttemptNumber:   1,
		RouteID:         "route-primary",
		ProviderID:      "provider-a",
		MessageClass:    "commercial",
		DuplicatePolicy: "prefer_no_duplicate",
		RequestHash:     sha256.Sum256([]byte("dispatch-request")),
		DeploymentEpoch: 7,
		CorrelationID:   postgresRequest,
		ReadyAt:         time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC),
	}
}

func pointer[T any](value T) *T { return &value }

func TestProviderRepositoryClaimsStableDispatchEventAndScansOpaqueWork(t *testing.T) {
	t.Parallel()
	event := postgresDispatchEvent()
	destination := sha256.Sum256([]byte("destination"))
	claimHash := worker.DispatchClaimHash(event)
	runner := &recordingRunner{rowFunc: func(query string, args []any) Row {
		if !strings.Contains(query, "claim_dispatch_attempt_v2") || len(args) != 11 ||
			args[1] != event.EventID || args[2] != event.AttemptID || args[3] != event.MessageID ||
			args[4] != event.AttemptNumber || args[10] != int64(event.DeploymentEpoch) {
			t.Fatalf("query=%s args=%#v", query, args)
		}
		return valueRow{values: []any{
			"claimed", pointer("commercial"), destination[:],
			pointer("enc://phase3/destination/ref"), pointer("enc://phase3/body/ref"),
			pointer("gsm7"), pointer(int32(10)), pointer("prefer_no_duplicate"),
			pointer("route-primary"), pointer("provider-a"), event.RequestHash[:],
			pointer(int64(7)), claimHash[:],
		}}
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)
	result, err := repository.ClaimAttempt(scopedContext(t), event)
	if err != nil || result.Decision != worker.Claimed || result.ClaimHash != claimHash ||
		result.Work.MessageID != event.MessageID || result.Work.RequestHash != event.RequestHash ||
		result.Work.DeploymentEpoch != event.DeploymentEpoch || len(result.Work.DestinationToken) != sha256.Size {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestProviderRepositoryReturnsReplayDecisionsWithoutDispatchSecrets(t *testing.T) {
	t.Parallel()
	for _, decision := range []worker.ClaimDecision{worker.CompletedReplay, worker.InFlightUnknown} {
		decision := decision
		t.Run(string(decision), func(t *testing.T) {
			t.Parallel()
			event := postgresDispatchEvent()
			claimHash := worker.DispatchClaimHash(event)
			runner := &recordingRunner{rowFunc: func(string, []any) Row {
				return valueRow{values: []any{
					string(decision), (*string)(nil), []byte(nil), (*string)(nil), (*string)(nil),
					(*string)(nil), (*int32)(nil), (*string)(nil), (*string)(nil), (*string)(nil),
					[]byte(nil), (*int64)(nil), claimHash[:],
				}}
			}}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			result, err := repository.ClaimAttempt(scopedContext(t), event)
			if err != nil || result.Decision != decision || result.ClaimHash != claimHash || result.Work.MessageID != "" {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

func TestProviderRepositoryFailsClosedOnMalformedClaimResult(t *testing.T) {
	t.Parallel()
	event := postgresDispatchEvent()
	runner := &recordingRunner{rowFunc: func(string, []any) Row {
		return valueRow{values: []any{
			"claimed", pointer("commercial"), make([]byte, sha256.Size),
			pointer("enc://phase3/destination/ref"), pointer("enc://phase3/body/ref"),
			pointer("gsm7"), pointer(int32(10)), pointer("prefer_no_duplicate"),
			pointer("route-primary"), pointer("provider-a"), event.RequestHash[:],
			pointer(int64(7)), []byte{1},
		}}
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)
	_, err := repository.ClaimAttempt(scopedContext(t), event)
	if !errors.Is(err, ErrCorruptRecord) {
		t.Fatalf("err=%v", err)
	}
}

func TestProviderRepositoryRejectsDeploymentOrTenantScopeSpoof(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowFunc: func(string, []any) Row {
		t.Fatal("spoof reached PostgreSQL")
		return valueRow{}
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)
	event := postgresDispatchEvent()
	event.DeploymentID = "30000000-0000-4000-8000-000000000099"
	if _, err := repository.ClaimAttempt(scopedContext(t), event); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("deployment spoof err=%v", err)
	}
	event = postgresDispatchEvent()
	event.TenantID = "40000000-0000-4000-8000-00000000000b"
	if _, err := repository.ClaimAttempt(scopedContext(t), event); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("tenant spoof err=%v", err)
	}
}
