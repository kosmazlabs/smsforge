package worker

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

var loadTestTime = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type loadClock struct{}

func (loadClock) Now() time.Time { return loadTestTime }

type loadIDs struct{ next atomic.Uint64 }

func (ids *loadIDs) NewID() (string, error) {
	return fmt.Sprintf("d1000000-0000-4000-8000-%012x", ids.next.Add(1)), nil
}

type loadConsent struct{}

type loadSendGate struct{}

func (loadSendGate) Authorize(context.Context, SendGateRequest) error { return nil }

func (loadConsent) Check(context.Context, Identity, string, messaging.ServerMessageClass) (ConsentDisposition, error) {
	return ConsentAllowed, nil
}

type loadQuote struct{}

func (loadQuote) Quote(_ context.Context, _ Identity, body string, variables map[string]string, _ messaging.ServerMessageClass) (messaging.Quote, error) {
	return messaging.RenderAndQuote(body, variables, messaging.RouteQuotePolicy{
		RouteID: "load-route", PriceVersion: "load-price-v1", UnitPriceMinor: 7,
		Currency: "TRY", Limits: smsencoding.DefaultLimits(),
	})
}

type loadBalance struct{}

func (loadBalance) Authorize(context.Context, Identity, int64, string, string) (bool, error) {
	return true, nil
}

type loadProtection struct{}

func (loadProtection) Protect(_ context.Context, _ Identity, destination, body string) (ProtectedPayload, error) {
	digest := sha256.Sum256([]byte(destination))
	if destination == "" || body == "" {
		return ProtectedPayload{}, ErrUnavailable
	}
	return ProtectedPayload{
		DestinationToken: digest, EncryptedDestinationRef: "enc://load/destination/ref",
		EncryptedBodyRef: "enc://load/body/ref",
	}, nil
}

type loadStored struct {
	hash     [sha256.Size]byte
	response Response
}

type loadRepository struct {
	mu      sync.Mutex
	entries map[string]loadStored
}

func (repository *loadRepository) Accept(_ context.Context, command PersistCommand) (Response, bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	key := command.Identity.TenantID + "|" + command.Endpoint + "|" + command.IdempotencyKey
	if existing, found := repository.entries[key]; found {
		if existing.hash != command.RequestHash {
			return Response{}, false, messaging.ErrIdempotencyConflict
		}
		return existing.response, true, nil
	}
	repository.entries[key] = loadStored{hash: command.RequestHash, response: command.Response}
	return command.Response, false, nil
}

func BenchmarkMessageAcceptance(b *testing.B) {
	const idempotencyWindow = uint64(65_536)
	initialCapacity := b.N
	if initialCapacity > int(idempotencyWindow) {
		initialCapacity = int(idempotencyWindow)
	}
	repository := &loadRepository{entries: make(map[string]loadStored, initialCapacity)}
	service, err := NewService(
		loadSendGate{}, loadConsent{}, loadQuote{}, loadBalance{}, loadProtection{},
		&loadIDs{}, loadClock{}, repository,
	)
	if err != nil {
		b.Fatal(err)
	}
	var sequence atomic.Uint64
	var accepted atomic.Uint64
	var replays atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(parallel *testing.PB) {
		for parallel.Next() {
			current := sequence.Add(1)
			slot := ((current - 1) % idempotencyWindow) + 1
			requestID := fmt.Sprintf("e1000000-0000-4000-8000-%012x", slot)
			response, replayed, submitErr := service.Submit(context.Background(), SubmitCommand{
				Identity: Identity{
					DeploymentID: "30000000-0000-4000-8000-000000000001",
					TenantID:     "40000000-0000-4000-8000-00000000000a",
					PrincipalID:  "50000000-0000-4000-8000-00000000000a",
					RequestID:    requestID,
				},
				IdempotencyKey: fmt.Sprintf("load-%d", slot),
				Submission: Submission{
					BrandID:         "a0000000-0000-4000-8000-000000000002",
					HeaderID:        "a0000000-0000-4000-8000-000000000003",
					MessageClass:    "transactional",
					Body:            "Yerel kisa yuk testi",
					Recipients:      []RecipientInput{{MSISDN: "+905551111111"}},
					DuplicatePolicy: string(messaging.PreferNoDuplicate),
				},
			})
			if submitErr != nil || response.AcceptedCount != 1 || response.RejectedCount != 0 {
				b.Errorf("submit %d: replayed=%v accepted=%d rejected=%d err=%v", current, replayed, response.AcceptedCount, response.RejectedCount, submitErr)
				return
			}
			if replayed {
				replays.Add(1)
			}
			accepted.Add(1)
		}
	})
	b.StopTimer()
	if got := accepted.Load(); got != uint64(b.N) {
		b.Fatalf("accepted=%d want=%d", got, b.N)
	}
	expectedEntries := b.N
	if expectedEntries > int(idempotencyWindow) {
		expectedEntries = int(idempotencyWindow)
	}
	if got := len(repository.entries); got != expectedEntries {
		b.Fatalf("durable entries=%d want=%d", got, expectedEntries)
	}
	b.ReportMetric(1, "accepted/op")
	b.ReportMetric(100*float64(replays.Load())/float64(b.N), "replay_pct")
}
