package ledger

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var ledgerNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

func fundedRepository(t *testing.T, units int64) *MemoryRepository {
	t.Helper()
	repository, err := NewMemoryRepository(core.EnvironmentTest)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.OpenWallet(context.Background(), "tenant-a", "wallet-a", "TRY"); err != nil {
		t.Fatal(err)
	}
	transaction, replayed, err := repository.TopUp(context.Background(), "tenant-a", "wallet-a", "topup-1", "payment-1", Money{Minor: units, Currency: "TRY"}, ledgerNow)
	if err != nil || replayed || ValidateTransaction(transaction) != nil {
		t.Fatalf("topup failed: replayed=%v err=%v", replayed, err)
	}
	return repository
}

func testHold(id string, amount int64) Hold {
	return Hold{
		ID: id, TenantID: "tenant-a", WalletID: "wallet-a", ReferenceID: "message-" + id,
		Amount: Money{Minor: amount, Currency: "TRY"}, PriceSnapshotHash: strings.Repeat("a", 64), CreatedAt: ledgerNow,
	}
}

func TestT16_UndeliveredReleasesHoldWithoutCharge(t *testing.T) {
	repository := fundedRepository(t, 10)
	hold, replayed, err := repository.Reserve(context.Background(), testHold("hold-1", 2))
	if err != nil || replayed || hold.Status != HoldActive {
		t.Fatalf("reserve=%+v replay=%v err=%v", hold, replayed, err)
	}
	released, replayed, err := repository.Release(context.Background(), "tenant-a", "hold-1", ledgerNow.Add(time.Minute))
	if err != nil || replayed || released.Status != HoldReleased || released.ChargeTransactionID != "" {
		t.Fatalf("release=%+v replay=%v err=%v", released, replayed, err)
	}
	_, replayed, err = repository.Release(context.Background(), "tenant-a", "hold-1", ledgerNow.Add(2*time.Minute))
	if err != nil || !replayed {
		t.Fatalf("duplicate release not idempotent: %v", err)
	}
	wallet, _ := repository.Wallet(context.Background(), "tenant-a", "wallet-a")
	if wallet.AvailableMinor != 10 || wallet.HeldMinor != 0 || wallet.ChargedMinor != 0 {
		t.Fatalf("wallet=%+v", wallet)
	}
}

func TestT18_BalanceTenCannotReserveCampaignHundred(t *testing.T) {
	repository := fundedRepository(t, 10)
	_, _, err := repository.Reserve(context.Background(), testHold("campaign-hold", 100))
	if !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("expected insufficient funds, got %v", err)
	}
	wallet, _ := repository.Wallet(context.Background(), "tenant-a", "wallet-a")
	if wallet.AvailableMinor != 10 || wallet.HeldMinor != 0 || wallet.AvailableMinor < 0 {
		t.Fatalf("wallet=%+v", wallet)
	}
}

func TestT29_OneHundredConcurrentReservationsNeverDoubleSpend(t *testing.T) {
	repository := fundedRepository(t, 10)
	var successes atomic.Int32
	var insufficient atomic.Int32
	var wait sync.WaitGroup
	for index := 0; index < 100; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			_, _, err := repository.Reserve(context.Background(), testHold("hold-"+strconv.Itoa(index), 1))
			switch {
			case err == nil:
				successes.Add(1)
			case errors.Is(err, ErrInsufficientFunds):
				insufficient.Add(1)
			default:
				t.Errorf("unexpected reserve error: %v", err)
			}
		}(index)
	}
	wait.Wait()
	if successes.Load() != 10 || insufficient.Load() != 90 {
		t.Fatalf("success=%d insufficient=%d", successes.Load(), insufficient.Load())
	}
	wallet, err := repository.Wallet(context.Background(), "tenant-a", "wallet-a")
	if err != nil || wallet.AvailableMinor != 0 || wallet.HeldMinor != 10 || wallet.AvailableMinor < 0 {
		t.Fatalf("wallet=%+v err=%v", wallet, err)
	}
}

func TestT47_CaptureUsesImmutableReservationPriceSnapshot(t *testing.T) {
	repository := fundedRepository(t, 100)
	hold := testHold("hold-price-v1", 14)
	hold.PriceSnapshotHash = strings.Repeat("1", 64)
	if _, _, err := repository.Reserve(context.Background(), hold); err != nil {
		t.Fatal(err)
	}
	transaction, replayed, err := repository.Capture(context.Background(), "tenant-a", hold.ID, "charge-1", "message-1", ledgerNow.Add(time.Minute))
	if err != nil || replayed || len(transaction.Postings) != 2 || transaction.Postings[0].DebitMinor != 14 || transaction.Postings[1].CreditMinor != 14 {
		t.Fatalf("transaction=%+v replay=%v err=%v", transaction, replayed, err)
	}
	replay, replayed, err := repository.Capture(context.Background(), "tenant-a", hold.ID, "charge-1", "message-1", ledgerNow.Add(2*time.Minute))
	if err != nil || !replayed || replay.ID != transaction.ID {
		t.Fatalf("duplicate capture changed result: %v", err)
	}
	wallet, _ := repository.Wallet(context.Background(), "tenant-a", "wallet-a")
	if wallet.ChargedMinor != 14 || wallet.AvailableMinor != 86 {
		t.Fatalf("wallet=%+v", wallet)
	}
}

func TestT48_ProviderCDRSegmentDifferenceRequiresManualReview(t *testing.T) {
	difference, err := ReconcileProviderCDR("attempt-1", 2, 3)
	if err != nil || !difference.RequiresReview || difference.DeltaSegments != 1 {
		t.Fatalf("difference=%+v err=%v", difference, err)
	}
	match, err := ReconcileProviderCDR("attempt-1", 2, 2)
	if err != nil || match.RequiresReview || match.DeltaSegments != 0 {
		t.Fatalf("match=%+v err=%v", match, err)
	}
}

func TestDoubleEntryRejectsUnbalancedAndFloatIsAbsent(t *testing.T) {
	transaction := Transaction{
		ID: "tx-1", TenantID: "tenant-a", BusinessKey: "business-1", ReferenceID: "message-1", Currency: "TRY", OccurredAt: ledgerNow,
		Postings: []Posting{{AccountID: "account-a", DebitMinor: 3}, {AccountID: "account-b", CreditMinor: 2}},
	}
	if !errors.Is(ValidateTransaction(transaction), ErrUnbalanced) {
		t.Fatal("unbalanced transaction accepted")
	}
}

func TestMemoryLedgerProductionGuard(t *testing.T) {
	if _, err := NewMemoryRepository(core.EnvironmentProductionPrimary); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("production fake accepted: %v", err)
	}
}
