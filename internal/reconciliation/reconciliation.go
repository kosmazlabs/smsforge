package reconciliation

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/ledger"
)

var (
	ErrInvalidInput        = errors.New("reconciliation: invalid input")
	ErrIdempotencyConflict = errors.New("reconciliation: idempotency conflict")
)

type Disposition string

const (
	DispositionMatched      Disposition = "matched"
	DispositionManualReview Disposition = "manual_review"
)

type Reason string

const (
	ReasonMatched           Reason = "matched"
	ReasonSegmentMismatch   Reason = "segment_mismatch"
	ReasonAmountMismatch    Reason = "amount_mismatch"
	ReasonCurrencyMismatch  Reason = "currency_mismatch"
	ReasonMessageIDMismatch Reason = "message_id_mismatch"
)

type ProviderCDR struct {
	TenantID          string
	ImportID          string
	RecordID          string
	AttemptID         string
	ExternalMessageID string
	ReportedSegments  uint32
	BilledMinor       int64
	Currency          string
	OccurredAt        time.Time
	RawHash           [sha256.Size]byte
}

type AttemptTruth struct {
	TenantID             string
	AttemptID            string
	ExternalMessageID    string
	QuotedSegments       uint32
	ExpectedProviderCost int64
	Currency             string
	PriceQuoteID         string
	LedgerTransactionID  string
}

type Difference struct {
	TenantID            string
	RecordID            string
	AttemptID           string
	Reason              Reason
	Disposition         Disposition
	SegmentDelta        int64
	AmountDeltaMinor    int64
	Currency            string
	PriceQuoteID        string
	LedgerTransactionID string
	ObservedAt          time.Time
}

type Result struct {
	Difference Difference
	Replayed   bool
}

type IngestPort interface {
	Ingest(context.Context, ProviderCDR, AttemptTruth) (Result, error)
}

type storedResult struct {
	fingerprint [sha256.Size]byte
	result      Result
}

type FakeIngest struct {
	mu      sync.Mutex
	records map[string]storedResult
}

func NewFakeIngest(environment core.Environment) (*FakeIngest, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &FakeIngest{records: make(map[string]storedResult)}, nil
}

func (fake *FakeIngest) Ingest(ctx context.Context, cdr ProviderCDR, truth AttemptTruth) (Result, error) {
	if fake == nil || ctx == nil {
		return Result{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if !validCDR(cdr) || !validTruth(truth) || cdr.TenantID != truth.TenantID || cdr.AttemptID != truth.AttemptID {
		return Result{}, ErrInvalidInput
	}
	fingerprint := sha256.Sum256([]byte(core.HashCanonical(
		cdr.ImportID, cdr.RecordID, cdr.AttemptID, cdr.ExternalMessageID,
		intString(uint64(cdr.ReportedSegments)), signedString(cdr.BilledMinor), cdr.Currency,
		cdr.OccurredAt.UTC().Format(time.RFC3339Nano), string(cdr.RawHash[:]),
		truth.ExternalMessageID, intString(uint64(truth.QuotedSegments)),
		signedString(truth.ExpectedProviderCost), truth.Currency, truth.PriceQuoteID,
		truth.LedgerTransactionID,
	)))
	key := cdr.TenantID + "\x00" + cdr.RecordID

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if previous, ok := fake.records[key]; ok {
		if previous.fingerprint != fingerprint {
			return Result{}, ErrIdempotencyConflict
		}
		replayed := previous.result
		replayed.Replayed = true
		return replayed, nil
	}

	difference := compare(cdr, truth)
	result := Result{Difference: difference}
	fake.records[key] = storedResult{fingerprint: fingerprint, result: result}
	return result, nil
}

func compare(cdr ProviderCDR, truth AttemptTruth) Difference {
	difference := Difference{
		TenantID: cdr.TenantID, RecordID: cdr.RecordID, AttemptID: cdr.AttemptID,
		Reason: ReasonMatched, Disposition: DispositionMatched, Currency: cdr.Currency,
		PriceQuoteID: truth.PriceQuoteID, LedgerTransactionID: truth.LedgerTransactionID,
		ObservedAt: cdr.OccurredAt.UTC(),
	}
	segmentDifference, err := ledger.ReconcileProviderCDR(cdr.AttemptID, truth.QuotedSegments, cdr.ReportedSegments)
	if err != nil {
		return Difference{}
	}
	difference.SegmentDelta = segmentDifference.DeltaSegments
	difference.AmountDeltaMinor = cdr.BilledMinor - truth.ExpectedProviderCost
	switch {
	case cdr.ExternalMessageID != truth.ExternalMessageID:
		difference.Reason = ReasonMessageIDMismatch
	case segmentDifference.RequiresReview:
		difference.Reason = ReasonSegmentMismatch
	case cdr.Currency != truth.Currency:
		difference.Reason = ReasonCurrencyMismatch
	case difference.AmountDeltaMinor != 0:
		difference.Reason = ReasonAmountMismatch
	}
	if difference.Reason != ReasonMatched {
		difference.Disposition = DispositionManualReview
	}
	return difference
}

func validCDR(cdr ProviderCDR) bool {
	return safeToken(cdr.TenantID) && safeToken(cdr.ImportID) && safeToken(cdr.RecordID) &&
		safeToken(cdr.AttemptID) && safeToken(cdr.ExternalMessageID) && cdr.ReportedSegments > 0 &&
		cdr.BilledMinor >= 0 && validCurrency(cdr.Currency) && !cdr.OccurredAt.IsZero() &&
		cdr.RawHash != ([sha256.Size]byte{})
}

func validTruth(truth AttemptTruth) bool {
	return safeToken(truth.TenantID) && safeToken(truth.AttemptID) && safeToken(truth.ExternalMessageID) &&
		truth.QuotedSegments > 0 && truth.ExpectedProviderCost >= 0 && validCurrency(truth.Currency) &&
		safeToken(truth.PriceQuoteID) && safeToken(truth.LedgerTransactionID)
}

func safeToken(value string) bool {
	return value != "" && len(value) <= 200 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}

func validCurrency(value string) bool {
	if len(value) != 3 {
		return false
	}
	for _, character := range value {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}

func intString(value uint64) string {
	if value == 0 {
		return "0"
	}
	var buffer [20]byte
	index := len(buffer)
	for value > 0 {
		index--
		buffer[index] = byte('0' + value%10)
		value /= 10
	}
	return string(buffer[index:])
}

func signedString(value int64) string {
	if value >= 0 {
		return intString(uint64(value))
	}
	if value == math.MinInt64 {
		return "-9223372036854775808"
	}
	return "-" + intString(uint64(-value))
}

var _ IngestPort = (*FakeIngest)(nil)
