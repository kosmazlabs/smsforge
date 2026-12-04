package billing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
)

var (
	ErrInvalidPricing      = errors.New("invalid pricing input")
	ErrPricingNotEffective = errors.New("pricing rule is not approved and effective")
	ErrIdempotencyConflict = errors.New("billing idempotency conflict")
)

type QuoteSource string

const (
	QuoteMessage  QuoteSource = "message"
	QuoteCampaign QuoteSource = "campaign"
	QuoteTestSend QuoteSource = "test_send"
	QuotePackage  QuoteSource = "package"
)

type PriceRule struct {
	ID                 string
	PriceListID        string
	PriceListVersion   uint32
	OperatorCode       string
	MessageClass       string
	MinSegments        uint64
	MaxSegments        uint64
	UnitMinor          int64
	Currency           string
	Approved           bool
	EffectiveFrom      time.Time
	EffectiveUntil     time.Time
	RuleHash           [sha256.Size]byte
	CapabilitySnapshot map[string]string
}

type QuoteRequest struct {
	ID              string
	TenantID        string
	Source          QuoteSource
	SourceReference string
	SegmentCount    uint64
	QuotedAt        time.Time
	ExpiresAt       time.Time
}

type Quote struct {
	ID                 string
	TenantID           string
	PriceListID        string
	PriceListVersion   uint32
	PriceRuleID        string
	Source             QuoteSource
	SourceReference    string
	SegmentCount       uint64
	UnitMinor          int64
	SubtotalMinor      int64
	Currency           string
	RuleHash           [sha256.Size]byte
	CapabilitySnapshot map[string]string
	QuotedAt           time.Time
	ExpiresAt          time.Time
	Hash               [sha256.Size]byte
}

// BuildQuote snapshots every mutable pricing input. A later price-list change
// can only create a new quote and cannot alter the charge represented here.
func BuildQuote(rule PriceRule, request QuoteRequest) (Quote, error) {
	if !safeToken(rule.ID) || !safeToken(rule.PriceListID) || rule.PriceListVersion == 0 ||
		!safeToken(request.ID) || !safeToken(request.TenantID) || !safeToken(request.SourceReference) ||
		!validSource(request.Source) || !validCurrency(rule.Currency) || !rule.Approved ||
		rule.UnitMinor <= 0 || request.SegmentCount == 0 || request.SegmentCount < rule.MinSegments ||
		(rule.MaxSegments != 0 && request.SegmentCount > rule.MaxSegments) ||
		request.QuotedAt.IsZero() || !request.ExpiresAt.After(request.QuotedAt) ||
		request.QuotedAt.Before(rule.EffectiveFrom) ||
		(!rule.EffectiveUntil.IsZero() && !request.QuotedAt.Before(rule.EffectiveUntil)) ||
		rule.RuleHash == ([sha256.Size]byte{}) || request.SegmentCount > uint64(math.MaxInt64/rule.UnitMinor) {
		if !rule.Approved || request.QuotedAt.Before(rule.EffectiveFrom) ||
			(!rule.EffectiveUntil.IsZero() && !request.QuotedAt.Before(rule.EffectiveUntil)) {
			return Quote{}, ErrPricingNotEffective
		}
		return Quote{}, ErrInvalidPricing
	}
	capabilities := cloneMap(rule.CapabilitySnapshot)
	quote := Quote{
		ID: request.ID, TenantID: request.TenantID, PriceListID: rule.PriceListID,
		PriceListVersion: rule.PriceListVersion, PriceRuleID: rule.ID, Source: request.Source,
		SourceReference: request.SourceReference, SegmentCount: request.SegmentCount,
		UnitMinor: rule.UnitMinor, SubtotalMinor: int64(request.SegmentCount) * rule.UnitMinor,
		Currency: rule.Currency, RuleHash: rule.RuleHash, CapabilitySnapshot: capabilities,
		QuotedAt: request.QuotedAt.UTC(), ExpiresAt: request.ExpiresAt.UTC(),
	}
	manifest := struct {
		ID, TenantID, PriceListID, PriceRuleID, Source, SourceReference string
		PriceListVersion                                                uint32
		SegmentCount                                                    uint64
		UnitMinor, SubtotalMinor                                        int64
		Currency, RuleHash, QuotedAt, ExpiresAt                         string
		Capabilities                                                    map[string]string
	}{
		quote.ID, quote.TenantID, quote.PriceListID, quote.PriceRuleID, string(quote.Source),
		quote.SourceReference, quote.PriceListVersion, quote.SegmentCount, quote.UnitMinor,
		quote.SubtotalMinor, quote.Currency, hex.EncodeToString(quote.RuleHash[:]),
		quote.QuotedAt.Format(time.RFC3339Nano), quote.ExpiresAt.Format(time.RFC3339Nano), capabilities,
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return Quote{}, ErrInvalidPricing
	}
	quote.Hash = sha256.Sum256(encoded)
	return quote, nil
}

type QuoteStore interface {
	Put(Quote) (stored Quote, replayed bool, err error)
}

func validSource(source QuoteSource) bool {
	switch source {
	case QuoteMessage, QuoteCampaign, QuoteTestSend, QuotePackage:
		return true
	default:
		return false
	}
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

func cloneMap(source map[string]string) map[string]string {
	if source == nil {
		return map[string]string{}
	}
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}
