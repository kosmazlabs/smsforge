package billing

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/big"
	"sort"
	"time"
)

var (
	ErrTaxDecisionUnavailable = errors.New("approved external tax decision unavailable")
	ErrTaxOverflow            = errors.New("tax calculation overflow")
)

type TaxRequest struct {
	TenantID  string
	Currency  string
	Subtotal  int64
	InvoiceAt time.Time
}

type TaxRate struct {
	Type               string
	Version            uint32
	BasisPoints        uint32
	Order              uint8
	CompoundOnPrevious bool
}

type TaxDecision struct {
	Approved          bool
	ExternalReference string
	EvidenceHash      [sha256.Size]byte
	EffectiveFrom     time.Time
	EffectiveUntil    time.Time
	Rates             []TaxRate
}

type TaxDecisionPort interface {
	Decide(context.Context, TaxRequest) (TaxDecision, error)
}

type TaxLine struct {
	Type        string
	Version     uint32
	BasisPoints uint32
	BaseMinor   int64
	TaxMinor    int64
}

type TaxResult struct {
	SubtotalMinor    int64
	TaxMinor         int64
	TotalMinor       int64
	Currency         string
	DecisionRef      string
	DecisionEvidence [sha256.Size]byte
	Lines            []TaxLine
}

// CalculateInvoiceTax fails closed unless an external professional decision
// supplies both VAT and OIV (a zero OIV rate remains an explicit decision).
// Positive exact integers use deterministic half-up rounding.
func CalculateInvoiceTax(ctx context.Context, port TaxDecisionPort, request TaxRequest) (TaxResult, error) {
	if ctx == nil || port == nil || !safeToken(request.TenantID) || !validCurrency(request.Currency) ||
		request.Subtotal <= 0 || request.InvoiceAt.IsZero() {
		return TaxResult{}, ErrInvalidPricing
	}
	decision, err := port.Decide(ctx, request)
	if err != nil || !validTaxDecision(decision, request.InvoiceAt) {
		return TaxResult{}, ErrTaxDecisionUnavailable
	}
	rates := append([]TaxRate(nil), decision.Rates...)
	sort.Slice(rates, func(left, right int) bool { return rates[left].Order < rates[right].Order })
	result := TaxResult{SubtotalMinor: request.Subtotal, Currency: request.Currency,
		DecisionRef: decision.ExternalReference, DecisionEvidence: decision.EvidenceHash}
	runningTax := int64(0)
	for _, rate := range rates {
		base := request.Subtotal
		if rate.CompoundOnPrevious {
			if runningTax > 0 && base > int64(^uint64(0)>>1)-runningTax {
				return TaxResult{}, ErrTaxOverflow
			}
			base += runningTax
		}
		tax, taxErr := halfUpBasisPoints(base, rate.BasisPoints)
		if taxErr != nil || runningTax > int64(^uint64(0)>>1)-tax {
			return TaxResult{}, ErrTaxOverflow
		}
		runningTax += tax
		result.Lines = append(result.Lines, TaxLine{Type: rate.Type, Version: rate.Version,
			BasisPoints: rate.BasisPoints, BaseMinor: base, TaxMinor: tax})
	}
	if request.Subtotal > int64(^uint64(0)>>1)-runningTax {
		return TaxResult{}, ErrTaxOverflow
	}
	result.TaxMinor, result.TotalMinor = runningTax, request.Subtotal+runningTax
	return result, nil
}

func validTaxDecision(decision TaxDecision, invoiceAt time.Time) bool {
	if !decision.Approved || !safeToken(decision.ExternalReference) ||
		decision.EvidenceHash == ([sha256.Size]byte{}) || invoiceAt.Before(decision.EffectiveFrom) ||
		(!decision.EffectiveUntil.IsZero() && !invoiceAt.Before(decision.EffectiveUntil)) || len(decision.Rates) != 2 {
		return false
	}
	seen := map[string]bool{}
	orders := map[uint8]bool{}
	for _, rate := range decision.Rates {
		if (rate.Type != "VAT" && rate.Type != "OIV") || rate.Version == 0 ||
			rate.BasisPoints > 10000 || rate.Order < 1 || rate.Order > 2 || seen[rate.Type] || orders[rate.Order] {
			return false
		}
		seen[rate.Type], orders[rate.Order] = true, true
	}
	return seen["VAT"] && seen["OIV"]
}

func halfUpBasisPoints(base int64, basisPoints uint32) (int64, error) {
	if base < 0 || basisPoints > 10000 {
		return 0, ErrInvalidPricing
	}
	numerator := new(big.Int).Mul(big.NewInt(base), new(big.Int).SetUint64(uint64(basisPoints)))
	numerator.Add(numerator, big.NewInt(5000))
	numerator.Quo(numerator, big.NewInt(10000))
	if !numerator.IsInt64() {
		return 0, ErrTaxOverflow
	}
	return numerator.Int64(), nil
}
