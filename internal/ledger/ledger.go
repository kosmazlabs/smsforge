package ledger

import (
	"context"
	"errors"
	"math"
	"math/big"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var (
	ErrInvalidInput        = errors.New("invalid ledger input")
	ErrInsufficientFunds   = errors.New("insufficient available balance")
	ErrIdempotencyConflict = errors.New("ledger idempotency conflict")
	ErrHoldClosed          = errors.New("wallet hold is already closed")
	ErrUnbalanced          = errors.New("ledger transaction is unbalanced")
)

const MaxLedgerIdentifierBytes = 200

type Money struct {
	Minor    int64
	Currency string
}

func (m Money) ValidatePositive() error {
	if m.Minor <= 0 || !validCurrency(m.Currency) {
		return ErrInvalidInput
	}
	return nil
}

type AccountKind string

const (
	AccountPaymentClearing  AccountKind = "payment_clearing"
	AccountPrepaidLiability AccountKind = "prepaid_liability"
	AccountSMSRevenue       AccountKind = "sms_revenue"
	AccountRefund           AccountKind = "refund"
)

type Account struct {
	ID       string
	TenantID string
	Kind     AccountKind
	Currency string
}

type Posting struct {
	AccountID   string
	DebitMinor  int64
	CreditMinor int64
}

type Transaction struct {
	ID          string
	TenantID    string
	BusinessKey string
	ReferenceID string
	Currency    string
	OccurredAt  time.Time
	Postings    []Posting
}

// ValidateTransaction uses arbitrary precision only for validation, avoiding sum
// overflow while requiring every posting to have exactly one positive side.
func ValidateTransaction(transaction Transaction) error {
	if !safeID(transaction.ID) || !safeID(transaction.TenantID) || !safeID(transaction.BusinessKey) ||
		!safeID(transaction.ReferenceID) || !validCurrency(transaction.Currency) || transaction.OccurredAt.IsZero() || len(transaction.Postings) < 2 || len(transaction.Postings) > 32 {
		return ErrInvalidInput
	}
	debits, credits := new(big.Int), new(big.Int)
	for _, posting := range transaction.Postings {
		if !safeID(posting.AccountID) || (posting.DebitMinor <= 0) == (posting.CreditMinor <= 0) || posting.DebitMinor < 0 || posting.CreditMinor < 0 {
			return ErrInvalidInput
		}
		debits.Add(debits, big.NewInt(posting.DebitMinor))
		credits.Add(credits, big.NewInt(posting.CreditMinor))
	}
	if debits.Cmp(credits) != 0 {
		return ErrUnbalanced
	}
	return nil
}

type HoldStatus string

const (
	HoldActive   HoldStatus = "active"
	HoldCaptured HoldStatus = "captured"
	HoldReleased HoldStatus = "released"
)

type Hold struct {
	ID                  string
	TenantID            string
	WalletID            string
	ReferenceID         string
	Amount              Money
	PriceSnapshotHash   string
	Status              HoldStatus
	CreatedAt           time.Time
	ClosedAt            time.Time
	ChargeTransactionID string
}

type WalletSnapshot struct {
	TenantID       string
	WalletID       string
	Currency       string
	FundedMinor    int64
	ChargedMinor   int64
	HeldMinor      int64
	AvailableMinor int64
}

type Repository interface {
	OpenWallet(context.Context, string, string, string) error
	TopUp(context.Context, string, string, string, string, Money, time.Time) (Transaction, bool, error)
	Reserve(context.Context, Hold) (Hold, bool, error)
	Capture(context.Context, string, string, string, string, time.Time) (Transaction, bool, error)
	Release(context.Context, string, string, time.Time) (Hold, bool, error)
	Wallet(context.Context, string, string) (WalletSnapshot, error)
}

type walletState struct {
	tenantID string
	walletID string
	currency string
	funded   int64
	charged  int64
	held     int64
}

type transactionFingerprint struct {
	operation string
	walletID  string
	reference string
	amount    Money
	tx        Transaction
}

type MemoryRepository struct {
	mu           sync.Mutex
	wallets      map[string]walletState
	holds        map[string]Hold
	transactions map[string]transactionFingerprint
}

func NewMemoryRepository(environment core.Environment) (*MemoryRepository, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &MemoryRepository{
		wallets: make(map[string]walletState), holds: make(map[string]Hold),
		transactions: make(map[string]transactionFingerprint),
	}, nil
}

func (r *MemoryRepository) OpenWallet(ctx context.Context, tenantID, walletID, currency string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !safeID(tenantID) || !safeID(walletID) || !validCurrency(currency) {
		return ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := walletKey(tenantID, walletID)
	if existing, ok := r.wallets[key]; ok {
		if existing.currency != currency {
			return ErrIdempotencyConflict
		}
		return nil
	}
	r.wallets[key] = walletState{tenantID: tenantID, walletID: walletID, currency: currency}
	return nil
}

func (r *MemoryRepository) TopUp(ctx context.Context, tenantID, walletID, businessKey, referenceID string, amount Money, at time.Time) (Transaction, bool, error) {
	if err := ctx.Err(); err != nil {
		return Transaction{}, false, err
	}
	if !safeID(tenantID) || !safeID(walletID) || !safeID(businessKey) || !safeID(referenceID) || amount.ValidatePositive() != nil || at.IsZero() {
		return Transaction{}, false, ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	transactionKey := tenantID + "\x00" + businessKey
	if previous, ok := r.transactions[transactionKey]; ok {
		if previous.operation != "topup" || previous.walletID != walletID || previous.reference != referenceID || previous.amount != amount {
			return Transaction{}, false, ErrIdempotencyConflict
		}
		return cloneTransaction(previous.tx), true, nil
	}
	wallet, ok := r.wallets[walletKey(tenantID, walletID)]
	if !ok || wallet.currency != amount.Currency || wallet.funded > math.MaxInt64-amount.Minor {
		return Transaction{}, false, ErrInvalidInput
	}
	transaction := Transaction{
		ID: transactionID("topup", tenantID, businessKey), TenantID: tenantID, BusinessKey: businessKey,
		ReferenceID: referenceID, Currency: amount.Currency, OccurredAt: at.UTC(),
		Postings: []Posting{
			{AccountID: accountID(tenantID, amount.Currency, AccountPaymentClearing), DebitMinor: amount.Minor},
			{AccountID: accountID(tenantID, amount.Currency, AccountPrepaidLiability), CreditMinor: amount.Minor},
		},
	}
	if err := ValidateTransaction(transaction); err != nil {
		return Transaction{}, false, err
	}
	wallet.funded += amount.Minor
	r.wallets[walletKey(tenantID, walletID)] = wallet
	r.transactions[transactionKey] = transactionFingerprint{operation: "topup", walletID: walletID, reference: referenceID, amount: amount, tx: cloneTransaction(transaction)}
	return transaction, false, nil
}

// Reserve atomically tests available balance and creates a hold. No ledger posting
// is created: the plan defines a hold as an availability reservation, not movement.
func (r *MemoryRepository) Reserve(ctx context.Context, hold Hold) (Hold, bool, error) {
	if err := ctx.Err(); err != nil {
		return Hold{}, false, err
	}
	if !safeID(hold.ID) || !safeID(hold.TenantID) || !safeID(hold.WalletID) || !safeID(hold.ReferenceID) ||
		len(hold.PriceSnapshotHash) != 64 || hold.Amount.ValidatePositive() != nil || hold.CreatedAt.IsZero() ||
		(hold.Status != "" && hold.Status != HoldActive) {
		return Hold{}, false, ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	holdKey := hold.TenantID + "\x00" + hold.ID
	if previous, ok := r.holds[holdKey]; ok {
		candidate := hold
		candidate.Status = HoldActive
		if previous.TenantID != candidate.TenantID || previous.WalletID != candidate.WalletID || previous.ReferenceID != candidate.ReferenceID ||
			previous.Amount != candidate.Amount || previous.PriceSnapshotHash != candidate.PriceSnapshotHash {
			return Hold{}, false, ErrIdempotencyConflict
		}
		return previous, true, nil
	}
	walletKeyValue := walletKey(hold.TenantID, hold.WalletID)
	wallet, ok := r.wallets[walletKeyValue]
	if !ok || wallet.currency != hold.Amount.Currency {
		return Hold{}, false, ErrInvalidInput
	}
	available := wallet.funded - wallet.charged - wallet.held
	if available < hold.Amount.Minor {
		return Hold{}, false, ErrInsufficientFunds
	}
	if wallet.held > math.MaxInt64-hold.Amount.Minor {
		return Hold{}, false, ErrInvalidInput
	}
	hold.Status = HoldActive
	hold.CreatedAt = hold.CreatedAt.UTC()
	wallet.held += hold.Amount.Minor
	r.wallets[walletKeyValue] = wallet
	r.holds[holdKey] = hold
	return hold, false, nil
}

func (r *MemoryRepository) Capture(ctx context.Context, tenantID, holdID, businessKey, referenceID string, at time.Time) (Transaction, bool, error) {
	if err := ctx.Err(); err != nil {
		return Transaction{}, false, err
	}
	if !safeID(tenantID) || !safeID(holdID) || !safeID(businessKey) || !safeID(referenceID) || at.IsZero() {
		return Transaction{}, false, ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	holdKey := tenantID + "\x00" + holdID
	hold, ok := r.holds[holdKey]
	if !ok {
		return Transaction{}, false, ErrInvalidInput
	}
	transactionKey := tenantID + "\x00" + businessKey
	if previous, ok := r.transactions[transactionKey]; ok {
		if previous.operation != "capture" || previous.walletID != hold.WalletID || previous.reference != referenceID || previous.amount != hold.Amount || hold.ChargeTransactionID != previous.tx.ID {
			return Transaction{}, false, ErrIdempotencyConflict
		}
		return cloneTransaction(previous.tx), true, nil
	}
	if hold.Status != HoldActive {
		return Transaction{}, false, ErrHoldClosed
	}
	walletKeyValue := walletKey(tenantID, hold.WalletID)
	wallet := r.wallets[walletKeyValue]
	transaction := Transaction{
		ID: transactionID("charge", tenantID, businessKey), TenantID: tenantID, BusinessKey: businessKey,
		ReferenceID: referenceID, Currency: hold.Amount.Currency, OccurredAt: at.UTC(),
		Postings: []Posting{
			{AccountID: accountID(tenantID, hold.Amount.Currency, AccountPrepaidLiability), DebitMinor: hold.Amount.Minor},
			{AccountID: accountID(tenantID, hold.Amount.Currency, AccountSMSRevenue), CreditMinor: hold.Amount.Minor},
		},
	}
	if err := ValidateTransaction(transaction); err != nil || wallet.held < hold.Amount.Minor || wallet.charged > math.MaxInt64-hold.Amount.Minor {
		if err != nil {
			return Transaction{}, false, err
		}
		return Transaction{}, false, ErrInvalidInput
	}
	wallet.held -= hold.Amount.Minor
	wallet.charged += hold.Amount.Minor
	hold.Status, hold.ClosedAt, hold.ChargeTransactionID = HoldCaptured, at.UTC(), transaction.ID
	r.wallets[walletKeyValue], r.holds[holdKey] = wallet, hold
	r.transactions[transactionKey] = transactionFingerprint{operation: "capture", walletID: hold.WalletID, reference: referenceID, amount: hold.Amount, tx: cloneTransaction(transaction)}
	return transaction, false, nil
}

func (r *MemoryRepository) Release(ctx context.Context, tenantID, holdID string, at time.Time) (Hold, bool, error) {
	if err := ctx.Err(); err != nil {
		return Hold{}, false, err
	}
	if !safeID(tenantID) || !safeID(holdID) || at.IsZero() {
		return Hold{}, false, ErrInvalidInput
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := tenantID + "\x00" + holdID
	hold, ok := r.holds[key]
	if !ok {
		return Hold{}, false, ErrInvalidInput
	}
	if hold.Status == HoldReleased {
		return hold, true, nil
	}
	if hold.Status != HoldActive {
		return Hold{}, false, ErrHoldClosed
	}
	walletKeyValue := walletKey(tenantID, hold.WalletID)
	wallet := r.wallets[walletKeyValue]
	if wallet.held < hold.Amount.Minor {
		return Hold{}, false, ErrInvalidInput
	}
	wallet.held -= hold.Amount.Minor
	hold.Status, hold.ClosedAt = HoldReleased, at.UTC()
	r.wallets[walletKeyValue], r.holds[key] = wallet, hold
	return hold, false, nil
}

func (r *MemoryRepository) Wallet(ctx context.Context, tenantID, walletID string) (WalletSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return WalletSnapshot{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	wallet, ok := r.wallets[walletKey(tenantID, walletID)]
	if !ok {
		return WalletSnapshot{}, ErrInvalidInput
	}
	return WalletSnapshot{
		TenantID: tenantID, WalletID: walletID, Currency: wallet.currency,
		FundedMinor: wallet.funded, ChargedMinor: wallet.charged, HeldMinor: wallet.held,
		AvailableMinor: wallet.funded - wallet.charged - wallet.held,
	}, nil
}

type ReconciliationDifference struct {
	AttemptID        string
	QuotedSegments   uint32
	ReportedSegments uint32
	DeltaSegments    int64
	RequiresReview   bool
}

func ReconcileProviderCDR(attemptID string, quotedSegments, reportedSegments uint32) (ReconciliationDifference, error) {
	if !safeID(attemptID) || quotedSegments == 0 || reportedSegments == 0 {
		return ReconciliationDifference{}, ErrInvalidInput
	}
	delta := int64(reportedSegments) - int64(quotedSegments)
	return ReconciliationDifference{
		AttemptID: attemptID, QuotedSegments: quotedSegments, ReportedSegments: reportedSegments,
		DeltaSegments: delta, RequiresReview: delta != 0,
	}, nil
}

func walletKey(tenantID, walletID string) string { return tenantID + "\x00" + walletID }

func transactionID(operation, tenantID, businessKey string) string {
	return "ltx_" + core.HashCanonical(operation, tenantID, businessKey)[:32]
}

func accountID(tenantID, currency string, kind AccountKind) string {
	return "acct_" + core.HashCanonical(tenantID, currency, string(kind))[:32]
}

func cloneTransaction(transaction Transaction) Transaction {
	transaction.Postings = append([]Posting(nil), transaction.Postings...)
	return transaction
}

func safeID(value string) bool {
	if value == "" || len(value) > MaxLedgerIdentifierBytes || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

func validCurrency(currency string) bool {
	if len(currency) != 3 {
		return false
	}
	for _, character := range currency {
		if character < 'A' || character > 'Z' {
			return false
		}
	}
	return true
}

var _ Repository = (*MemoryRepository)(nil)
