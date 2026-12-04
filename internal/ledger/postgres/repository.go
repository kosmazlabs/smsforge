package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/ledger"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const defaultHoldTTL = 15 * time.Minute

const (
	openWalletSQL  = `SELECT billing.ledger_open_wallet($1, $2, $3, $4, $5, $6)`
	topUpSQL       = `SELECT transaction_id, replayed FROM billing.ledger_top_up($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	reserveSQL     = `SELECT result_hold_id, status, replayed FROM billing.wallet_reserve($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`
	captureSQL     = `SELECT transaction_id, replayed FROM billing.wallet_capture($1, $2, $3, $4, $5, $6, $7)`
	closeHoldSQL   = `SELECT result_hold_id, status, replayed FROM billing.wallet_close_hold($1, $2, $3, $4, $5, $6)`
	walletSQL      = `SELECT tenant_id, result_wallet_id, currency, funded_minor, charged_minor, held_minor, available_minor FROM billing.wallet_snapshot($1, $2)`
	transactionSQL = `SELECT billing.ledger_transaction_snapshot($1, $2)`
	holdSQL        = `SELECT billing.wallet_hold_snapshot($1, $2)`
	reverseSQL     = `SELECT transaction_id, replayed FROM billing.ledger_reverse($1, $2, $3, $4, $5, $6, $7)`
)

type Repository struct {
	transactions TenantTransactor
	deploymentID string
}

func New(pool *platformpostgres.Pool, deploymentID string) (*Repository, error) {
	return NewWithTransactor(PoolTransactor{Pool: pool}, deploymentID)
}

func NewWithTransactor(transactions TenantTransactor, deploymentID string) (*Repository, error) {
	if transactions == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &Repository{transactions: transactions, deploymentID: deploymentID}, nil
}

func (repository *Repository) OpenWallet(ctx context.Context, tenantID, walletID, currency string) error {
	if repository == nil || !validUUID(walletID) || !validCurrency(currency) {
		return ledger.ErrInvalidInput
	}
	scope, reason, err := transactionScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return err
	}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var replayed bool
		return database.QueryRow(ctx, openWalletSQL, tenantID, walletID, currency,
			scope.ActorID, reason, time.Now().UTC()).Scan(&replayed)
	})
	return classify(err)
}

func (repository *Repository) TopUp(
	ctx context.Context,
	tenantID, walletID, businessKey, referenceID string,
	amount ledger.Money,
	at time.Time,
) (ledger.Transaction, bool, error) {
	if repository == nil || !validUUID(walletID) || !safeReference(businessKey) || !safeReference(referenceID) ||
		amount.ValidatePositive() != nil || at.IsZero() {
		return ledger.Transaction{}, false, ledger.ErrInvalidInput
	}
	scope, reason, err := transactionScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return ledger.Transaction{}, false, err
	}
	var result ledger.Transaction
	var replayed bool
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var transactionID string
		if scanErr := database.QueryRow(ctx, topUpSQL, tenantID, walletID, businessKey, referenceID,
			amount.Minor, amount.Currency, scope.ActorID, reason, at.UTC()).Scan(&transactionID, &replayed); scanErr != nil {
			return scanErr
		}
		loaded, loadErr := loadTransaction(ctx, database, tenantID, transactionID)
		result = loaded
		return loadErr
	})
	if err != nil {
		return ledger.Transaction{}, false, classify(err)
	}
	return result, replayed, nil
}

func (repository *Repository) Reserve(ctx context.Context, hold ledger.Hold) (ledger.Hold, bool, error) {
	priceHash, err := decodeHash(hold.PriceSnapshotHash)
	if repository == nil || !validUUID(hold.ID) || !validUUID(hold.TenantID) || !validUUID(hold.WalletID) ||
		!safeReference(hold.ReferenceID) || hold.Amount.ValidatePositive() != nil || hold.CreatedAt.IsZero() ||
		(hold.Status != "" && hold.Status != ledger.HoldActive) || err != nil {
		return ledger.Hold{}, false, ledger.ErrInvalidInput
	}
	scope, reason, err := transactionScope(ctx, repository.deploymentID, hold.TenantID)
	if err != nil {
		return ledger.Hold{}, false, err
	}
	var result ledger.Hold
	var replayed bool
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var resultID, status string
		if scanErr := database.QueryRow(ctx, reserveSQL, hold.TenantID, hold.ID, hold.WalletID,
			hold.ID, hold.ReferenceID, hold.Amount.Minor, hold.Amount.Currency, priceHash,
			hold.CreatedAt.UTC().Add(defaultHoldTTL), scope.ActorID, reason, hold.CreatedAt.UTC()).
			Scan(&resultID, &status, &replayed); scanErr != nil {
			return scanErr
		}
		if resultID != hold.ID || !validDatabaseHoldStatus(status) {
			return ErrUnavailable
		}
		loaded, loadErr := loadHold(ctx, database, hold.TenantID, resultID)
		result = loaded
		return loadErr
	})
	if err != nil {
		return ledger.Hold{}, false, classify(err)
	}
	return result, replayed, nil
}

func (repository *Repository) Capture(
	ctx context.Context,
	tenantID, holdID, businessKey, referenceID string,
	at time.Time,
) (ledger.Transaction, bool, error) {
	if repository == nil || !validUUID(holdID) || !safeReference(businessKey) ||
		!safeReference(referenceID) || at.IsZero() {
		return ledger.Transaction{}, false, ledger.ErrInvalidInput
	}
	scope, reason, err := transactionScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return ledger.Transaction{}, false, err
	}
	var result ledger.Transaction
	var replayed bool
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var transactionID string
		if scanErr := database.QueryRow(ctx, captureSQL, tenantID, holdID, businessKey, referenceID,
			scope.ActorID, reason, at.UTC()).Scan(&transactionID, &replayed); scanErr != nil {
			return scanErr
		}
		loaded, loadErr := loadTransaction(ctx, database, tenantID, transactionID)
		result = loaded
		return loadErr
	})
	if err != nil {
		return ledger.Transaction{}, false, classify(err)
	}
	return result, replayed, nil
}

func (repository *Repository) Release(ctx context.Context, tenantID, holdID string, at time.Time) (ledger.Hold, bool, error) {
	return repository.closeHold(ctx, tenantID, holdID, "released", at)
}

// Expire is deliberately separate from Release so workers cannot close a hold
// before its database-enforced expiry timestamp.
func (repository *Repository) Expire(ctx context.Context, tenantID, holdID string, at time.Time) (ledger.Hold, bool, error) {
	return repository.closeHold(ctx, tenantID, holdID, "expired", at)
}

func (repository *Repository) closeHold(
	ctx context.Context,
	tenantID, holdID, status string,
	at time.Time,
) (ledger.Hold, bool, error) {
	if repository == nil || !validUUID(holdID) || (status != "released" && status != "expired") || at.IsZero() {
		return ledger.Hold{}, false, ledger.ErrInvalidInput
	}
	scope, reason, err := transactionScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return ledger.Hold{}, false, err
	}
	var result ledger.Hold
	var replayed bool
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var resultID, resultStatus string
		if scanErr := database.QueryRow(ctx, closeHoldSQL, tenantID, holdID, status,
			scope.ActorID, reason, at.UTC()).Scan(&resultID, &resultStatus, &replayed); scanErr != nil {
			return scanErr
		}
		if resultID != holdID || resultStatus != status {
			return ErrUnavailable
		}
		loaded, loadErr := loadHold(ctx, database, tenantID, resultID)
		result = loaded
		return loadErr
	})
	if err != nil {
		return ledger.Hold{}, false, classify(err)
	}
	return result, replayed, nil
}

func (repository *Repository) Wallet(ctx context.Context, tenantID, walletID string) (ledger.WalletSnapshot, error) {
	if repository == nil || !validUUID(walletID) {
		return ledger.WalletSnapshot{}, ledger.ErrInvalidInput
	}
	scope, _, err := transactionScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return ledger.WalletSnapshot{}, err
	}
	var result ledger.WalletSnapshot
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, walletSQL, tenantID, walletID).Scan(
			&result.TenantID, &result.WalletID, &result.Currency, &result.FundedMinor,
			&result.ChargedMinor, &result.HeldMinor, &result.AvailableMinor,
		)
	})
	if err != nil {
		return ledger.WalletSnapshot{}, classify(err)
	}
	if result.TenantID != tenantID || result.WalletID != walletID || !validCurrency(result.Currency) ||
		result.FundedMinor < 0 || result.ChargedMinor < 0 || result.HeldMinor < 0 || result.AvailableMinor < 0 {
		return ledger.WalletSnapshot{}, ErrUnavailable
	}
	return result, nil
}

// Reverse appends a compensating transaction; it never mutates original rows.
func (repository *Repository) Reverse(
	ctx context.Context,
	tenantID, originalTransactionID, businessKey, referenceID string,
	at time.Time,
) (ledger.Transaction, bool, error) {
	if repository == nil || !validUUID(originalTransactionID) || !safeReference(businessKey) ||
		!safeReference(referenceID) || at.IsZero() {
		return ledger.Transaction{}, false, ledger.ErrInvalidInput
	}
	scope, reason, err := transactionScope(ctx, repository.deploymentID, tenantID)
	if err != nil {
		return ledger.Transaction{}, false, err
	}
	var result ledger.Transaction
	var replayed bool
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		var transactionID string
		if scanErr := database.QueryRow(ctx, reverseSQL, tenantID, originalTransactionID, businessKey,
			referenceID, scope.ActorID, reason, at.UTC()).Scan(&transactionID, &replayed); scanErr != nil {
			return scanErr
		}
		loaded, loadErr := loadTransaction(ctx, database, tenantID, transactionID)
		result = loaded
		return loadErr
	})
	if err != nil {
		return ledger.Transaction{}, false, classify(err)
	}
	return result, replayed, nil
}

type transactionSnapshot struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	BusinessKey string            `json:"business_key"`
	ReferenceID string            `json:"reference_id"`
	Currency    string            `json:"currency"`
	OccurredAt  time.Time         `json:"occurred_at"`
	Postings    []postingSnapshot `json:"postings"`
}

type postingSnapshot struct {
	AccountID   string `json:"account_id"`
	DebitMinor  int64  `json:"debit_minor"`
	CreditMinor int64  `json:"credit_minor"`
}

func loadTransaction(ctx context.Context, database DBTX, tenantID, transactionID string) (ledger.Transaction, error) {
	if !validUUID(transactionID) {
		return ledger.Transaction{}, ErrUnavailable
	}
	var payload []byte
	if err := database.QueryRow(ctx, transactionSQL, tenantID, transactionID).Scan(&payload); err != nil {
		return ledger.Transaction{}, err
	}
	var snapshot transactionSnapshot
	if len(payload) == 0 || json.Unmarshal(payload, &snapshot) != nil {
		return ledger.Transaction{}, ErrUnavailable
	}
	postings := make([]ledger.Posting, len(snapshot.Postings))
	for index, posting := range snapshot.Postings {
		postings[index] = ledger.Posting{AccountID: posting.AccountID,
			DebitMinor: posting.DebitMinor, CreditMinor: posting.CreditMinor}
	}
	result := ledger.Transaction{ID: snapshot.ID, TenantID: snapshot.TenantID, BusinessKey: snapshot.BusinessKey,
		ReferenceID: snapshot.ReferenceID, Currency: snapshot.Currency, OccurredAt: snapshot.OccurredAt,
		Postings: postings}
	if result.TenantID != tenantID || result.ID != transactionID || ledger.ValidateTransaction(result) != nil {
		return ledger.Transaction{}, ErrUnavailable
	}
	return result, nil
}

type holdSnapshot struct {
	ID                  string    `json:"id"`
	TenantID            string    `json:"tenant_id"`
	WalletID            string    `json:"wallet_id"`
	ReferenceID         string    `json:"reference_id"`
	AmountMinor         int64     `json:"amount_minor"`
	Currency            string    `json:"currency"`
	PriceSnapshotHash   string    `json:"price_snapshot_hash"`
	Status              string    `json:"status"`
	CreatedAt           time.Time `json:"created_at"`
	ClosedAt            time.Time `json:"closed_at"`
	ChargeTransactionID string    `json:"charge_transaction_id"`
}

func loadHold(ctx context.Context, database DBTX, tenantID, holdID string) (ledger.Hold, error) {
	var payload []byte
	if err := database.QueryRow(ctx, holdSQL, tenantID, holdID).Scan(&payload); err != nil {
		return ledger.Hold{}, err
	}
	var snapshot holdSnapshot
	if len(payload) == 0 || json.Unmarshal(payload, &snapshot) != nil ||
		snapshot.ID != holdID || snapshot.TenantID != tenantID || !validUUID(snapshot.WalletID) ||
		!safeReference(snapshot.ReferenceID) || snapshot.AmountMinor <= 0 ||
		!validCurrency(snapshot.Currency) || snapshot.CreatedAt.IsZero() {
		return ledger.Hold{}, ErrUnavailable
	}
	status, ok := mapHoldStatus(snapshot.Status)
	if !ok {
		return ledger.Hold{}, ErrUnavailable
	}
	result := ledger.Hold{ID: snapshot.ID, TenantID: snapshot.TenantID, WalletID: snapshot.WalletID,
		ReferenceID: snapshot.ReferenceID, Amount: ledger.Money{Minor: snapshot.AmountMinor, Currency: snapshot.Currency},
		PriceSnapshotHash: snapshot.PriceSnapshotHash, Status: status, CreatedAt: snapshot.CreatedAt.UTC(),
		ClosedAt: snapshot.ClosedAt.UTC(), ChargeTransactionID: snapshot.ChargeTransactionID}
	if _, err := decodeHash(result.PriceSnapshotHash); err != nil ||
		(result.ChargeTransactionID != "" && !validUUID(result.ChargeTransactionID)) {
		return ledger.Hold{}, ErrUnavailable
	}
	return result, nil
}

func mapHoldStatus(status string) (ledger.HoldStatus, bool) {
	switch status {
	case "active":
		return ledger.HoldActive, true
	case "captured":
		return ledger.HoldCaptured, true
	case "released", "expired":
		return ledger.HoldReleased, true
	default:
		return "", false
	}
}

func validDatabaseHoldStatus(status string) bool {
	_, ok := mapHoldStatus(status)
	return ok
}

func decodeHash(value string) ([]byte, error) {
	if len(value) != 64 || strings.ToLower(value) != value {
		return nil, ledger.ErrInvalidInput
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return nil, ledger.ErrInvalidInput
	}
	return decoded, nil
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

func safeReference(value string) bool {
	if value == "" || len(value) > ledger.MaxLedgerIdentifierBytes || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

var _ ledger.Repository = (*Repository)(nil)
