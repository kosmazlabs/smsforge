package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	reasonPattern   = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)
	currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
	providerPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
)

type Repository struct {
	transactions TenantTransactor
	cursors      cursorCodec
}

func New(pool *platformpg.Pool, cursorKey []byte) (*Repository, error) {
	return NewWithTransactor(PoolTransactor{Pool: pool}, cursorKey)
}

func NewWithTransactor(transactions TenantTransactor, cursorKey []byte) (*Repository, error) {
	if transactions == nil || len(cursorKey) < 32 {
		return nil, ErrInvalidInput
	}
	return &Repository{transactions: transactions, cursors: cursorCodec{key: append([]byte(nil), cursorKey...)}}, nil
}

type Page struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

type Payment struct {
	ID                     string          `json:"id"`
	WalletID               string          `json:"wallet_id"`
	OrderReference         string          `json:"order_reference"`
	AmountMinor            int64           `json:"amount_minor"`
	Currency               string          `json:"currency"`
	Status                 string          `json:"status"`
	LedgerTransactionID    *string         `json:"ledger_transaction_id,omitempty"`
	ReconciliationRequired bool            `json:"reconciliation_required,omitempty"`
	CreatedAt              time.Time       `json:"created_at"`
	UpdatedAt              time.Time       `json:"updated_at,omitempty"`
	Replayed               bool            `json:"replayed,omitempty"`
	Attempts               json.RawMessage `json:"attempts,omitempty"`
	Refunds                json.RawMessage `json:"refunds,omitempty"`
}

type PaymentAttempt struct {
	AttemptID string    `json:"attempt_id"`
	PaymentID string    `json:"payment_id"`
	Status    string    `json:"status"`
	Replayed  bool      `json:"replayed"`
	UpdatedAt time.Time `json:"updated_at"`
}

type StartPayment struct {
	PaymentID, WalletID, OrderReference, Currency, Reason string
	AmountMinor                                           int64
	PaymentMethodTokenHash                                [sha256.Size]byte
	At                                                    time.Time
}

type ApplyPaymentAttempt struct {
	PaymentID, AttemptID, Kind, IdempotencyKey, Outcome string
	SafeErrorCode, Reason                               string
	RequestHash, ProviderReferenceHash                  [sha256.Size]byte
	HasProviderReference                                bool
	At                                                  time.Time
}

type PriceListInput struct {
	ID, Name, Currency, ApproverID, Reason string
	EffectiveFrom                          time.Time
	EffectiveUntil                         *time.Time
	ApprovalEvidenceHash                   [sha256.Size]byte
	Rules                                  json.RawMessage
	At                                     time.Time
}

type TaxRulesInput struct {
	Rules                                         json.RawMessage
	EffectiveFrom                                 time.Time
	EffectiveUntil                                *time.Time
	ExternalDecisionReference, ApproverID, Reason string
	ApprovalEvidenceHash                          [sha256.Size]byte
	At                                            time.Time
}

type SettlementOpen struct {
	SettlementID, ImportID, SourceObjectID, ProviderCode string
	PeriodStart, PeriodEnd, At                           time.Time
	Currency, IdempotencyKey, Reason                     string
	SourceContentHash                                    [sha256.Size]byte
}

type SettlementDecision struct {
	SettlementID, DifferenceID, Decision  string
	ResolutionReference, ResolutionReason string
	At                                    time.Time
}

func (repository *Repository) Wallets(ctx context.Context, scope platformpg.Scope) (json.RawMessage, error) {
	return repository.readRaw(ctx, scope, `SELECT billing.control_wallets($1,$2,$3,$4)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID)
}

func (repository *Repository) Ledger(ctx context.Context, scope platformpg.Scope, page PageRequest, eventType string, from, until *time.Time) (Page, error) {
	if eventType != "" && !oneOf(eventType, "top_up", "message_charge", "refund", "reversal", "tax", "provider_cost", "adjustment") {
		return Page{}, ErrInvalidInput
	}
	if (from == nil) != (until == nil) || (from != nil && (until.Before(*from) || until.Sub(*from) > 366*24*time.Hour)) {
		return Page{}, ErrInvalidInput
	}
	return repository.readPage(ctx, scope, page, "ledger", "occurred_at", `
		SELECT billing.control_list_ledger($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		eventType, from, until)
}

func (repository *Repository) Pricing(ctx context.Context, scope platformpg.Scope, at time.Time) (json.RawMessage, error) {
	if at.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.readRaw(ctx, scope, `SELECT billing.control_current_pricing($1,$2,$3,$4,$5)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, at)
}

func (repository *Repository) Taxes(ctx context.Context, scope platformpg.Scope, at time.Time) (json.RawMessage, error) {
	if at.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.readRaw(ctx, scope, `SELECT billing.control_current_taxes($1,$2,$3,$4,$5)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, at)
}

func (repository *Repository) Packages(ctx context.Context, scope platformpg.Scope, at time.Time) (json.RawMessage, error) {
	if at.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.readRaw(ctx, scope, `SELECT billing.control_packages($1,$2,$3,$4,$5)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, at)
}

func (repository *Repository) StartPayment(ctx context.Context, scope platformpg.Scope, input StartPayment) (Payment, error) {
	input.OrderReference, input.Currency, input.Reason = strings.TrimSpace(input.OrderReference), strings.TrimSpace(input.Currency), strings.TrimSpace(input.Reason)
	if !validUUID(input.PaymentID) || !validUUID(input.WalletID) || len(input.OrderReference) < 1 || len(input.OrderReference) > 200 ||
		input.AmountMinor <= 0 || !currencyPattern.MatchString(input.Currency) || !reasonPattern.MatchString(input.Reason) ||
		input.At.IsZero() || zeroHash(input.PaymentMethodTokenHash) {
		return Payment{}, ErrInvalidInput
	}
	var result Payment
	err := repository.mutateJSON(ctx, scope, `SELECT billing.control_start_payment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.PaymentID, input.WalletID,
			input.OrderReference, input.AmountMinor, input.Currency, input.PaymentMethodTokenHash[:], input.Reason, input.At}, &result)
	return result, err
}

func (repository *Repository) ApplyPaymentAttempt(ctx context.Context, scope platformpg.Scope, input ApplyPaymentAttempt) (PaymentAttempt, error) {
	input.IdempotencyKey, input.SafeErrorCode, input.Reason = strings.TrimSpace(input.IdempotencyKey), strings.TrimSpace(input.SafeErrorCode), strings.TrimSpace(input.Reason)
	if !validUUID(input.PaymentID) || !validUUID(input.AttemptID) || !oneOf(input.Kind, "start", "callback", "reconcile", "refund") ||
		len(input.IdempotencyKey) < 1 || len(input.IdempotencyKey) > 200 || zeroHash(input.RequestHash) ||
		!oneOf(input.Outcome, "requires_action", "processing", "unknown", "succeeded", "failed") ||
		(input.SafeErrorCode != "" && !reasonPattern.MatchString(input.SafeErrorCode)) || !reasonPattern.MatchString(input.Reason) || input.At.IsZero() {
		return PaymentAttempt{}, ErrInvalidInput
	}
	var providerHash any
	if input.HasProviderReference {
		if zeroHash(input.ProviderReferenceHash) {
			return PaymentAttempt{}, ErrInvalidInput
		}
		providerHash = input.ProviderReferenceHash[:]
	}
	var safeCode any
	if input.SafeErrorCode != "" {
		safeCode = input.SafeErrorCode
	}
	var result PaymentAttempt
	err := repository.mutateJSON(ctx, scope, `SELECT billing.control_apply_payment_attempt($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.PaymentID, input.AttemptID,
			input.Kind, input.IdempotencyKey, input.RequestHash[:], input.Outcome, providerHash, safeCode, input.Reason, input.At}, &result)
	return result, err
}

func (repository *Repository) Payments(ctx context.Context, scope platformpg.Scope, page PageRequest, status string) (Page, error) {
	if status != "" && !oneOf(status, "initiated", "requires_action", "processing", "unknown", "succeeded", "failed", "partially_refunded", "refunded") {
		return Page{}, ErrInvalidInput
	}
	return repository.readPage(ctx, scope, page, "payments", "updated_at", `
		SELECT billing.control_list_payments($1,$2,$3,$4,$5,$6,$7,$8)`, status)
}

func (repository *Repository) Payment(ctx context.Context, scope platformpg.Scope, id string) (Payment, error) {
	var result Payment
	if !validUUID(id) {
		return result, ErrInvalidInput
	}
	err := repository.readJSON(ctx, scope, `SELECT billing.control_get_payment($1,$2,$3,$4,$5)`,
		[]any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id}, &result)
	return result, err
}

func (repository *Repository) Invoices(ctx context.Context, scope platformpg.Scope, page PageRequest, status string) (Page, error) {
	if status != "" && !oneOf(status, "draft", "issuing", "unknown", "issued", "rejected", "cancelled") {
		return Page{}, ErrInvalidInput
	}
	return repository.readPage(ctx, scope, page, "invoices", "created_at", `
		SELECT billing.control_list_invoices($1,$2,$3,$4,$5,$6,$7,$8)`, status)
}

func (repository *Repository) Invoice(ctx context.Context, scope platformpg.Scope, id string) (json.RawMessage, error) {
	if !validUUID(id) {
		return nil, ErrInvalidInput
	}
	return repository.readRaw(ctx, scope, `SELECT billing.control_get_invoice($1,$2,$3,$4,$5)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id)
}

func (repository *Repository) CreatePriceList(ctx context.Context, scope platformpg.Scope, input PriceListInput) (json.RawMessage, error) {
	input.Name, input.Currency, input.Reason = strings.TrimSpace(input.Name), strings.TrimSpace(input.Currency), strings.TrimSpace(input.Reason)
	if !validUUID(input.ID) || !validUUID(input.ApproverID) || len(input.Name) < 1 || len(input.Name) > 200 ||
		!currencyPattern.MatchString(input.Currency) || input.EffectiveFrom.IsZero() ||
		(input.EffectiveUntil != nil && !input.EffectiveUntil.After(input.EffectiveFrom)) || zeroHash(input.ApprovalEvidenceHash) ||
		!validJSONArray(input.Rules, 64<<10) || !reasonPattern.MatchString(input.Reason) || input.At.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.mutateRaw(ctx, scope, `SELECT billing.control_create_price_list($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.ID, input.Name, input.Currency,
		input.EffectiveFrom, input.EffectiveUntil, input.ApproverID, input.ApprovalEvidenceHash[:], input.Rules, input.Reason, input.At)
}

func (repository *Repository) CreateTaxRules(ctx context.Context, scope platformpg.Scope, input TaxRulesInput) (json.RawMessage, error) {
	input.ExternalDecisionReference = strings.TrimSpace(input.ExternalDecisionReference)
	input.Reason = strings.TrimSpace(input.Reason)
	if !validUUID(input.ApproverID) || !validJSONArray(input.Rules, 8<<10) || input.EffectiveFrom.IsZero() ||
		(input.EffectiveUntil != nil && !input.EffectiveUntil.After(input.EffectiveFrom)) ||
		len(input.ExternalDecisionReference) < 1 || len(input.ExternalDecisionReference) > 200 ||
		zeroHash(input.ApprovalEvidenceHash) || !reasonPattern.MatchString(input.Reason) || input.At.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.mutateRaw(ctx, scope, `SELECT billing.control_create_tax_rules($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.Rules, input.EffectiveFrom,
		input.EffectiveUntil, input.ExternalDecisionReference, input.ApproverID, input.ApprovalEvidenceHash[:], input.Reason, input.At)
}

func (repository *Repository) Settlements(ctx context.Context, scope platformpg.Scope, page PageRequest, status string) (Page, error) {
	if status != "" && !oneOf(status, "processing", "matched", "requires_review", "failed") {
		return Page{}, ErrInvalidInput
	}
	return repository.readPage(ctx, scope, page, "settlements", "started_at", `
		SELECT billing.control_list_settlements($1,$2,$3,$4,$5,$6,$7,$8)`, status)
}

func (repository *Repository) Settlement(ctx context.Context, scope platformpg.Scope, id string) (json.RawMessage, error) {
	if !validUUID(id) {
		return nil, ErrInvalidInput
	}
	return repository.readRaw(ctx, scope, `SELECT billing.control_get_settlement($1,$2,$3,$4,$5)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, id)
}

func (repository *Repository) OpenSettlement(ctx context.Context, scope platformpg.Scope, input SettlementOpen) (json.RawMessage, error) {
	input.IdempotencyKey, input.Reason = strings.TrimSpace(input.IdempotencyKey), strings.TrimSpace(input.Reason)
	if !validUUID(input.SettlementID) || !validUUID(input.ImportID) || !validUUID(input.SourceObjectID) ||
		!providerPattern.MatchString(input.ProviderCode) || input.PeriodStart.IsZero() || !input.PeriodEnd.After(input.PeriodStart) ||
		input.PeriodEnd.Sub(input.PeriodStart) > 366*24*time.Hour || !currencyPattern.MatchString(input.Currency) ||
		zeroHash(input.SourceContentHash) || len(input.IdempotencyKey) < 1 || len(input.IdempotencyKey) > 120 ||
		!reasonPattern.MatchString(input.Reason) || input.At.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.mutateRaw(ctx, scope, `SELECT billing.control_open_settlement($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.SettlementID, input.ImportID,
		input.SourceObjectID, input.ProviderCode, input.PeriodStart, input.PeriodEnd, input.Currency,
		input.SourceContentHash[:], input.IdempotencyKey, input.Reason, input.At)
}

func (repository *Repository) ResolveSettlement(ctx context.Context, scope platformpg.Scope, input SettlementDecision) (json.RawMessage, error) {
	input.ResolutionReference, input.ResolutionReason = strings.TrimSpace(input.ResolutionReference), strings.TrimSpace(input.ResolutionReason)
	if !validUUID(input.SettlementID) || !validUUID(input.DifferenceID) || !oneOf(input.Decision, "accepted", "disputed") ||
		len(input.ResolutionReference) < 1 || len(input.ResolutionReference) > 200 ||
		len(input.ResolutionReason) < 3 || len(input.ResolutionReason) > 200 || input.At.IsZero() {
		return nil, ErrInvalidInput
	}
	return repository.mutateRaw(ctx, scope, `SELECT billing.control_resolve_settlement_difference($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, input.SettlementID,
		input.DifferenceID, input.Decision, input.ResolutionReference, input.ResolutionReason, input.At)
}

func (repository *Repository) readPage(ctx context.Context, scope platformpg.Scope, page PageRequest, kind, timeField, query string, trailing ...any) (Page, error) {
	limit, cursor, err := repository.cursors.parse(page, kind, scope.TenantID)
	if err != nil {
		return Page{}, err
	}
	var cursorAt, cursorID any
	if cursor != nil {
		cursorAt, cursorID = cursor.At, cursor.ID
	}
	arguments := []any{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.RequestID, cursorAt, cursorID, limit + 1}
	arguments = append(arguments, trailing...)
	raw, err := repository.readRaw(ctx, scope, query, arguments...)
	if err != nil {
		return Page{}, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return Page{}, ErrUnavailable
	}
	result := Page{Items: items}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		var marker struct {
			ID string `json:"id"`
			At time.Time
		}
		var fields map[string]json.RawMessage
		last := result.Items[len(result.Items)-1]
		if json.Unmarshal(last, &fields) != nil || json.Unmarshal(fields["id"], &marker.ID) != nil ||
			json.Unmarshal(fields[timeField], &marker.At) != nil || !validUUID(marker.ID) || marker.At.IsZero() {
			return Page{}, ErrUnavailable
		}
		result.NextCursor = repository.cursors.encode(kind, scope.TenantID, marker.At, marker.ID)
	}
	return result, nil
}

func (repository *Repository) readRaw(ctx context.Context, scope platformpg.Scope, query string, arguments ...any) (json.RawMessage, error) {
	var result json.RawMessage
	err := repository.readJSON(ctx, scope, query, arguments, &result)
	return result, err
}

func (repository *Repository) readJSON(ctx context.Context, scope platformpg.Scope, query string, arguments []any, target any) error {
	if repository == nil || ctx == nil || !validScope(scope) || target == nil {
		return ErrInvalidInput
	}
	var payload []byte
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, query, arguments...).Scan(&payload)
	})
	if err != nil {
		return classify(err)
	}
	if len(payload) == 0 || len(payload) > 2<<20 || json.Unmarshal(payload, target) != nil {
		return ErrUnavailable
	}
	return nil
}

func (repository *Repository) mutateRaw(ctx context.Context, scope platformpg.Scope, query string, arguments ...any) (json.RawMessage, error) {
	var result json.RawMessage
	err := repository.mutateJSON(ctx, scope, query, arguments, &result)
	return result, err
}

func (repository *Repository) mutateJSON(ctx context.Context, scope platformpg.Scope, query string, arguments []any, target any) error {
	if repository == nil || ctx == nil || !validScope(scope) || target == nil {
		return ErrInvalidInput
	}
	for attempt := 0; attempt < 3; attempt++ {
		var payload []byte
		err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
			return database.QueryRow(ctx, query, arguments...).Scan(&payload)
		})
		classified := classify(err)
		if errors.Is(classified, ErrRetryable) && attempt < 2 {
			continue
		}
		if classified != nil {
			return classified
		}
		if len(payload) == 0 || len(payload) > 2<<20 || json.Unmarshal(payload, target) != nil {
			return ErrUnavailable
		}
		return nil
	}
	return ErrRetryable
}

func validJSONArray(raw json.RawMessage, maximum int) bool {
	if len(raw) < 2 || len(raw) > maximum || !json.Valid(raw) {
		return false
	}
	var value []json.RawMessage
	return json.Unmarshal(raw, &value) == nil && len(value) > 0
}

func zeroHash(value [sha256.Size]byte) bool {
	var zero [sha256.Size]byte
	return value == zero
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
