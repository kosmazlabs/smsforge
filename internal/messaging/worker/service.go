// Package worker contains the durable message acceptance application service.
// REST and SMPP adapters call the same Service; neither transport is allowed to
// bypass consent, quoting, balance authorization, protection, or persistence.
package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/platform/telemetry"
	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

const (
	maxRecipients = 1000
	maxBodyBytes  = 2000
)

var (
	ErrInvalidRequest       = errors.New("invalid message submission")
	ErrNoEligibleRecipient  = errors.New("no eligible message recipient")
	ErrInsufficientBalance  = errors.New("insufficient balance")
	ErrIdempotencyConflict  = errors.New("idempotency conflict")
	ErrIdempotencyPending   = errors.New("idempotency request is pending")
	ErrTenantNotActive      = &SendGateError{Code: SendGateTenantNotActive}
	ErrOnboardingIncomplete = &SendGateError{Code: SendGateOnboardingIncomplete}
	ErrContractInactive     = &SendGateError{Code: SendGateContractInactive}
	ErrHeaderNotApproved    = &SendGateError{Code: SendGateHeaderNotApproved}
	ErrSendGateUnavailable  = &SendGateError{Code: SendGateUnavailable}
	ErrUnavailable          = errors.New("message acceptance unavailable")
)

type Identity struct {
	DeploymentID string
	TenantID     string
	PrincipalID  string
	RequestID    string
}

// SendGateCode is a closed, transport-neutral authorization outcome. The
// e-sign/step-up decision deliberately remains outside this port at the HTTP
// authentication boundary.
type SendGateCode string

const (
	SendGateTenantNotActive      SendGateCode = "tenant_not_active"
	SendGateOnboardingIncomplete SendGateCode = "onboarding_incomplete"
	SendGateContractInactive     SendGateCode = "contract_inactive"
	SendGateHeaderNotApproved    SendGateCode = "header_not_approved"
	SendGateUnavailable          SendGateCode = "send_gate_unavailable"
)

// SendGateError preserves a stable authorization code across REST, SMPP and
// campaign test-send adapters without leaking repository/provider details.
type SendGateError struct{ Code SendGateCode }

func (gateErr *SendGateError) Error() string {
	if gateErr == nil {
		return string(SendGateUnavailable)
	}
	return string(gateErr.Code)
}

func (gateErr *SendGateError) Is(target error) bool {
	other, ok := target.(*SendGateError)
	return ok && gateErr != nil && other != nil && gateErr.Code == other.Code
}

type SendGateRequest struct {
	Identity Identity
	BrandID  string
	HeaderID string
	Class    messaging.ServerMessageClass
}

// SendGatePort must make an authoritative, fail-closed decision for the
// server-owned scope and final message class. A nil result is the only success.
type SendGatePort interface {
	Authorize(context.Context, SendGateRequest) error
}

type RecipientInput struct {
	MSISDN     string         `json:"msisdn"`
	ExternalID *string        `json:"external_id,omitempty"`
	Variables  map[string]any `json:"variables,omitempty"`
}

type Submission struct {
	BrandID         string           `json:"brand_id"`
	HeaderID        string           `json:"header_id"`
	MessageClass    string           `json:"message_class"`
	Body            string           `json:"body"`
	Recipients      []RecipientInput `json:"recipients"`
	SendAt          *time.Time       `json:"send_at,omitempty"`
	DuplicatePolicy string           `json:"duplicate_policy,omitempty"`
}

type SubmitCommand struct {
	Identity Identity
	// Endpoint is a closed transport selector. An empty value means the public
	// REST endpoint for backwards compatibility; "smpp" selects the customer
	// submit_sm boundary. Callers can never supply an arbitrary persistence
	// endpoint or share an idempotency namespace across transports.
	Endpoint       string
	IdempotencyKey string
	Submission     Submission
}

type Money struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

type Rejection struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ResponseItem struct {
	Index         int        `json:"index"`
	Status        string     `json:"status"`
	MessageID     *string    `json:"message_id"`
	Encoding      *string    `json:"encoding"`
	Segments      *uint32    `json:"segments"`
	EstimatedCost *Money     `json:"estimated_cost"`
	Rejection     *Rejection `json:"rejection"`
}

type Response struct {
	BatchID        string         `json:"batch_id"`
	AcceptedCount  int            `json:"accepted_count"`
	RejectedCount  int            `json:"rejected_count"`
	EstimatedTotal Money          `json:"estimated_total"`
	Items          []ResponseItem `json:"items"`
}

type ConsentDisposition string

const (
	ConsentAllowed ConsentDisposition = "allowed"
	ConsentBlocked ConsentDisposition = "blocked"
	ConsentRET     ConsentDisposition = "ret"
)

type ConsentPort interface {
	Check(context.Context, Identity, string, messaging.ServerMessageClass) (ConsentDisposition, error)
}

type QuotePort interface {
	Quote(context.Context, Identity, string, map[string]string, messaging.ServerMessageClass) (messaging.Quote, error)
}

// BalancePort is an authorization/reservation port owned by finance. The Phase
// 3 service never reads or writes ledger tables directly.
type BalancePort interface {
	Authorize(context.Context, Identity, int64, string, string) (bool, error)
}

type ProtectedPayload struct {
	DestinationToken        [sha256.Size]byte
	EncryptedDestinationRef string
	EncryptedBodyRef        string
	Material                *ProtectedPayloadMaterial
}

// ProtectedPayloadMaterial is the tenant/message-bound source ciphertext used
// only by the trusted routing boundary. Plaintext, provider payloads and keys
// are never carried in the accepted event.
type ProtectedPayloadMaterial struct {
	Format         string
	KeyRef         string
	Nonce          []byte
	Ciphertext     []byte
	CiphertextHash [sha256.Size]byte
}

type ProtectionPort interface {
	Protect(context.Context, Identity, string, string) (ProtectedPayload, error)
}

// MessageProtectionPort binds authenticated encryption to the immutable
// message identity. Service uses it when available while retaining the legacy
// reference-only port for explicitly injected/local fixtures.
type MessageProtectionPort interface {
	ProtectMessage(context.Context, Identity, string, string, string) (ProtectedPayload, error)
}

type IDPort interface {
	NewID() (string, error)
}

type Clock interface {
	Now() time.Time
}

type PersistRecipient struct {
	ID                string
	Position          int
	MessageID         string
	ExternalID        string
	Outcome           string
	ReasonCode        string
	DestinationToken  []byte
	EncryptedDestRef  string
	EncryptedBodyRef  string
	Encoding          string
	EncodedUnits      uint32
	Segments          uint32
	QuoteSnapshotHash []byte
	RenderedBodyHash  []byte
	QuotedAmountMinor int64
	QuotedCurrency    string
	RouteID           string
	PriceVersion      string
	OutboxID          string
	OutboxPayload     []byte
	ProtectedMaterial *ProtectedPayloadMaterial
}

type PersistCommand struct {
	Identity        Identity
	Endpoint        string
	IdempotencyKey  string
	RequestHash     [sha256.Size]byte
	ExpiresAt       time.Time
	BatchID         string
	BrandID         string
	HeaderID        string
	MessageClass    string
	DuplicatePolicy string
	ScheduledAt     *time.Time
	TotalSegments   int64
	TotalMinor      int64
	Currency        string
	Recipients      []PersistRecipient
	Response        Response
}

type Repository interface {
	Accept(context.Context, PersistCommand) (Response, bool, error)
}

type Service struct {
	sendGate            SendGatePort
	consent             ConsentPort
	quotes              QuotePort
	balance             BalancePort
	protector           ProtectionPort
	ids                 IDPort
	clock               Clock
	store               Repository
	jurisdictionProfile string
}

// SetJurisdictionProfile configures recipient phone normalization ("INTL" for
// international E.164, or "TR" for Turkish national/mobile normalization).
func (service *Service) SetJurisdictionProfile(profile string) {
	if service != nil {
		service.jurisdictionProfile = strings.ToUpper(strings.TrimSpace(profile))
	}
}

func normalizeRecipientMSISDN(jurisdictionProfile, msisdn string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(jurisdictionProfile), "INTL") {
		return smsencoding.NormalizeE164(msisdn)
	}
	return smsencoding.NormalizeTR(msisdn, smsencoding.PhoneOptions{MobileOnly: true})
}

func NewService(sendGate SendGatePort, consent ConsentPort, quotes QuotePort, balance BalancePort, protector ProtectionPort, ids IDPort, clock Clock, store Repository) (*Service, error) {
	if sendGate == nil || consent == nil || quotes == nil || balance == nil || protector == nil || ids == nil || clock == nil || store == nil {
		return nil, ErrInvalidRequest
	}
	return &Service{sendGate: sendGate, consent: consent, quotes: quotes, balance: balance, protector: protector, ids: ids, clock: clock, store: store}, nil
}

type candidate struct {
	position   int
	e164       string
	externalID string
	variables  map[string]string
	quote      messaging.Quote
}

func (service *Service) Submit(ctx context.Context, command SubmitCommand) (response Response, replayed bool, returnErr error) {
	observedContext, span, started := telemetry.StartMessageAcceptance(ctx, acceptanceTransport(command.Endpoint))
	defer func() {
		telemetry.RecordMessageAcceptance(
			observedContext, span, started, acceptanceTransport(command.Endpoint),
			response.AcceptedCount, response.RejectedCount, replayed, acceptanceResult(returnErr),
		)
	}()
	endpoint, endpointErr := normalizedEndpoint(command.Endpoint)
	if service == nil || ctx == nil || ctx.Err() != nil || endpointErr != nil || !validIdentity(command.Identity) ||
		len(command.IdempotencyKey) < 1 || len(command.IdempotencyKey) > messaging.MaxIdempotencyBytes ||
		strings.ContainsAny(command.IdempotencyKey, "\x00\r\n") || validateSubmission(command.Submission) != nil {
		return Response{}, false, ErrInvalidRequest
	}
	ctx = observedContext
	now := service.clock.Now().UTC()
	if now.IsZero() || (command.Submission.SendAt != nil && command.Submission.SendAt.Before(now.Add(-time.Minute))) {
		return Response{}, false, ErrInvalidRequest
	}
	requestHash, err := hashRequest(command)
	if err != nil {
		return Response{}, false, ErrInvalidRequest
	}
	class := messaging.ClassifyMessage(messaging.ClassificationInput{
		RequestedClass: command.Submission.MessageClass,
		Workflow:       messaging.WorkflowGeneral,
	})
	if gateErr := service.sendGate.Authorize(ctx, SendGateRequest{
		Identity: command.Identity, BrandID: command.Submission.BrandID,
		HeaderID: command.Submission.HeaderID, Class: class,
	}); gateErr != nil {
		return Response{}, false, normalizeSendGateError(gateErr)
	}
	duplicatePolicy := command.Submission.DuplicatePolicy
	if duplicatePolicy == "" {
		duplicatePolicy = string(messaging.PreferNoDuplicate)
	}
	items := make([]ResponseItem, len(command.Submission.Recipients))
	candidates := make([]candidate, 0, len(items))
	currency := ""
	var totalMinor int64
	var totalSegments int64
	for index, input := range command.Submission.Recipients {
		items[index] = ResponseItem{Index: index, Status: "rejected", Rejection: rejection("INVALID_RECIPIENT")}
		e164, normalizeErr := normalizeRecipientMSISDN(service.jurisdictionProfile, input.MSISDN)
		if normalizeErr != nil {
			continue
		}
		disposition, consentErr := service.consent.Check(ctx, command.Identity, e164, class)
		if consentErr != nil {
			return Response{}, false, ErrUnavailable
		}
		if disposition == ConsentRET {
			items[index].Rejection = rejection("RECIPIENT_OPTED_OUT")
			continue
		}
		if disposition != ConsentAllowed {
			items[index].Rejection = rejection("CONSENT_REQUIRED")
			continue
		}
		variables, convertErr := stringVariables(input.Variables)
		if convertErr != nil {
			items[index].Rejection = rejection("INVALID_VARIABLES")
			continue
		}
		quote, quoteErr := service.quotes.Quote(ctx, command.Identity, command.Submission.Body, variables, class)
		if quoteErr != nil || quote.AmountMinor < 0 || quote.Segments < 1 || quote.Currency == "" {
			items[index].Rejection = rejection("MESSAGE_NOT_SENDABLE")
			continue
		}
		if currency == "" {
			currency = quote.Currency
		} else if currency != quote.Currency {
			return Response{}, false, ErrUnavailable
		}
		if quote.AmountMinor > 0 && totalMinor > (1<<63-1)-quote.AmountMinor {
			return Response{}, false, ErrInvalidRequest
		}
		externalID := ""
		if input.ExternalID != nil {
			externalID = *input.ExternalID
		}
		candidates = append(candidates, candidate{position: index, e164: e164, externalID: externalID, variables: variables, quote: quote})
		totalMinor += quote.AmountMinor
		totalSegments += int64(quote.Segments)
	}
	if len(candidates) == 0 {
		return Response{}, false, ErrNoEligibleRecipient
	}
	quoteSetHash := quoteSetDigest(candidates)
	authorized, balanceErr := service.balance.Authorize(ctx, command.Identity, totalMinor, currency, quoteSetHash)
	if balanceErr != nil {
		return Response{}, false, ErrUnavailable
	}
	if !authorized {
		return Response{}, false, ErrInsufficientBalance
	}
	batchID, err := service.ids.NewID()
	if err != nil || !validUUID(batchID) {
		return Response{}, false, ErrUnavailable
	}
	candidatePositions := make(map[int]struct{}, len(candidates))
	for _, current := range candidates {
		candidatePositions[current.position] = struct{}{}
	}
	persisted := make([]PersistRecipient, 0, len(items))
	for index := range items {
		if _, accepted := candidatePositions[index]; accepted {
			continue
		}
		if items[index].Status == "rejected" {
			recipientID, idErr := service.ids.NewID()
			if idErr != nil || !validUUID(recipientID) {
				return Response{}, false, ErrUnavailable
			}
			persisted = append(persisted, PersistRecipient{ID: recipientID, Position: index, Outcome: rejectionOutcome(items[index].Rejection.Code), ReasonCode: strings.ToLower(items[index].Rejection.Code)})
		}
	}
	for _, current := range candidates {
		messageID, idErr := service.ids.NewID()
		if idErr != nil || !validUUID(messageID) {
			return Response{}, false, ErrUnavailable
		}
		recipientID, idErr := service.ids.NewID()
		if idErr != nil || !validUUID(recipientID) {
			return Response{}, false, ErrUnavailable
		}
		outboxID, idErr := service.ids.NewID()
		if idErr != nil || !validUUID(outboxID) {
			return Response{}, false, ErrUnavailable
		}
		var protected ProtectedPayload
		var protectErr error
		if bound, ok := service.protector.(MessageProtectionPort); ok {
			protected, protectErr = bound.ProtectMessage(
				ctx, command.Identity, messageID, current.e164, current.quote.TransportBody,
			)
		} else {
			protected, protectErr = service.protector.Protect(
				ctx, command.Identity, current.e164, current.quote.TransportBody,
			)
		}
		if protectErr != nil || protected.DestinationToken == ([sha256.Size]byte{}) || !validOpaqueRef(protected.EncryptedDestinationRef) || !validOpaqueRef(protected.EncryptedBodyRef) {
			zeroProtectedPayload(&protected)
			return Response{}, false, ErrUnavailable
		}
		quoteHash, decodeErr := hex.DecodeString(current.quote.SnapshotHash)
		bodyHash, bodyDecodeErr := hex.DecodeString(current.quote.RenderedBodyHash)
		if decodeErr != nil || bodyDecodeErr != nil || len(quoteHash) != sha256.Size || len(bodyHash) != sha256.Size {
			return Response{}, false, ErrUnavailable
		}
		payload, marshalErr := json.Marshal(map[string]any{
			"event_id": outboxID, "event_type": "message.accepted", "schema_version": 1,
			"deployment_id": command.Identity.DeploymentID, "tenant_id": command.Identity.TenantID,
			"aggregate_id": messageID, "correlation_id": command.Identity.RequestID,
			"causation_id": nil, "traceparent": telemetry.TraceParent(ctx), "occurred_at": now,
			"payload": map[string]any{
				"message_id": messageID, "batch_id": batchID, "message_class": string(class),
				"duplicate_policy": duplicatePolicy, "accepted_at": now,
			},
		})
		if marshalErr != nil || len(payload) > messaging.MaxEventBytes {
			return Response{}, false, ErrUnavailable
		}
		encoding := string(current.quote.Encoding)
		segments := current.quote.Segments
		cost := Money{Amount: strconv.FormatInt(current.quote.AmountMinor, 10), Currency: current.quote.Currency}
		items[current.position] = ResponseItem{Index: current.position, Status: "accepted", MessageID: &messageID, Encoding: &encoding, Segments: &segments, EstimatedCost: &cost}
		persisted = append(persisted, PersistRecipient{
			ID: recipientID, Position: current.position, MessageID: messageID, ExternalID: current.externalID,
			Outcome: "accepted", DestinationToken: append([]byte(nil), protected.DestinationToken[:]...),
			EncryptedDestRef: protected.EncryptedDestinationRef, EncryptedBodyRef: protected.EncryptedBodyRef,
			Encoding: encoding, EncodedUnits: current.quote.EncodedUnits, Segments: segments,
			QuoteSnapshotHash: quoteHash, RenderedBodyHash: bodyHash,
			QuotedAmountMinor: current.quote.AmountMinor, QuotedCurrency: current.quote.Currency,
			RouteID: current.quote.RouteID, PriceVersion: current.quote.PriceVersion,
			OutboxID: outboxID, OutboxPayload: payload,
			ProtectedMaterial: cloneProtectedMaterial(protected.Material),
		})
		zeroProtectedPayload(&protected)
	}
	response = Response{
		BatchID: batchID, AcceptedCount: len(candidates), RejectedCount: len(items) - len(candidates),
		EstimatedTotal: Money{Amount: strconv.FormatInt(totalMinor, 10), Currency: currency}, Items: items,
	}
	persistCommand := PersistCommand{
		Identity: command.Identity, Endpoint: endpoint, IdempotencyKey: command.IdempotencyKey,
		RequestHash: requestHash, ExpiresAt: now.Add(31 * 24 * time.Hour), BatchID: batchID,
		BrandID: command.Submission.BrandID, HeaderID: command.Submission.HeaderID,
		MessageClass: string(class), DuplicatePolicy: duplicatePolicy, ScheduledAt: command.Submission.SendAt,
		TotalSegments: totalSegments, TotalMinor: totalMinor, Currency: currency,
		Recipients: persisted, Response: response,
	}
	defer zeroPersistMaterials(persistCommand.Recipients)
	stored, replayed, storeErr := service.store.Accept(ctx, persistCommand)
	if storeErr != nil {
		switch {
		case errors.Is(storeErr, messaging.ErrIdempotencyConflict):
			return Response{}, false, ErrIdempotencyConflict
		case errors.Is(storeErr, messaging.ErrIdempotencyPending):
			return Response{}, false, ErrIdempotencyPending
		default:
			return Response{}, false, ErrUnavailable
		}
	}
	return stored, replayed, nil
}

func acceptanceTransport(endpoint string) string {
	switch endpoint {
	case "", "/v1/messages":
		return "rest"
	case "smpp":
		return "smpp"
	default:
		return "invalid"
	}
}

func acceptanceResult(err error) string {
	switch {
	case err == nil:
		return "success"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	case errors.Is(err, ErrInvalidRequest):
		return "invalid"
	case errors.Is(err, ErrNoEligibleRecipient):
		return "no_eligible"
	case errors.Is(err, ErrInsufficientBalance):
		return "insufficient_balance"
	case errors.Is(err, ErrIdempotencyConflict):
		return "idempotency_conflict"
	case errors.Is(err, ErrIdempotencyPending):
		return "idempotency_pending"
	case IsSendGateDenial(err):
		return "send_gate_denied"
	case errors.Is(err, ErrSendGateUnavailable):
		return "send_gate_unavailable"
	default:
		return "unavailable"
	}
}

func normalizeSendGateError(err error) error {
	for _, known := range []*SendGateError{
		ErrTenantNotActive, ErrOnboardingIncomplete, ErrContractInactive, ErrHeaderNotApproved,
	} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrSendGateUnavailable
}

// IsSendGateDenial reports only authoritative policy denials. Dependency,
// timeout and malformed-port failures remain unavailable and retryable.
func IsSendGateDenial(err error) bool {
	return errors.Is(err, ErrTenantNotActive) || errors.Is(err, ErrOnboardingIncomplete) ||
		errors.Is(err, ErrContractInactive) || errors.Is(err, ErrHeaderNotApproved)
}

func cloneProtectedMaterial(material *ProtectedPayloadMaterial) *ProtectedPayloadMaterial {
	if material == nil {
		return nil
	}
	return &ProtectedPayloadMaterial{
		Format: material.Format, KeyRef: material.KeyRef,
		Nonce: append([]byte(nil), material.Nonce...), Ciphertext: append([]byte(nil), material.Ciphertext...),
		CiphertextHash: material.CiphertextHash,
	}
}

func zeroProtectedPayload(payload *ProtectedPayload) {
	if payload == nil || payload.Material == nil {
		return
	}
	zeroBytes(payload.Material.Nonce)
	zeroBytes(payload.Material.Ciphertext)
	payload.Material = nil
}

func zeroPersistMaterials(recipients []PersistRecipient) {
	for index := range recipients {
		if recipients[index].ProtectedMaterial == nil {
			continue
		}
		zeroBytes(recipients[index].ProtectedMaterial.Nonce)
		zeroBytes(recipients[index].ProtectedMaterial.Ciphertext)
		recipients[index].ProtectedMaterial = nil
	}
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func validateSubmission(input Submission) error {
	if !validUUID(input.BrandID) || !validUUID(input.HeaderID) || len(input.Body) < 1 || len(input.Body) > maxBodyBytes ||
		len(input.Recipients) < 1 || len(input.Recipients) > maxRecipients {
		return ErrInvalidRequest
	}
	if input.MessageClass != "commercial" && input.MessageClass != "informational" && input.MessageClass != "transactional" && input.MessageClass != "otp" {
		return ErrInvalidRequest
	}
	if input.DuplicatePolicy != "" && input.DuplicatePolicy != string(messaging.PreferNoDuplicate) && input.DuplicatePolicy != string(messaging.PreferDelivery) {
		return ErrInvalidRequest
	}
	for _, recipient := range input.Recipients {
		if recipient.ExternalID != nil && (len(*recipient.ExternalID) > 128 || strings.ContainsAny(*recipient.ExternalID, "\x00\r\n")) {
			return ErrInvalidRequest
		}
	}
	return nil
}

func hashRequest(command SubmitCommand) ([sha256.Size]byte, error) {
	endpoint, err := normalizedEndpoint(command.Endpoint)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	encoded, err := json.Marshal(struct {
		TenantID    string     `json:"tenant_id"`
		PrincipalID string     `json:"principal_id"`
		Endpoint    string     `json:"endpoint"`
		Submission  Submission `json:"submission"`
	}{command.Identity.TenantID, command.Identity.PrincipalID, endpoint, command.Submission})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func normalizedEndpoint(selector string) (string, error) {
	switch selector {
	case "", "/v1/messages":
		return "/v1/messages", nil
	case "smpp":
		return "/smpp/submit_sm", nil
	default:
		return "", ErrInvalidRequest
	}
}

func stringVariables(input map[string]any) (map[string]string, error) {
	if len(input) > 64 {
		return nil, ErrInvalidRequest
	}
	output := make(map[string]string, len(input))
	for key, value := range input {
		if key == "" || len(key) > 64 || strings.ContainsAny(key, "\x00\r\n") {
			return nil, ErrInvalidRequest
		}
		switch typed := value.(type) {
		case nil:
			output[key] = ""
		case string:
			output[key] = typed
		case bool:
			output[key] = strconv.FormatBool(typed)
		case float64:
			output[key] = strconv.FormatFloat(typed, 'f', -1, 64)
		case json.Number:
			output[key] = typed.String()
		default:
			return nil, ErrInvalidRequest
		}
		if len(output[key]) > messaging.MaxVariableBytes {
			return nil, ErrInvalidRequest
		}
	}
	return output, nil
}

func quoteSetDigest(input []candidate) string {
	hash := sha256.New()
	for _, current := range input {
		hash.Write([]byte(current.quote.SnapshotHash))
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func rejection(code string) *Rejection {
	return &Rejection{Code: code, Message: "recipient was not accepted"}
}

func rejectionOutcome(code string) string {
	if code == "RECIPIENT_OPTED_OUT" {
		return "ret"
	}
	if code == "CONSENT_REQUIRED" {
		return "blocked"
	}
	return "invalid"
}

func validIdentity(identity Identity) bool {
	return validUUID(identity.DeploymentID) && validUUID(identity.TenantID) && validUUID(identity.PrincipalID) && validUUID(identity.RequestID)
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}

func validOpaqueRef(value string) bool {
	return len(value) >= 9 && len(value) <= 512 && (strings.HasPrefix(value, "enc://") || strings.HasPrefix(value, "vault://")) && !strings.ContainsAny(value, "\x00\r\n ")
}
