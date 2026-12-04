package phase5

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	billingpg "github.com/kosmazlabs/smsforge/internal/billing/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	reportingpg "github.com/kosmazlabs/smsforge/internal/reporting/postgres"
)

var safeCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

func (handler *Handler) getWallet(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionWalletRead)
	if !ok {
		return
	}
	if len(request.URL.Query()) != 0 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Wallets(request.Context(), scope)
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) listLedger(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionLedgerRead)
	if !ok {
		return
	}
	limit, cursor, valid := parsePage(request, "event_type", "from", "until")
	if !valid {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	var from, until *time.Time
	if raw := request.URL.Query().Get("from"); raw != "" {
		fromValue, fromErr := time.Parse(time.RFC3339, raw)
		untilValue, untilErr := time.Parse(time.RFC3339, request.URL.Query().Get("until"))
		if fromErr != nil || untilErr != nil {
			handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
			return
		}
		from, until = &fromValue, &untilValue
	} else if request.URL.Query().Get("until") != "" {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Ledger(request.Context(), scope, billingpg.PageRequest{Limit: limit, Cursor: cursor}, request.URL.Query().Get("event_type"), from, until)
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getPricing(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionPricingRead)
	if !ok {
		return
	}
	if len(request.URL.Query()) != 0 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Pricing(request.Context(), scope, handler.clock.Now().UTC())
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getTaxes(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionTaxesRead)
	if !ok {
		return
	}
	if len(request.URL.Query()) != 0 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Taxes(request.Context(), scope, handler.clock.Now().UTC())
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getPackages(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionPricingRead)
	if !ok {
		return
	}
	if len(request.URL.Query()) != 0 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Packages(request.Context(), scope, handler.clock.Now().UTC())
	handler.writeResult(writer, request, result, err)
}

type startPaymentRequest struct {
	AmountMinor        int64  `json:"amount_minor"`
	Currency           string `json:"currency"`
	PaymentMethodToken string `json:"payment_method_token"`
	ReturnTargetToken  string `json:"return_target_token"`
	OrderReference     string `json:"order_reference"`
	ReasonCode         string `json:"reason_code"`
}

type startPaymentResponse struct {
	PaymentID                string `json:"payment_id"`
	Status                   string `json:"status"`
	ProviderSessionReference string `json:"provider_session_reference,omitempty"`
	NextAction               string `json:"next_action,omitempty"`
	ReconciliationRequired   bool   `json:"reconciliation_required"`
}

func (handler *Handler) startPayment(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionPaymentsManage)
	if !ok {
		return
	}
	var input startPaymentRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.Currency, input.OrderReference, input.ReasonCode = strings.TrimSpace(input.Currency), strings.TrimSpace(input.OrderReference), strings.TrimSpace(input.ReasonCode)
	if input.AmountMinor <= 0 || input.AmountMinor > 9_000_000_000_000_000 || len(input.Currency) != 3 || input.Currency != strings.ToUpper(input.Currency) ||
		len(input.PaymentMethodToken) < 16 || len(input.PaymentMethodToken) > 2048 || hasControl(input.PaymentMethodToken) ||
		len(input.ReturnTargetToken) < 16 || len(input.ReturnTargetToken) > 1024 || hasControl(input.ReturnTargetToken) ||
		len(input.OrderReference) < 1 || len(input.OrderReference) > 200 || hasControl(input.OrderReference) || !safeCodePattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase5.payment.start", func(idempotencyKey string, requestHash [sha256.Size]byte) (phase2.StoredResponse, error) {
		ids, err := newIDs(handler.uuids, 3)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		tokenHash, err := handler.protector.PaymentMethodToken(request.Context(), scope.TenantID, input.PaymentMethodToken)
		if err != nil || tokenHash == ([sha256.Size]byte{}) {
			return phase2.StoredResponse{}, ErrProtectionFailed
		}
		created, err := handler.billing.StartPayment(request.Context(), scope, billingpg.StartPayment{
			PaymentID: ids[0], WalletID: ids[1], OrderReference: input.OrderReference,
			AmountMinor: input.AmountMinor, Currency: input.Currency, PaymentMethodTokenHash: tokenHash,
			Reason: input.ReasonCode, At: handler.clock.Now().UTC(),
		})
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		session, adapterErr := handler.payment.Start3DS(request.Context(), payment.StartRequest{
			Meta: core.RequestMeta{TenantID: scope.TenantID, AggregateID: created.ID,
				IdempotencyKey: idempotencyKey, RequestHash: hex.EncodeToString(requestHash[:])},
			OrderID: created.OrderReference, Amount: core.Money{Amount: minorAmount(created.AmountMinor), Currency: created.Currency},
			PaymentMethodToken: input.PaymentMethodToken, ReturnTargetToken: input.ReturnTargetToken,
		})
		outcome, safeCode, reconciliation := paymentOutcome(session, adapterErr)
		providerHash := [sha256.Size]byte{}
		hasProvider := session.SessionID != ""
		if hasProvider {
			providerHash = sha256.Sum256([]byte(session.SessionID))
		}
		attempt, persistErr := handler.billing.ApplyPaymentAttempt(request.Context(), scope, billingpg.ApplyPaymentAttempt{
			PaymentID: created.ID, AttemptID: ids[2], Kind: "start", IdempotencyKey: idempotencyKey,
			RequestHash: requestHash, Outcome: outcome, ProviderReferenceHash: providerHash,
			HasProviderReference: hasProvider, SafeErrorCode: safeCode, Reason: input.ReasonCode,
			At: handler.clock.Now().UTC(),
		})
		if persistErr != nil {
			return phase2.StoredResponse{}, persistErr
		}
		if errors.Is(adapterErr, ErrPaymentUnavailable) {
			return phase2.StoredResponse{}, ErrPaymentUnavailable
		}
		response := startPaymentResponse{PaymentID: created.ID, Status: attempt.Status,
			ProviderSessionReference: session.SessionID, ReconciliationRequired: reconciliation}
		if outcome == "requires_action" {
			response.NextAction = "integration_gateway_3ds"
		}
		return marshalResponse(http.StatusAccepted, response)
	})
}

func paymentOutcome(session payment.Session, err error) (string, string, bool) {
	if err == nil {
		switch session.Status {
		case payment.StatusRequires3DS:
			return "requires_action", "", false
		case payment.StatusReconciling:
			return "unknown", payment.CodePaymentUnknown, true
		case payment.StatusCaptured:
			return "succeeded", "", false
		case payment.StatusFailed:
			return "failed", payment.Code3DSFailed, false
		}
		return "failed", core.CodeMalformedResponse, false
	}
	var adapterError *core.AdapterError
	if errors.As(err, &adapterError) {
		code := adapterError.Code
		if !safeCodePattern.MatchString(code) {
			code = core.CodeTemporaryUnavailable
		}
		if adapterError.Ambiguous || adapterError.Kind == core.ErrorAmbiguous {
			return "unknown", code, true
		}
		return "failed", code, false
	}
	return "failed", "payment_unavailable", false
}

func minorAmount(value int64) string { return fmt.Sprintf("%d.%02d", value/100, value%100) }

func (handler *Handler) listPayments(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionPaymentsRead)
	if !ok {
		return
	}
	limit, cursor, valid := parsePage(request, "status")
	if !valid {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.billing.Payments(request.Context(), scope, billingpg.PageRequest{Limit: limit, Cursor: cursor}, request.URL.Query().Get("status"))
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getPayment(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionPaymentsRead)
	if !ok {
		return
	}
	id := request.PathValue("payment_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Payment(request.Context(), scope, id)
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) listInvoices(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionInvoicesRead)
	if !ok {
		return
	}
	limit, cursor, valid := parsePage(request, "status")
	if !valid {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.billing.Invoices(request.Context(), scope, billingpg.PageRequest{Limit: limit, Cursor: cursor}, request.URL.Query().Get("status"))
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getInvoice(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionInvoicesRead)
	if !ok {
		return
	}
	id := request.PathValue("invoice_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Invoice(request.Context(), scope, id)
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getReport(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReportsRead)
	if !ok {
		return
	}
	if len(request.URL.Query()) != 2 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	from, fromErr := time.Parse(time.RFC3339, request.URL.Query().Get("from"))
	until, untilErr := time.Parse(time.RFC3339, request.URL.Query().Get("until"))
	if fromErr != nil || untilErr != nil {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.reporting.Report(request.Context(), scope, request.PathValue("report_code"), from, until)
	handler.writeResult(writer, request, result, err)
}

type enqueueExportRequest struct {
	ReportCode string          `json:"report_code"`
	Format     string          `json:"format"`
	Filters    json.RawMessage `json:"filters"`
	ReasonCode string          `json:"reason_code"`
}

func (handler *Handler) enqueueExport(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReportsExport)
	if !ok {
		return
	}
	var input enqueueExportRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.ReasonCode = strings.TrimSpace(input.ReasonCode)
	if !safeCodePattern.MatchString(input.ReasonCode) || len(input.Filters) > 16<<10 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase5.export.enqueue", func(key string, _ [sha256.Size]byte) (phase2.StoredResponse, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		result, err := handler.reporting.Enqueue(request.Context(), scope, reportingpg.ExportInput{ID: ids[0], ReportCode: input.ReportCode, Format: input.Format, Filters: input.Filters, IdempotencyKey: key, Reason: input.ReasonCode, At: handler.clock.Now().UTC()})
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		return marshalResponse(http.StatusAccepted, result)
	})
}

func (handler *Handler) listExports(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReportsExport)
	if !ok {
		return
	}
	limit, cursor, valid := parsePage(request, "status", "report_code")
	if !valid {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.reporting.Exports(request.Context(), scope, reportingpg.PageRequest{Limit: limit, Cursor: cursor}, request.URL.Query().Get("status"), request.URL.Query().Get("report_code"))
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) getExport(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReportsExport)
	if !ok {
		return
	}
	id := request.PathValue("export_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.reporting.Export(request.Context(), scope, id)
	handler.writeResult(writer, request, result, err)
}

func (handler *Handler) writeResult(writer http.ResponseWriter, request *http.Request, value any, err error) {
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, marshalErr := marshalResponse(http.StatusOK, value)
	if marshalErr != nil {
		handler.writeError(writer, request, http.StatusServiceUnavailable, "service_unavailable", true)
		return
	}
	writeStoredResponse(writer, response)
}
