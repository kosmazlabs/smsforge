package phase5

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	billingpg "github.com/kosmazlabs/smsforge/internal/billing/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
)

type priceRuleRequest struct {
	OperatorCode       string          `json:"operator_code"`
	MessageClass       string          `json:"message_class"`
	MinSegments        int64           `json:"min_segments"`
	MaxSegments        *int64          `json:"max_segments,omitempty"`
	UnitMinor          int64           `json:"unit_minor"`
	CapabilitySnapshot json.RawMessage `json:"capability_snapshot"`
}
type createPriceListRequest struct {
	Name                   string             `json:"name"`
	Currency               string             `json:"currency"`
	EffectiveFrom          time.Time          `json:"effective_from"`
	EffectiveUntil         *time.Time         `json:"effective_until,omitempty"`
	ApproverID             string             `json:"approver_id"`
	ApprovalEvidenceSHA256 string             `json:"approval_evidence_sha256"`
	Rules                  []priceRuleRequest `json:"rules"`
	ReasonCode             string             `json:"reason_code"`
}

func (handler *Handler) createPriceList(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionPricingManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "finance.pricing.create") {
		return
	}
	var input createPriceListRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.Name, input.Currency, input.ReasonCode = strings.TrimSpace(input.Name), strings.TrimSpace(input.Currency), strings.TrimSpace(input.ReasonCode)
	evidence, valid := decodeHash(input.ApprovalEvidenceSHA256)
	if !valid || !validUUID(input.ApproverID) || input.ApproverID == scope.ActorID || len(input.Name) < 1 || len(input.Name) > 200 || hasControl(input.Name) ||
		len(input.Currency) != 3 || input.Currency != strings.ToUpper(input.Currency) || input.EffectiveFrom.IsZero() ||
		(input.EffectiveUntil != nil && !input.EffectiveUntil.After(input.EffectiveFrom)) || len(input.Rules) < 1 || len(input.Rules) > 100 || !safeCodePattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	for _, rule := range input.Rules {
		if len(rule.OperatorCode) < 1 || len(rule.OperatorCode) > 32 || !oneOf(rule.MessageClass, "commercial", "transactional", "informational", "otp") || rule.MinSegments < 1 || rule.UnitMinor < 1 || rule.MaxSegments != nil && *rule.MaxSegments < rule.MinSegments || !validObject(rule.CapabilitySnapshot, 4096) {
			handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
			return
		}
	}
	handler.mutate(writer, request, scope, body, "phase5.pricing.create", func(_ string, _ [sha256.Size]byte) (phase2.StoredResponse, error) {
		ids, err := newIDs(handler.uuids, len(input.Rules)+1)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		rules := make([]map[string]any, len(input.Rules))
		for index, rule := range input.Rules {
			rules[index] = map[string]any{"id": ids[index+1], "operator_code": rule.OperatorCode, "message_class": rule.MessageClass, "min_segments": rule.MinSegments, "unit_minor": rule.UnitMinor, "capability_snapshot": rule.CapabilitySnapshot}
			if rule.MaxSegments != nil {
				rules[index]["max_segments"] = *rule.MaxSegments
			}
		}
		rulesJSON, err := json.Marshal(rules)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		result, err := handler.billing.CreatePriceList(request.Context(), scope, billingpg.PriceListInput{ID: ids[0], Name: input.Name, Currency: input.Currency, ApproverID: input.ApproverID, Reason: input.ReasonCode, EffectiveFrom: input.EffectiveFrom, EffectiveUntil: input.EffectiveUntil, ApprovalEvidenceHash: evidence, Rules: rulesJSON, At: handler.clock.Now().UTC()})
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

type taxRuleRequest struct {
	TaxType            string `json:"tax_type"`
	RateBasisPoints    int    `json:"rate_basis_points"`
	CalculationOrder   int    `json:"calculation_order"`
	CompoundOnPrevious bool   `json:"compound_on_previous"`
}
type createTaxRulesRequest struct {
	Rules                     []taxRuleRequest `json:"rules"`
	EffectiveFrom             time.Time        `json:"effective_from"`
	EffectiveUntil            *time.Time       `json:"effective_until,omitempty"`
	ExternalDecisionReference string           `json:"external_decision_reference"`
	ApproverID                string           `json:"approver_id"`
	ApprovalEvidenceSHA256    string           `json:"approval_evidence_sha256"`
	ReasonCode                string           `json:"reason_code"`
}

func (handler *Handler) createTaxRules(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionTaxesManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "finance.taxes.create") {
		return
	}
	var input createTaxRulesRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.ExternalDecisionReference, input.ReasonCode = strings.TrimSpace(input.ExternalDecisionReference), strings.TrimSpace(input.ReasonCode)
	evidence, valid := decodeHash(input.ApprovalEvidenceSHA256)
	if !valid || !validUUID(input.ApproverID) || input.ApproverID == scope.ActorID || len(input.Rules) != 2 || input.EffectiveFrom.IsZero() || (input.EffectiveUntil != nil && !input.EffectiveUntil.After(input.EffectiveFrom)) || len(input.ExternalDecisionReference) < 1 || len(input.ExternalDecisionReference) > 200 || hasControl(input.ExternalDecisionReference) || !safeCodePattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	types := map[string]bool{}
	orders := map[int]bool{}
	for _, rule := range input.Rules {
		if !oneOf(rule.TaxType, "VAT", "OIV") || rule.RateBasisPoints < 0 || rule.RateBasisPoints > 10000 || rule.CalculationOrder < 1 || rule.CalculationOrder > 2 || types[rule.TaxType] || orders[rule.CalculationOrder] {
			handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
			return
		}
		types[rule.TaxType] = true
		orders[rule.CalculationOrder] = true
	}
	handler.mutate(writer, request, scope, body, "phase5.tax.create", func(_ string, _ [sha256.Size]byte) (phase2.StoredResponse, error) {
		ids, err := newIDs(handler.uuids, 2)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		rules := make([]map[string]any, 2)
		for index, rule := range input.Rules {
			rules[index] = map[string]any{"id": ids[index], "tax_type": rule.TaxType, "rate_basis_points": rule.RateBasisPoints, "calculation_order": rule.CalculationOrder, "compound_on_previous": rule.CompoundOnPrevious}
		}
		rulesJSON, err := json.Marshal(rules)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		result, err := handler.billing.CreateTaxRules(request.Context(), scope, billingpg.TaxRulesInput{Rules: rulesJSON, EffectiveFrom: input.EffectiveFrom, EffectiveUntil: input.EffectiveUntil, ExternalDecisionReference: input.ExternalDecisionReference, ApproverID: input.ApproverID, ApprovalEvidenceHash: evidence, Reason: input.ReasonCode, At: handler.clock.Now().UTC()})
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listSettlements(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReconciliationRead)
	if !ok {
		return
	}
	limit, cursor, valid := parsePage(request, "status")
	if !valid {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.billing.Settlements(request.Context(), scope, billingpg.PageRequest{Limit: limit, Cursor: cursor}, request.URL.Query().Get("status"))
	handler.writeResult(writer, request, result, err)
}
func (handler *Handler) getSettlement(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReconciliationRead)
	if !ok {
		return
	}
	id := request.PathValue("settlement_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.billing.Settlement(request.Context(), scope, id)
	handler.writeResult(writer, request, result, err)
}

type openSettlementRequest struct {
	SourceObjectID      string    `json:"source_object_id"`
	ProviderCode        string    `json:"provider_code"`
	PeriodStart         time.Time `json:"period_start"`
	PeriodEnd           time.Time `json:"period_end"`
	Currency            string    `json:"currency"`
	SourceContentSHA256 string    `json:"source_content_sha256"`
	ReasonCode          string    `json:"reason_code"`
}

func (handler *Handler) openSettlement(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReconciliationManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "finance.settlement.open") {
		return
	}
	var input openSettlementRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.ProviderCode, input.Currency, input.ReasonCode = strings.TrimSpace(input.ProviderCode), strings.TrimSpace(input.Currency), strings.TrimSpace(input.ReasonCode)
	contentHash, valid := decodeHash(input.SourceContentSHA256)
	if !valid || !validUUID(input.SourceObjectID) || len(input.ProviderCode) < 2 || len(input.ProviderCode) > 32 || input.PeriodStart.IsZero() || !input.PeriodEnd.After(input.PeriodStart) || input.PeriodEnd.Sub(input.PeriodStart) > 366*24*time.Hour || len(input.Currency) != 3 || input.Currency != strings.ToUpper(input.Currency) || !safeCodePattern.MatchString(input.ReasonCode) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase5.settlement.open", func(key string, _ [sha256.Size]byte) (phase2.StoredResponse, error) {
		ids, err := newIDs(handler.uuids, 2)
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		result, err := handler.billing.OpenSettlement(request.Context(), scope, billingpg.SettlementOpen{SettlementID: ids[0], ImportID: ids[1], SourceObjectID: input.SourceObjectID, ProviderCode: input.ProviderCode, PeriodStart: input.PeriodStart, PeriodEnd: input.PeriodEnd, Currency: input.Currency, SourceContentHash: contentHash, IdempotencyKey: key, Reason: input.ReasonCode, At: handler.clock.Now().UTC()})
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		return marshalResponse(http.StatusAccepted, result)
	})
}

type settlementDecisionRequest struct {
	Decision            string `json:"decision"`
	ResolutionReference string `json:"resolution_reference"`
	ResolutionReason    string `json:"resolution_reason"`
}

func (handler *Handler) resolveSettlement(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionReconciliationManage)
	if !ok {
		return
	}
	if !handler.requireStepUp(writer, request, "finance.settlement.decide") {
		return
	}
	settlementID, differenceID := request.PathValue("settlement_id"), request.PathValue("difference_id")
	var input settlementDecisionRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.ResolutionReference, input.ResolutionReason = strings.TrimSpace(input.ResolutionReference), strings.TrimSpace(input.ResolutionReason)
	if !validUUID(settlementID) || !validUUID(differenceID) || !oneOf(input.Decision, "accepted", "disputed") || len(input.ResolutionReference) < 1 || len(input.ResolutionReference) > 200 || hasControl(input.ResolutionReference) || len(input.ResolutionReason) < 3 || len(input.ResolutionReason) > 200 || hasControl(input.ResolutionReason) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase5.settlement.decision", func(_ string, _ [sha256.Size]byte) (phase2.StoredResponse, error) {
		result, err := handler.billing.ResolveSettlement(request.Context(), scope, billingpg.SettlementDecision{SettlementID: settlementID, DifferenceID: differenceID, Decision: input.Decision, ResolutionReference: input.ResolutionReference, ResolutionReason: input.ResolutionReason, At: handler.clock.Now().UTC()})
		if err != nil {
			return phase2.StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func decodeHash(value string) ([sha256.Size]byte, bool) {
	var result [sha256.Size]byte
	if len(value) != 64 || value != strings.ToLower(value) {
		return result, false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return result, false
	}
	copy(result[:], decoded)
	return result, result != ([sha256.Size]byte{})
}
func validObject(raw json.RawMessage, maximum int) bool {
	if len(raw) < 2 || len(raw) > maximum || !json.Valid(raw) {
		return false
	}
	var value map[string]json.RawMessage
	return json.Unmarshal(raw, &value) == nil
}
func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
