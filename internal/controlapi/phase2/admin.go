package phase2

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	onboardingpg "github.com/kosmazlabs/smsforge/internal/onboarding/postgres"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	// These permissions are intentionally outside the tenant Phase 2 catalog.
	// Production IAM must explicitly provision them for the platform
	// authorizer; tenant onboarding.manage never implies review authority.
	AdminPermissionOnboardingReview = "platform.onboarding.review"
	AdminPermissionComplianceReview = "platform.compliance.review"
)

type AdminReviewer interface {
	ReviewApplication(context.Context, platformpg.Scope, onboardingpg.ReviewInput) (onboardingpg.Review, error)
	ReviewHeader(context.Context, platformpg.Scope, onboardingpg.ReviewInput) (onboardingpg.Review, error)
	ReviewDomain(context.Context, platformpg.Scope, onboardingpg.ReviewInput) (onboardingpg.Review, error)
}

type AdminConfig struct {
	DeploymentID string
	Authorizer   platformauth.Authorizer
	Principals   PrincipalResolver
	Reviewer     AdminReviewer
	Idempotency  IdempotencyStore
	UUIDs        UUIDGenerator
	Production   bool
	MaxJSONBytes int64
}

type AdminHandler struct {
	deploymentID string
	authorizer   platformauth.Authorizer
	principals   PrincipalResolver
	reviewer     AdminReviewer
	idempotency  IdempotencyStore
	uuids        UUIDGenerator
	maxJSONBytes int64
	mux          *http.ServeMux
}

var adminRoutePatterns = []string{
	"POST /v1/admin/onboarding/applications/{application_id}/reviews",
	"POST /v1/admin/compliance/headers/{header_id}/reviews",
	"POST /v1/admin/compliance/domains/{domain_id}/reviews",
}

func NewAdmin(config AdminConfig) (*AdminHandler, error) {
	if !validUUID(config.DeploymentID) || config.Authorizer == nil ||
		config.Reviewer == nil || config.Idempotency == nil ||
		(config.Production && !config.Idempotency.Durable()) {
		return nil, ErrInvalidConfig
	}
	if config.Principals == nil {
		config.Principals = PrincipalResolverFunc(IdentityPrincipal)
	}
	if config.UUIDs == nil {
		config.UUIDs = cryptoUUIDGenerator{}
	}
	if config.MaxJSONBytes == 0 {
		config.MaxJSONBytes = defaultMaxJSONBytes
	}
	if config.MaxJSONBytes < 1024 || config.MaxJSONBytes > 4<<20 {
		return nil, ErrInvalidConfig
	}
	handler := &AdminHandler{
		deploymentID: config.DeploymentID, authorizer: config.Authorizer,
		principals: config.Principals, reviewer: config.Reviewer,
		idempotency: config.Idempotency, uuids: config.UUIDs,
		maxJSONBytes: config.MaxJSONBytes, mux: http.NewServeMux(),
	}
	handler.mux.HandleFunc(
		"POST /v1/admin/onboarding/applications/{application_id}/reviews",
		func(writer http.ResponseWriter, request *http.Request) {
			handler.review(writer, request, "application")
		},
	)
	handler.mux.HandleFunc(
		"POST /v1/admin/compliance/headers/{header_id}/reviews",
		func(writer http.ResponseWriter, request *http.Request) {
			handler.review(writer, request, "header")
		},
	)
	handler.mux.HandleFunc(
		"POST /v1/admin/compliance/domains/{domain_id}/reviews",
		func(writer http.ResponseWriter, request *http.Request) {
			handler.review(writer, request, "domain")
		},
	)
	handler.mux.HandleFunc("/", func(writer http.ResponseWriter, request *http.Request) {
		writeAdminError(writer, request, http.StatusNotFound, "not_found", false)
	})
	return handler, nil
}

func MountAdmin(target *http.ServeMux, handler *AdminHandler) error {
	if target == nil || handler == nil {
		return ErrInvalidConfig
	}
	for _, pattern := range adminRoutePatterns {
		target.Handle(pattern, handler)
	}
	return nil
}

func (handler *AdminHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	requestID, err := handler.uuids.New()
	if err != nil || !validUUID(requestID) {
		writeBareAdminError(writer, "", http.StatusServiceUnavailable, "service_unavailable", true)
		return
	}
	writer.Header().Set("X-Request-Id", requestID)
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Cache-Control", "no-store")
	request = request.WithContext(context.WithValue(
		request.Context(), requestIDContextKey{}, requestID,
	))
	handler.mux.ServeHTTP(writer, request)
}

func (handler *AdminHandler) review(
	writer http.ResponseWriter,
	request *http.Request,
	kind string,
) {
	permission := AdminPermissionComplianceReview
	pathKey := kind + "_id"
	if kind == "application" {
		permission = AdminPermissionOnboardingReview
		pathKey = "application_id"
	}
	scope, ok := handler.authorizeTo(writer, request, permission)
	if !ok {
		return
	}
	var input struct {
		Decision      string `json:"decision"`
		ReasonCode    string `json:"reason_code"`
		ReasonText    string `json:"reason_text"`
		PolicyVersion string `json:"policy_version"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	key, err := singleHeader(request.Header, "Idempotency-Key", true)
	if err != nil || !validIdempotencyKey(key) {
		writeAdminError(writer, request, http.StatusBadRequest, "invalid_idempotency_key", false)
		return
	}
	requestHash := sha256.Sum256(append(
		[]byte(request.Method+"\x00"+request.URL.EscapedPath()+"\x00"), body...,
	))
	response, replayed, err := handler.idempotency.Execute(
		request.Context(), IdempotencyRequest{
			DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
			ActorID: scope.ActorID, Operation: "admin.review." + kind,
			Key: key, RequestHash: requestHash,
		},
		func() (StoredResponse, error) {
			id, err := handler.uuids.New()
			if err != nil {
				return StoredResponse{}, err
			}
			reviewInput := onboardingpg.ReviewInput{
				ID: id, TargetID: request.PathValue(pathKey),
				Decision: input.Decision, ReasonCode: input.ReasonCode,
				ReasonText: input.ReasonText, PolicyVersion: input.PolicyVersion,
			}
			var result onboardingpg.Review
			switch kind {
			case "application":
				result, err = handler.reviewer.ReviewApplication(
					request.Context(), scope, reviewInput,
				)
			case "header":
				result, err = handler.reviewer.ReviewHeader(
					request.Context(), scope, reviewInput,
				)
			case "domain":
				result, err = handler.reviewer.ReviewDomain(
					request.Context(), scope, reviewInput,
				)
			default:
				err = ErrInvalidRequest
			}
			if err != nil {
				return StoredResponse{}, err
			}
			return marshalResponse(http.StatusCreated, result)
		},
	)
	if err != nil {
		if errors.Is(err, ErrIdempotencyConflict) {
			writeAdminError(writer, request, http.StatusConflict, "idempotency_conflict", false)
			return
		}
		if errors.Is(err, ErrIdempotencyCapacity) {
			writeAdminError(writer, request, http.StatusServiceUnavailable, "idempotency_unavailable", true)
			return
		}
		(&Handler{}).writeRepositoryError(writer, request, err)
		return
	}
	if replayed {
		writer.Header().Set("Idempotent-Replayed", "true")
	}
	writeStoredResponse(writer, response)
}

func (handler *AdminHandler) authorizeTo(
	writer http.ResponseWriter,
	request *http.Request,
	permission string,
) (platformpg.Scope, bool) {
	tenantID, err := singleHeader(request.Header, "X-Tenant-ID", true)
	if err != nil || !validUUID(tenantID) {
		writeAdminError(writer, request, http.StatusBadRequest, "invalid_tenant_selector", false)
		return platformpg.Scope{}, false
	}
	principal, ok := handler.principals.Resolve(request)
	if !ok {
		writeAdminError(writer, request, http.StatusUnauthorized, "unauthorized", false)
		return platformpg.Scope{}, false
	}
	authorization, err := handler.authorizer.Authorize(
		request.Context(), principal, tenantID, permission,
	)
	if err != nil || authorization.TenantID != tenantID ||
		!validUUID(authorization.Principal.SubjectID) {
		writeAdminError(writer, request, http.StatusForbidden, "permission_denied", false)
		return platformpg.Scope{}, false
	}
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	return platformpg.Scope{
		DeploymentID: handler.deploymentID, TenantID: tenantID,
		ActorID: authorization.Principal.SubjectID, RequestID: requestID,
	}, true
}

func (handler *AdminHandler) decodeJSON(
	writer http.ResponseWriter,
	request *http.Request,
	target any,
) ([]byte, bool) {
	bridge := &Handler{maxJSONBytes: handler.maxJSONBytes}
	return bridge.decodeJSON(writer, request, target)
}

func writeAdminError(
	writer http.ResponseWriter,
	request *http.Request,
	status int,
	code string,
	retryable bool,
) {
	requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
	writeBareAdminError(writer, requestID, status, code, retryable)
}

func writeBareAdminError(
	writer http.ResponseWriter,
	requestID string,
	status int,
	code string,
	retryable bool,
) {
	var envelope errorEnvelope
	envelope.Error.Code = code
	envelope.Error.Message = "Request could not be completed."
	envelope.Error.RequestID = requestID
	envelope.Error.Retryable = retryable
	envelope.Error.Details = map[string]any{}
	response, err := marshalResponse(status, envelope)
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeStoredResponse(writer, response)
}
