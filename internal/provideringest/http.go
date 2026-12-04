package provideringest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	DeliveryPath          = "/internal/v1/provider/callbacks/delivery"
	InboundPath           = "/internal/v1/provider/callbacks/inbound"
	maxCallbackBodyBytes  = 128 * 1024
	defaultHandlerTimeout = 10 * time.Second
)

type CallbackKind string

const (
	CallbackDelivery CallbackKind = "delivery"
	CallbackInbound  CallbackKind = "inbound"
)

type CallbackAuthenticator interface {
	Authenticate(context.Context, CallbackKind, http.Header, []byte, time.Time) (Principal, error)
}

type CallbackDecoder interface {
	DecodeDelivery(context.Context, Principal, []byte, time.Time) (DeliveryCallback, error)
	DecodeInbound(context.Context, Principal, []byte, time.Time) (InboundCallback, error)
}

type CanonicalCallbackDecoder struct{}

func (CanonicalCallbackDecoder) DecodeDelivery(_ context.Context, _ Principal, raw []byte, _ time.Time) (DeliveryCallback, error) {
	var value DeliveryCallback
	if decodeStrict(raw, &value) != nil {
		return DeliveryCallback{}, ErrInvalidCallback
	}
	return value, nil
}

func (CanonicalCallbackDecoder) DecodeInbound(_ context.Context, _ Principal, raw []byte, _ time.Time) (InboundCallback, error) {
	var value InboundCallback
	if decodeStrict(raw, &value) != nil {
		return InboundCallback{}, ErrInvalidCallback
	}
	return value, nil
}

type CallbackSecretProvider interface {
	ReadSecret(context.Context, string) ([]byte, error)
}

// HMACAuthenticator is a no-cache production-capable primitive. Provider-
// specific transports may implement CallbackAuthenticator directly when their
// official signature scheme differs. Tenant/provider identity is configured,
// never accepted from the callback body.
type HMACAuthenticator struct {
	TenantID   string
	ProviderID string
	SecretRef  string
	Secrets    CallbackSecretProvider
	Tolerance  time.Duration
}

func (authenticator HMACAuthenticator) Authenticate(ctx context.Context, kind CallbackKind, headers http.Header, body []byte, now time.Time) (Principal, error) {
	if ctx == nil || !validUUID(authenticator.TenantID) || !safeOpaque(authenticator.ProviderID, 128) ||
		!secretReference(authenticator.SecretRef) || authenticator.Secrets == nil ||
		(kind != CallbackDelivery && kind != CallbackInbound) || len(body) < 2 || len(body) > maxCallbackBodyBytes || now.IsZero() {
		return Principal{}, ErrUnauthorized
	}
	tolerance := authenticator.Tolerance
	if tolerance == 0 {
		tolerance = 5 * time.Minute
	}
	if tolerance < time.Minute || tolerance > 15*time.Minute {
		return Principal{}, ErrUnauthorized
	}
	timestamp := headers.Get("X-Provider-Timestamp")
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	signedAt := time.Unix(seconds, 0).UTC()
	if now.UTC().Sub(signedAt) > tolerance || signedAt.Sub(now.UTC()) > tolerance {
		return Principal{}, ErrUnauthorized
	}
	provided, err := parseHMAC(headers.Get("X-Provider-Signature"))
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	secret, err := authenticator.Secrets.ReadSecret(ctx, authenticator.SecretRef)
	if err != nil || len(secret) < 32 || len(secret) > 4096 {
		zero(secret)
		return Principal{}, ErrUnauthorized
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write([]byte(kind))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	zero(secret)
	if !hmac.Equal(provided, expected) {
		return Principal{}, ErrUnauthorized
	}
	return Principal{TenantID: authenticator.TenantID, ProviderID: authenticator.ProviderID}, nil
}

type FixtureAuthenticator struct {
	Environment string
	ProviderID  string
	Key         string
}

func (authenticator FixtureAuthenticator) Authenticate(_ context.Context, kind CallbackKind, headers http.Header, _ []byte, _ time.Time) (Principal, error) {
	if (authenticator.Environment != "local" && authenticator.Environment != "ci") ||
		!safeOpaque(authenticator.ProviderID, 128) || !safeOpaque(authenticator.Key, 128) ||
		(kind != CallbackDelivery && kind != CallbackInbound) || headers.Get("X-Provider-Fixture-Key") != authenticator.Key {
		return Principal{}, ErrUnauthorized
	}
	tenantID := headers.Get("X-Provider-Fixture-Tenant")
	if !validUUID(tenantID) {
		return Principal{}, ErrUnauthorized
	}
	return Principal{TenantID: tenantID, ProviderID: authenticator.ProviderID}, nil
}

type Handler struct {
	service       *Service
	authenticator CallbackAuthenticator
	decoder       CallbackDecoder
	actorID       string
	clock         Clock
	timeout       time.Duration
}

func NewHandler(service *Service, authenticator CallbackAuthenticator, actorID string, clock Clock) (*Handler, error) {
	return NewHandlerWithDecoder(service, authenticator, CanonicalCallbackDecoder{}, actorID, clock)
}

func NewHandlerWithDecoder(
	service *Service,
	authenticator CallbackAuthenticator,
	decoder CallbackDecoder,
	actorID string,
	clock Clock,
) (*Handler, error) {
	if service == nil || authenticator == nil || decoder == nil || !validUUID(actorID) || clock == nil {
		return nil, ErrInvalidConfig
	}
	return &Handler{
		service: service, authenticator: authenticator, decoder: decoder,
		actorID: actorID, clock: clock, timeout: defaultHandlerTimeout,
	}, nil
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	if handler == nil || handler.service == nil || handler.authenticator == nil || handler.decoder == nil ||
		request == nil || request.Method != http.MethodPost {
		writeCallbackError(writer, http.StatusNotFound, "NOT_FOUND")
		return
	}
	kind, ok := callbackKind(request.URL.Path)
	if !ok {
		writeCallbackError(writer, http.StatusNotFound, "NOT_FOUND")
		return
	}
	request.Body = http.MaxBytesReader(writer, request.Body, maxCallbackBodyBytes)
	body, err := io.ReadAll(request.Body)
	if err != nil || len(body) < 2 || len(body) > maxCallbackBodyBytes {
		writeCallbackError(writer, http.StatusBadRequest, "INVALID_CALLBACK")
		return
	}
	now := handler.clock.Now().UTC()
	operationContext, cancel := context.WithTimeout(request.Context(), handler.timeout)
	defer cancel()
	principal, err := handler.authenticator.Authenticate(operationContext, kind, request.Header.Clone(), body, now)
	if err != nil {
		writeCallbackError(writer, http.StatusUnauthorized, "UNAUTHORIZED")
		return
	}
	bodyHash := callbackHash(string(body))
	requestID := StableUUID(handler.service.deploymentID, principal.TenantID, principal.ProviderID, string(kind), hex.EncodeToString(bodyHash[:]))
	scoped, err := WithRequestScope(operationContext, RequestScope{
		TenantID: principal.TenantID, ActorID: handler.actorID, RequestID: requestID,
	})
	if err != nil {
		writeCallbackError(writer, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	var result ApplyResult
	switch kind {
	case CallbackDelivery:
		callback, decodeErr := handler.decoder.DecodeDelivery(scoped, principal, body, now)
		if decodeErr != nil {
			writeCallbackDecodeError(writer, decodeErr)
			return
		}
		result, err = handler.service.ApplyDelivery(scoped, principal, callback)
	case CallbackInbound:
		callback, decodeErr := handler.decoder.DecodeInbound(scoped, principal, body, now)
		if decodeErr != nil {
			writeCallbackDecodeError(writer, decodeErr)
			return
		}
		result, err = handler.service.ApplyInbound(scoped, principal, callback)
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrUnknownOutcome), errors.Is(err, ErrInvalidProviderSemantics),
			errors.Is(err, ErrInvalidCallback):
			writeCallbackError(writer, http.StatusUnprocessableEntity, "CALLBACK_QUARANTINED")
		case errors.Is(err, ErrConflict):
			writeCallbackError(writer, http.StatusConflict, "EVENT_IDENTITY_CONFLICT")
		default:
			writeCallbackError(writer, http.StatusServiceUnavailable, "UNAVAILABLE")
		}
		return
	}
	status := http.StatusOK
	if result.Outcome == OutcomeUnmatched {
		status = http.StatusConflict
	}
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]string{"outcome": result.Outcome, "resource_id": result.ResourceID})
}

func callbackKind(path string) (CallbackKind, bool) {
	switch path {
	case DeliveryPath:
		return CallbackDelivery, true
	case InboundPath:
		return CallbackInbound, true
	default:
		return "", false
	}
}

func decodeStrict(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return ErrInvalidCallback
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidCallback
	}
	return nil
}

func parseHMAC(value string) ([]byte, error) {
	if !strings.HasPrefix(value, "v1=") || len(value) != 67 || strings.ToLower(value) != value {
		return nil, ErrUnauthorized
	}
	decoded, err := hex.DecodeString(value[3:])
	if err != nil || len(decoded) != sha256.Size {
		return nil, ErrUnauthorized
	}
	return decoded, nil
}

func secretReference(value string) bool {
	return reference(value, []string{"vault://", "kms://", "secret://"}, 512)
}

func writeCallbackError(writer http.ResponseWriter, status int, code string) {
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(map[string]string{"error": code})
}

func writeCallbackDecodeError(writer http.ResponseWriter, err error) {
	if errors.Is(err, ErrUnavailable) {
		writeCallbackError(writer, http.StatusServiceUnavailable, "UNAVAILABLE")
		return
	}
	writeCallbackError(writer, http.StatusBadRequest, "INVALID_CALLBACK")
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ http.Handler = (*Handler)(nil)
