// Package telnyxrest implements the Telnyx Messaging API v2 provider boundary.
// Plaintext exists only in the short-lived value returned by PayloadResolver;
// callers and logs continue to use token/cipher references.
package telnyxrest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
)

const (
	officialBaseURL       = "https://api.telnyx.com/v2"
	defaultRequestTimeout = 10 * time.Second
	defaultMaxResponse    = int64(1 << 20)
	maxMessageBytes       = 4096
)

var (
	ErrInvalidConfig = errors.New("telnyx rest: invalid configuration")
	errCredential    = errors.New("telnyx rest: credential unavailable")
)

// SecretProvider resolves a logical secret reference. Implementations should
// read from a projected secret/Vault boundary and must never return the value
// in their Error string.
type SecretProvider interface {
	ReadSecret(context.Context, string) ([]byte, error)
}

// PayloadResolver decrypts the two references only for the outbound request.
// It must return fresh strings and must not cache plaintext.
type PayloadResolver interface {
	Resolve(context.Context, provider.DispatchAttempt) (Payload, error)
}

type Payload struct {
	To   string
	From string
	Text string
}

type Config struct {
	ProviderID              string
	BaseURL                 string
	APIKeyRef               string
	MessagingProfile        string
	TenantMessagingProfiles map[string]string
	Capabilities            provider.Capabilities
	Production              bool
	AllowLocalFixture       bool
	RequestTimeout          time.Duration
	MaxResponseBytes        int64
	RootCAs                 *x509.CertPool
	Now                     func() time.Time
	Secrets                 SecretProvider
	Payloads                PayloadResolver
}

type Adapter struct {
	providerID              string
	baseURL                 *url.URL
	apiKeyRef               string
	messagingProfile        string
	tenantMessagingProfiles map[string]string
	capabilities            provider.Capabilities
	requestTimeout          time.Duration
	maxResponseBytes        int64
	now                     func() time.Time
	secrets                 SecretProvider
	payloads                PayloadResolver
	client                  *http.Client
	transport               *http.Transport
}

var _ provider.ProviderAdapter = (*Adapter)(nil)

func New(config Config) (*Adapter, error) {
	if config.BaseURL == "" {
		config.BaseURL = officialBaseURL
	}
	if config.RequestTimeout == 0 {
		config.RequestTimeout = defaultRequestTimeout
	}
	if config.MaxResponseBytes == 0 {
		config.MaxResponseBytes = defaultMaxResponse
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	baseURL, err := validateConfig(config)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          20,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   minDuration(config.RequestTimeout, 5*time.Second),
		ResponseHeaderTimeout: config.RequestTimeout,
		ExpectContinueTimeout: time.Second,
		DialContext: (&net.Dialer{
			Timeout:   minDuration(config.RequestTimeout, 5*time.Second),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: baseURL.Hostname(),
			RootCAs:    config.RootCAs,
		},
	}
	var tenantProfiles map[string]string
	if len(config.TenantMessagingProfiles) > 0 {
		tenantProfiles = make(map[string]string, len(config.TenantMessagingProfiles))
		for tenantID, profileID := range config.TenantMessagingProfiles {
			tenantProfiles[tenantID] = profileID
		}
	}
	return &Adapter{
		providerID: config.ProviderID, baseURL: baseURL,
		apiKeyRef: config.APIKeyRef, messagingProfile: config.MessagingProfile,
		tenantMessagingProfiles: tenantProfiles,
		capabilities:            cloneCapabilities(withCapabilityDefaults(config.Capabilities)),
		requestTimeout:          config.RequestTimeout, maxResponseBytes: config.MaxResponseBytes,
		now: config.Now, secrets: config.Secrets, payloads: config.Payloads,
		client: &http.Client{
			Transport: transport,
			Timeout:   config.RequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		transport: transport,
	}, nil
}

// Close releases pooled provider connections. It is safe to call repeatedly.
func (adapter *Adapter) Close() {
	if adapter != nil && adapter.transport != nil {
		adapter.transport.CloseIdleConnections()
	}
}

func validateConfig(config Config) (*url.URL, error) {
	parsed, err := url.Parse(config.BaseURL)
	hasSingleProfile := validUUID(config.MessagingProfile)
	hasTenantProfiles := len(config.TenantMessagingProfiles) > 0
	if !hasSingleProfile && !hasTenantProfiles {
		return nil, ErrInvalidConfig
	}
	if config.MessagingProfile != "" && !hasSingleProfile {
		return nil, ErrInvalidConfig
	}
	if hasTenantProfiles {
		if len(config.TenantMessagingProfiles) > 256 {
			return nil, ErrInvalidConfig
		}
		seenProfiles := make(map[string]struct{}, len(config.TenantMessagingProfiles))
		for tenantID, profileID := range config.TenantMessagingProfiles {
			if !validUUID(tenantID) || !validUUID(profileID) {
				return nil, ErrInvalidConfig
			}
			if _, dup := seenProfiles[profileID]; dup {
				return nil, ErrInvalidConfig
			}
			seenProfiles[profileID] = struct{}{}
		}
	}
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Hostname() == "" || strings.TrimSuffix(parsed.Path, "/") != "/v2" ||
		!safeIdentifier(config.ProviderID, 128) || !safeSecretRef(config.APIKeyRef) ||
		config.Secrets == nil || config.Payloads == nil ||
		config.RequestTimeout < 100*time.Millisecond || config.RequestTimeout > 30*time.Second ||
		config.MaxResponseBytes < 1024 || config.MaxResponseBytes > 4<<20 ||
		config.Capabilities.SupportsTRNLI ||
		!validCapabilities(withCapabilityDefaults(config.Capabilities)) {
		return nil, ErrInvalidConfig
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if config.Production {
		if config.AllowLocalFixture || parsed.Scheme != "https" || parsed.Port() != "" ||
			host != "api.telnyx.com" || strings.TrimSuffix(config.BaseURL, "/") != officialBaseURL {
			return nil, ErrInvalidConfig
		}
	} else if host != "api.telnyx.com" {
		if !config.AllowLocalFixture || !isLoopbackHost(host) ||
			(parsed.Scheme != "https" && parsed.Scheme != "http") {
			return nil, ErrInvalidConfig
		}
	} else if parsed.Scheme != "https" {
		return nil, ErrInvalidConfig
	}
	parsed.Path = "/v2"
	return parsed, nil
}

func (adapter *Adapter) Quote(ctx context.Context, request provider.QuoteRequest) (provider.QuoteResult, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil ||
		core.ValidateRequestMeta(request.Meta, false) != nil ||
		request.DeploymentID == "" || request.Message.MessageID == "" ||
		request.Message.DestinationToken == "" || request.Message.EncryptedDestinationRef == "" ||
		request.Message.EncryptedBodyRef == "" || request.Route.RouteID == "" ||
		request.Route.ProviderID != adapter.providerID || request.Route.UnitPrice.ValidatePositive() != nil {
		return provider.QuoteResult{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	segments, err := segmentCount(request.Message.Encoding, request.Message.EncodedUnits, adapter.capabilities)
	if err != nil {
		return provider.QuoteResult{}, adapterError(provider.ErrorNoRoute, core.ErrorPermanent)
	}
	amount, err := core.MultiplyMoney(request.Route.UnitPrice, segments)
	if err != nil {
		return provider.QuoteResult{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	snapshot := core.HashCanonical(
		request.Route.RouteID, adapter.providerID, string(request.Message.Encoding),
		request.Route.UnitPrice.Amount, request.Route.UnitPrice.Currency,
		string(adapter.capabilities.ConcatMode), strconv.FormatUint(uint64(adapter.capabilities.SuffixReservedUnits), 10),
	)
	return provider.QuoteResult{
		QuoteID: "quote_" + core.HashCanonical(request.DeploymentID, request.Message.MessageID, request.Route.RouteID, snapshot)[:32],
		RouteID: request.Route.RouteID, ProviderID: adapter.providerID,
		Encoding: request.Message.Encoding, Segments: segments, Amount: amount,
		CapabilitySnapshot: snapshot, ExpiresAt: adapter.now().UTC().Add(5 * time.Minute),
	}, nil
}

func (adapter *Adapter) Submit(ctx context.Context, attempt provider.DispatchAttempt) (provider.SubmitResult, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || !adapter.validAttempt(attempt) {
		return rejected(core.CodeInvalidRequest, core.ErrorValidation)
	}
	payload, err := adapter.payloads.Resolve(ctx, attempt)
	if err != nil {
		adapterErr := adapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
		adapterErr.Retryable = true
		return provider.SubmitResult{
			Outcome: provider.SubmitRetryableFailure, CanonicalError: adapterErr.Code,
		}, adapterErr
	}
	if !validPayload(payload) || !encodingSupported(attempt.Message.Encoding, adapter.capabilities) {
		return rejected(core.CodeInvalidRequest, core.ErrorValidation)
	}
	messagingProfileID := adapter.messagingProfile
	if len(adapter.tenantMessagingProfiles) > 0 {
		mapped, ok := adapter.tenantMessagingProfiles[attempt.Meta.TenantID]
		if !ok || !validUUID(mapped) {
			return rejected(provider.ErrorNoRoute, core.ErrorPermanent)
		}
		messagingProfileID = mapped
	}
	requestBody := sendRequest{
		To: payload.To, From: payload.From, Text: payload.Text,
		MessagingProfileID: messagingProfileID,
		Encoding:           telnyxEncoding(attempt.Message.Encoding),
	}
	encoded, err := json.Marshal(requestBody)
	if err != nil || len(encoded) > maxMessageBytes*2 {
		return rejected(core.CodeInvalidRequest, core.ErrorValidation)
	}
	defer zero(encoded)
	response, requestErr := adapter.do(ctx, http.MethodPost, "/messages", encoded)
	if requestErr != nil {
		if errors.Is(requestErr, errCredential) {
			return rejected(provider.ErrorAuthenticationFailed, core.ErrorPermanent)
		}
		return adapter.unknown(attempt, core.CodeOutcomeUnknown)
	}
	defer response.Body.Close()
	body, readErr := readBounded(response.Body, adapter.maxResponseBytes)
	if readErr != nil {
		return adapter.unknown(attempt, core.CodeMalformedResponse)
	}
	defer zero(body)
	if response.StatusCode != http.StatusOK {
		return adapter.classifySubmitFailure(attempt, response.StatusCode, response.Header, body)
	}
	var envelope sendResponse
	if json.Unmarshal(body, &envelope) != nil || !validUUID(envelope.Data.ID) ||
		len(envelope.Data.To) != 1 || envelope.Data.To[0].PhoneNumber != payload.To ||
		!acceptedStatus(envelope.Data.To[0].Status) {
		return adapter.unknown(attempt, core.CodeMalformedResponse)
	}
	now := adapter.now().UTC()
	return provider.SubmitResult{
		Outcome: provider.SubmitAccepted, AcceptedAt: now,
		ProviderMessageIDRaw:        envelope.Data.ID,
		ProviderMessageIDNormalized: strings.ToLower(envelope.Data.ID),
		EvidenceRef:                 evidenceRef("submit", attempt.AttemptID, envelope.Data.ID),
	}, nil
}

func (adapter *Adapter) Health(ctx context.Context, request provider.HealthRequest) (provider.Health, error) {
	now := adapter.now().UTC()
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(request.Meta, false) != nil {
		return provider.Health{Status: provider.HealthUnknown, ObservedAt: now, CircuitState: provider.CircuitOpen},
			adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	started := adapter.now()
	response, err := adapter.do(ctx, http.MethodGet, "/messaging_profiles/"+adapter.messagingProfile, nil)
	if err != nil {
		return provider.Health{Status: provider.HealthUnhealthy, ObservedAt: now, CircuitState: provider.CircuitOpen},
			adapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
	}
	defer response.Body.Close()
	healthBody, readErr := readBounded(response.Body, adapter.maxResponseBytes)
	defer zero(healthBody)
	if readErr != nil || response.StatusCode != http.StatusOK {
		return provider.Health{Status: provider.HealthUnhealthy, ObservedAt: now, CircuitState: provider.CircuitOpen},
			adapterError(core.CodeTemporaryUnavailable, core.ErrorTransient)
	}
	latency := adapter.now().Sub(started)
	if latency < 0 {
		latency = 0
	}
	latencyMillis := latency.Milliseconds()
	if latencyMillis > int64(^uint32(0)) {
		latencyMillis = int64(^uint32(0))
	}
	return provider.Health{
		Status: provider.HealthHealthy, ObservedAt: now, LatencyMS: uint32(latencyMillis),
		AvailableTPS: adapter.capabilities.MaxTPS, CircuitState: provider.CircuitClosed,
	}, nil
}

func (adapter *Adapter) Capabilities(ctx context.Context, request provider.CapabilitiesRequest) (provider.Capabilities, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(request.Meta, false) != nil {
		return provider.Capabilities{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	return cloneCapabilities(adapter.capabilities), nil
}

func (adapter *Adapter) ParseDeliveryReport(ctx context.Context, raw provider.RawDelivery) (provider.NormalizedDelivery, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(raw.Meta, false) != nil ||
		raw.EventID == "" || raw.ProviderID != adapter.providerID || !validUUID(raw.ProviderMessageIDRaw) ||
		raw.ProviderOccurredAt.IsZero() || raw.ReceivedAt.IsZero() || raw.EvidenceRef == "" {
		return provider.NormalizedDelivery{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	status, ok := deliveryStatus(raw.RawStatus)
	if !ok {
		return provider.NormalizedDelivery{}, adapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	}
	return provider.NormalizedDelivery{
		EventID: raw.EventID, ProviderID: adapter.providerID,
		ProviderMessageIDRaw:        raw.ProviderMessageIDRaw,
		ProviderMessageIDNormalized: strings.ToLower(raw.ProviderMessageIDRaw),
		Status:                      status, ProviderOccurredAt: raw.ProviderOccurredAt.UTC(),
		ReceivedAt: raw.ReceivedAt.UTC(), EvidenceRef: raw.EvidenceRef,
	}, nil
}

func (adapter *Adapter) ParseInbound(ctx context.Context, raw provider.RawInbound) (provider.NormalizedInbound, error) {
	if adapter == nil || ctx == nil || ctx.Err() != nil || core.ValidateRequestMeta(raw.Meta, false) != nil ||
		raw.ProviderID != adapter.providerID || raw.InboundID == "" || raw.ShortCode == "" ||
		raw.SourceToken == "" || raw.EncryptedSourceRef == "" || raw.EncryptedBodyRef == "" ||
		raw.ReceivedAt.IsZero() {
		return provider.NormalizedInbound{}, adapterError(core.CodeInvalidRequest, core.ErrorValidation)
	}
	action := provider.InboundMessage
	switch strings.ToUpper(strings.TrimSpace(raw.RawAction)) {
	case "RET", "STOP", "IPTAL", "İPTAL", "CIKIS", "ÇIKIŞ":
		action = provider.InboundRET
	case "", "MESSAGE":
	default:
		return provider.NormalizedInbound{}, adapterError(core.CodeMalformedResponse, core.ErrorMalformed)
	}
	return provider.NormalizedInbound{
		ProviderID: adapter.providerID, InboundID: raw.InboundID, ShortCode: raw.ShortCode,
		SourceToken: raw.SourceToken, EncryptedSourceRef: raw.EncryptedSourceRef,
		EncryptedBodyRef: raw.EncryptedBodyRef, Action: action, ReceivedAt: raw.ReceivedAt.UTC(),
	}, nil
}

func (adapter *Adapter) validAttempt(attempt provider.DispatchAttempt) bool {
	return core.ValidateRequestMeta(attempt.Meta, true) == nil && attempt.DeploymentID != "" &&
		attempt.DeploymentEpoch > 0 && attempt.MessageID != "" && attempt.AttemptID != "" &&
		attempt.RouteID != "" && attempt.ProviderID == adapter.providerID &&
		(attempt.DuplicatePolicy == provider.PreferNoDuplicate || attempt.DuplicatePolicy == provider.PreferDelivery) &&
		attempt.Message.MessageID == attempt.MessageID && attempt.Message.DestinationToken != "" &&
		attempt.Message.EncryptedDestinationRef != "" && attempt.Message.EncryptedBodyRef != "" &&
		attempt.Message.EncodedUnits > 0
}

func (adapter *Adapter) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	secret, err := adapter.secrets.ReadSecret(ctx, adapter.apiKeyRef)
	if err != nil {
		zero(secret)
		return nil, errCredential
	}
	defer zero(secret)
	apiKey := strings.TrimSpace(string(secret))
	if len(apiKey) < 16 || len(apiKey) > 4096 || strings.ContainsAny(apiKey, "\x00\r\n") {
		return nil, errCredential
	}
	endpoint := *adapter.baseURL
	endpoint.Path = strings.TrimSuffix(endpoint.Path, "/") + path
	requestContext, cancel := context.WithTimeout(ctx, adapter.requestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestContext, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalidConfig
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+apiKey)
	request.Header.Set("User-Agent", "sms-platform-provider-gateway/1")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return adapter.client.Do(request)
}

func (adapter *Adapter) classifySubmitFailure(
	attempt provider.DispatchAttempt,
	status int,
	header http.Header,
	_ []byte,
) (provider.SubmitResult, error) {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return rejected(provider.ErrorAuthenticationFailed, core.ErrorPermanent)
	case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
		return rejected(provider.ErrorPermanentContentRejected, core.ErrorPermanent)
	case http.StatusTooManyRequests:
		retryAfter := parseRetryAfter(header.Get("Retry-After"), adapter.now().UTC())
		if retryAfter == 0 {
			retryAfter = time.Second
		}
		err := adapterError(provider.ErrorTemporaryThrottled, core.ErrorRateLimit)
		err.Retryable, err.RetryAfter = true, retryAfter
		return provider.SubmitResult{
			Outcome: provider.SubmitRetryableFailure, AcceptedAt: adapter.now().UTC(),
			CanonicalError: err.Code, RetryAfter: retryAfter,
		}, err
	default:
		return adapter.unknown(attempt, core.CodeOutcomeUnknown)
	}
}

func (adapter *Adapter) unknown(attempt provider.DispatchAttempt, code string) (provider.SubmitResult, error) {
	err := adapterError(code, core.ErrorAmbiguous)
	err.Ambiguous = true
	now := adapter.now().UTC()
	return provider.SubmitResult{
		Outcome: provider.SubmitUnknown, AcceptedAt: now, CanonicalError: err.Code,
		ReconciliationAfter: now.Add(time.Minute),
		EvidenceRef:         evidenceRef("unknown", attempt.AttemptID, attempt.Meta.RequestHash),
	}, err
}

type sendRequest struct {
	To                 string `json:"to"`
	From               string `json:"from"`
	Text               string `json:"text"`
	MessagingProfileID string `json:"messaging_profile_id"`
	Encoding           string `json:"encoding"`
}

type sendResponse struct {
	Data struct {
		ID string `json:"id"`
		To []struct {
			PhoneNumber string `json:"phone_number"`
			Status      string `json:"status"`
		} `json:"to"`
	} `json:"data"`
}

func rejected(code string, kind core.ErrorKind) (provider.SubmitResult, error) {
	err := adapterError(code, kind)
	return provider.SubmitResult{Outcome: provider.SubmitRejected, CanonicalError: code}, err
}

func adapterError(code string, kind core.ErrorKind) *core.AdapterError {
	return core.NewAdapterError(code, kind)
}

func validPayload(payload Payload) bool {
	return validE164(payload.To) && (validE164(payload.From) || validAlphaSender(payload.From)) &&
		len(payload.Text) > 0 && len(payload.Text) <= maxMessageBytes &&
		strings.TrimSpace(payload.Text) != "" && !strings.ContainsRune(payload.Text, '\x00')
}

func validE164(value string) bool {
	if len(value) < 9 || len(value) > 16 || value[0] != '+' || value[1] == '0' {
		return false
	}
	for index := 1; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	return true
}

func validAlphaSender(value string) bool {
	if len(value) < 3 || len(value) > 11 {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}

func acceptedStatus(value string) bool {
	switch value {
	case "queued", "sending", "sent", "scheduled":
		return true
	default:
		return false
	}
}

func deliveryStatus(value string) (provider.DeliveryStatus, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "delivered":
		return provider.DeliveryDelivered, true
	case "delivery_failed":
		return provider.DeliveryUndelivered, true
	case "sending_failed":
		return provider.DeliveryRejected, true
	case "delivery_unconfirmed", "sent", "sending", "queued":
		return provider.DeliveryUnknown, true
	default:
		return "", false
	}
}

func telnyxEncoding(value provider.Encoding) string {
	switch value {
	case provider.EncodingGSM7:
		return "gsm7"
	case provider.EncodingUCS2:
		return "ucs2"
	default:
		return ""
	}
}

func encodingSupported(value provider.Encoding, capabilities provider.Capabilities) bool {
	switch value {
	case provider.EncodingGSM7:
		return true
	case provider.EncodingUCS2:
		return capabilities.SupportsUCS2
	case provider.EncodingGSM7TR:
		return capabilities.SupportsTRNLI
	default:
		return false
	}
}

func segmentCount(encoding provider.Encoding, units uint32, capabilities provider.Capabilities) (uint32, error) {
	if units == 0 {
		return 0, ErrInvalidConfig
	}
	var single, multipart uint32
	switch encoding {
	case provider.EncodingGSM7:
		single, multipart = capabilities.GSM7SingleUnits, capabilities.GSM7MultipartUnits
	case provider.EncodingGSM7TR:
		if !capabilities.SupportsTRNLI {
			return 0, ErrInvalidConfig
		}
		single, multipart = capabilities.GSM7TRSingleUnits, capabilities.GSM7TRMultipartUnits
	case provider.EncodingUCS2:
		if !capabilities.SupportsUCS2 {
			return 0, ErrInvalidConfig
		}
		single, multipart = capabilities.UCS2SingleUnits, capabilities.UCS2MultipartUnits
	default:
		return 0, ErrInvalidConfig
	}
	if capabilities.SuffixReservedUnits >= single || capabilities.SuffixReservedUnits >= multipart {
		return 0, ErrInvalidConfig
	}
	single -= capabilities.SuffixReservedUnits
	multipart -= capabilities.SuffixReservedUnits
	if units <= single {
		return 1, nil
	}
	if !capabilities.SupportsConcat {
		return 0, ErrInvalidConfig
	}
	return (units + multipart - 1) / multipart, nil
}

func withCapabilityDefaults(capabilities provider.Capabilities) provider.Capabilities {
	if capabilities.ConcatMode == "" {
		capabilities.ConcatMode = provider.ConcatUDH
	}
	if capabilities.MaxTPS == 0 {
		capabilities.MaxTPS = 100
	}
	if capabilities.MaxValiditySeconds == 0 {
		capabilities.MaxValiditySeconds = 86400
	}
	if capabilities.GSM7SingleUnits == 0 {
		capabilities.GSM7SingleUnits = 160
	}
	if capabilities.GSM7MultipartUnits == 0 {
		capabilities.GSM7MultipartUnits = 153
	}
	if capabilities.GSM7TRSingleUnits == 0 {
		capabilities.GSM7TRSingleUnits = 155
	}
	if capabilities.GSM7TRMultipartUnits == 0 {
		capabilities.GSM7TRMultipartUnits = 149
	}
	if capabilities.UCS2SingleUnits == 0 {
		capabilities.UCS2SingleUnits = 70
	}
	if capabilities.UCS2MultipartUnits == 0 {
		capabilities.UCS2MultipartUnits = 67
	}
	return capabilities
}

func validCapabilities(capabilities provider.Capabilities) bool {
	if capabilities.ConcatMode != provider.ConcatUDH && capabilities.ConcatMode != provider.ConcatSARTLV &&
		capabilities.ConcatMode != provider.ConcatProviderManaged {
		return false
	}
	if capabilities.MaxTPS == 0 || capabilities.MaxTPS > 100_000 ||
		capabilities.MaxValiditySeconds == 0 || capabilities.MaxValiditySeconds > 7*24*60*60 ||
		capabilities.GSM7SingleUnits == 0 || capabilities.GSM7MultipartUnits == 0 ||
		capabilities.UCS2SingleUnits == 0 || capabilities.UCS2MultipartUnits == 0 ||
		capabilities.SuffixReservedUnits >= capabilities.GSM7SingleUnits ||
		capabilities.SuffixReservedUnits >= capabilities.GSM7MultipartUnits ||
		capabilities.SuffixReservedUnits >= capabilities.UCS2SingleUnits ||
		capabilities.SuffixReservedUnits >= capabilities.UCS2MultipartUnits {
		return false
	}
	return true
}

func cloneCapabilities(value provider.Capabilities) provider.Capabilities {
	copyValue := value
	copyValue.SupportedCountries = append([]string(nil), value.SupportedCountries...)
	copyValue.SupportedMessageClasses = append([]provider.MessageClass(nil), value.SupportedMessageClasses...)
	return copyValue
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	value, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || int64(len(value)) > limit {
		zero(value)
		return nil, ErrInvalidConfig
	}
	return value, nil
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds > 0 && seconds <= 60 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		delay := at.Sub(now)
		if delay > 0 && delay <= time.Minute {
			return delay
		}
	}
	return 0
}

func evidenceRef(kind, left, right string) string {
	digest := sha256.Sum256([]byte(kind + "\x00" + left + "\x00" + right))
	return "evidence://telnyx/" + kind + "/" + hex.EncodeToString(digest[:16])
}

func safeIdentifier(value string, maximum int) bool {
	if len(value) < 1 || len(value) > maximum || strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, "\x00\r\n\t") {
		return false
	}
	return true
}

func safeSecretRef(value string) bool {
	if !safeIdentifier(value, 128) || value == "." || value == ".." ||
		strings.Contains(value, "..") || strings.ContainsAny(value, "/\\") {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character)) {
			return false
		}
	}
	return true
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

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
