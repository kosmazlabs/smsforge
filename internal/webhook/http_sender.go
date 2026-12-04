package webhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxWebhookResponseBytes = 64 * 1024

type HTTPConfig struct {
	Environment    string
	AllowedHosts   []string
	AllowLocalHTTP bool
	Timeout        time.Duration
	Transport      http.RoundTripper
}

type HTTPSender struct {
	client         *http.Client
	environment    string
	allowedHosts   map[string]struct{}
	allowLocalHTTP bool
}

func NewHTTPSender(config HTTPConfig) (*HTTPSender, error) {
	if config.Environment == "" || config.Transport == nil || config.Timeout < 100*time.Millisecond || config.Timeout > 30*time.Second || len(config.AllowedHosts) == 0 || len(config.AllowedHosts) > 256 {
		return nil, ErrInvalidInput
	}
	if config.Environment != "local" && config.Environment != "ci" && config.AllowLocalHTTP {
		return nil, ErrInvalidInput
	}
	hosts := make(map[string]struct{}, len(config.AllowedHosts))
	for _, host := range config.AllowedHosts {
		normalized := strings.ToLower(strings.TrimSuffix(host, "."))
		if !validEndpointHost(normalized) {
			return nil, ErrInvalidInput
		}
		if config.Environment != "local" && config.Environment != "ci" {
			if ip := net.ParseIP(normalized); ip != nil || normalized == "localhost" {
				return nil, ErrInvalidInput
			}
		}
		hosts[normalized] = struct{}{}
	}
	client := &http.Client{
		Transport: config.Transport,
		Timeout:   config.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("webhook redirect denied")
		},
	}
	return &HTTPSender{client: client, environment: config.Environment, allowedHosts: hosts, allowLocalHTTP: config.AllowLocalHTTP}, nil
}

func (sender *HTTPSender) Send(ctx context.Context, request OutboundRequest) (OutboundResponse, error) {
	if sender == nil || sender.client == nil || ctx == nil || ctx.Err() != nil || len(request.Body) < 2 || len(request.Body) > MaxWebhookBodyBytes || !safeID(request.Headers.ID) || request.Headers.Timestamp == "" || request.Headers.Signature == "" {
		return OutboundResponse{}, ErrInvalidInput
	}
	parsed, err := url.Parse(request.URL)
	if err != nil || !sender.allowed(parsed) {
		return OutboundResponse{}, ErrInvalidInput
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(request.Body))
	if err != nil {
		return OutboundResponse{}, ErrInvalidInput
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Accept", "application/json")
	httpRequest.Header.Set("User-Agent", "sms-platform-webhook/1")
	httpRequest.Header.Set("X-Webhook-ID", request.Headers.ID)
	httpRequest.Header.Set("X-Webhook-Timestamp", request.Headers.Timestamp)
	httpRequest.Header.Set("X-Webhook-Signature", request.Headers.Signature)
	response, err := sender.client.Do(httpRequest)
	if err != nil {
		return OutboundResponse{}, err
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, maxWebhookResponseBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil || len(body) > maxWebhookResponseBytes {
		return OutboundResponse{}, ErrInvalidInput
	}
	return OutboundResponse{StatusCode: response.StatusCode, BodyHash: sha256.Sum256(body)}, nil
}

func (sender *HTTPSender) allowed(endpoint *url.URL) bool {
	if endpoint == nil || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path == "" || !strings.HasPrefix(endpoint.Path, "/") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(endpoint.Hostname(), "."))
	if _, ok := sender.allowedHosts[host]; !ok {
		return false
	}
	port := endpoint.Port()
	if endpoint.Scheme == "https" {
		return port == "" || port == "443"
	}
	if endpoint.Scheme != "http" || !sender.allowLocalHTTP || (sender.environment != "local" && sender.environment != "ci") {
		return false
	}
	ip := net.ParseIP(host)
	return (ip != nil && ip.IsLoopback()) || host == "localhost"
}

func validEndpointHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /\\\t\r\n\x00@") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if host == "localhost" {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-') {
				return false
			}
		}
	}
	return true
}

var _ Sender = (*HTTPSender)(nil)
