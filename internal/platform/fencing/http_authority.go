package fencing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultRequestTimeout = 2 * time.Second
	maximumResponseBytes  = 64 << 10
)

var (
	ErrInvalidAuthorityEndpoint = errors.New("invalid deployment epoch authority endpoint")
	ErrAuthorityProtocol        = errors.New("invalid deployment epoch authority response")
)

// HTTPAuthority uses a caller-supplied TLS client so production can install a
// dedicated CA, client certificate, SNI, and transport policy. Redirects are
// rejected to keep the authority origin immutable.
type HTTPAuthority struct {
	endpoint string
	client   http.Client
}

func NewHTTPAuthority(endpoint string, client *http.Client) (*HTTPAuthority, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Path == "" || parsed.Path == "/" {
		return nil, ErrInvalidAuthorityEndpoint
	}
	if client == nil {
		client = &http.Client{}
	}
	bounded := *client
	if bounded.Timeout <= 0 || bounded.Timeout > defaultRequestTimeout {
		bounded.Timeout = defaultRequestTimeout
	}
	bounded.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &HTTPAuthority{endpoint: parsed.String(), client: bounded}, nil
}

func (authority *HTTPAuthority) Current(ctx context.Context) (Snapshot, error) {
	if authority == nil || authority.endpoint == "" || ctx == nil {
		return Snapshot{}, ErrAuthorityUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authority.endpoint, nil)
	if err != nil {
		return Snapshot{}, ErrAuthorityUnavailable
	}
	request.Header.Set("Accept", "application/json")

	response, err := authority.client.Do(request)
	if err != nil {
		return Snapshot{}, ErrAuthorityUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("%w: http status", ErrAuthorityProtocol)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return Snapshot{}, fmt.Errorf("%w: content type", ErrAuthorityProtocol)
	}

	limited := io.LimitReader(response.Body, maximumResponseBytes+1)
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var snapshot Snapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return Snapshot{}, fmt.Errorf("%w: json", ErrAuthorityProtocol)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Snapshot{}, fmt.Errorf("%w: trailing data", ErrAuthorityProtocol)
	}
	return snapshot, nil
}
