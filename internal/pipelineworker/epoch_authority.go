package pipelineworker

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const epochAuthorityRequestTimeout = 2 * time.Second

// newDefaultEpochAuthority composes the stock pipeline worker's fencing
// client. The endpoint is an explicit, allowlisted HTTPS origin; the client
// never inherits a process proxy and never follows redirects. A caller that
// needs private PKI or mTLS can still inject its own fencing.Authority through
// the existing builder seam.
func newDefaultEpochAuthority(loaded config.Config) (fencing.Authority, func(), error) {
	if loaded.AllowsLocalFixtures() {
		return nil, nil, ErrStageSecurityPorts
	}
	rawEndpoint := loaded.DeploymentEpochSource
	if rawEndpoint == "" || strings.TrimSpace(rawEndpoint) != rawEndpoint {
		return nil, nil, ErrStageSecurityPorts
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Opaque != "" || parsed.ForceQuery || parsed.Path == "" || parsed.Path == "/" ||
		parsed.RawPath != "" || !validAuthorityPort(parsed.Port()) {
		return nil, nil, ErrStageSecurityPorts
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !validAuthorityHost(host) || !authorityHostAllowed(loaded.EgressAllowedHosts, host) {
		return nil, nil, ErrStageSecurityPorts
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return nil, nil, ErrStageSecurityPorts
	}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   epochAuthorityRequestTimeout,
		ResponseHeaderTimeout: epochAuthorityRequestTimeout,
		ExpectContinueTimeout: time.Second,
		DialContext: (&net.Dialer{
			Timeout: epochAuthorityRequestTimeout, KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots.Clone(),
		},
	}
	client := &http.Client{Transport: transport, Timeout: epochAuthorityRequestTimeout}
	authority, err := fencing.NewHTTPAuthority(parsed.String(), client)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, ErrStageSecurityPorts
	}
	var once sync.Once
	closeTransport := func() { once.Do(transport.CloseIdleConnections) }
	return authority, closeTransport, nil
}

func authorityHostAllowed(allowed []string, host string) bool {
	if host == "" || len(allowed) == 0 {
		return false
	}
	for _, candidate := range allowed {
		if candidate == "" || strings.TrimSpace(candidate) != candidate ||
			strings.ContainsAny(candidate, "*:/") {
			continue
		}
		if strings.ToLower(strings.TrimSuffix(candidate, ".")) == host {
			return true
		}
	}
	return false
}

func validAuthorityPort(port string) bool {
	if port == "" {
		return true
	}
	parsed, err := strconv.Atoi(port)
	return err == nil && parsed >= 1 && parsed <= 65535
}

func validAuthorityHost(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil ||
		host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func nonNilRuntimePort(value any) bool {
	if value == nil {
		return false
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Ptr, reflect.Slice:
		return !reflected.IsNil()
	default:
		return true
	}
}
