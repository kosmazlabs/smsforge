package pipelineworker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type webhookIPLookup func(context.Context, string, string) ([]netip.Addr, error)

func newProductionWebhookTransport(allowedHosts []string, timeout time.Duration) (*http.Transport, error) {
	if timeout < 100*time.Millisecond || timeout > 30*time.Second {
		return nil, ErrWebhookSecurityPorts
	}
	allowed, err := productionWebhookHosts(allowedHosts)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return nil, ErrWebhookSecurityPorts
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            restrictedWebhookDialer(allowed, timeout, net.DefaultResolver.LookupNetIP),
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		MaxIdleConns:           32,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    webhookMinDuration(timeout, 5*time.Second),
		ResponseHeaderTimeout:  timeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots.Clone(),
		},
	}
	return transport, nil
}

func productionWebhookHosts(values []string) (map[string]struct{}, error) {
	if len(values) == 0 || len(values) > 256 {
		return nil, ErrWebhookSecurityPorts
	}
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		host := strings.ToLower(strings.TrimSuffix(value, "."))
		if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "*:/") ||
			!validAuthorityHost(host) {
			return nil, ErrWebhookSecurityPorts
		}
		result[host] = struct{}{}
	}
	return result, nil
}

func restrictedWebhookDialer(
	allowed map[string]struct{},
	timeout time.Duration,
	lookup webhookIPLookup,
) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: webhookMinDuration(timeout, 5*time.Second), KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if ctx == nil || lookup == nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
			return nil, ErrWebhookSecurityPorts
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil || port != "443" {
			return nil, ErrWebhookSecurityPorts
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if _, ok := allowed[host]; !ok || !validAuthorityHost(host) {
			return nil, ErrWebhookSecurityPorts
		}
		addresses, err := lookup(ctx, "ip", host)
		if err != nil || len(addresses) == 0 {
			return nil, ErrWebhookSecurityPorts
		}
		selected := selectPublicWebhookAddress(addresses)
		if !selected.IsValid() {
			return nil, ErrWebhookSecurityPorts
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(selected.String(), port))
	}
}

func selectPublicWebhookAddress(addresses []netip.Addr) netip.Addr {
	for _, address := range addresses {
		address = address.Unmap()
		if publicWebhookAddress(address) {
			return address
		}
	}
	return netip.Addr{}
}

func publicWebhookAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsLoopback() ||
		address.IsPrivate() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, prefix := range nonPublicWebhookPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

var nonPublicWebhookPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func webhookMinDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}
