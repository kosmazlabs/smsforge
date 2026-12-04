package providergateway

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

const (
	providerRootCAFileEnvironment = "PROVIDER_ROOT_CA_FILE"
	maximumRootCABytes            = 1 << 20
)

var (
	ErrProviderRootCAs         = errors.New("provider gateway: root CA projection unavailable")
	ErrDefaultFencingAuthority = errors.New("provider gateway: default fencing authority unavailable")
)

func loadProviderRootCAs(lookup config.LookupEnv) (*x509.CertPool, error) {
	if lookup == nil {
		return nil, ErrProviderRootCAs
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return nil, ErrProviderRootCAs
	}
	rawPath, configured := lookup(providerRootCAFileEnvironment)
	if !configured || rawPath == "" {
		return roots, nil
	}
	path := strings.TrimSpace(rawPath)
	if path != rawPath || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\x00\r\n") {
		return nil, ErrProviderRootCAs
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrProviderRootCAs
	}
	defer file.Close()
	information, err := file.Stat()
	if err != nil || !information.Mode().IsRegular() || information.Size() < 1 ||
		information.Size() > maximumRootCABytes || information.Mode().Perm()&0o022 != 0 {
		return nil, ErrProviderRootCAs
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maximumRootCABytes+1))
	if err != nil || len(encoded) < 1 || len(encoded) > maximumRootCABytes {
		zero(encoded)
		return nil, ErrProviderRootCAs
	}
	defer zero(encoded)
	remaining := encoded
	count := 0
	for len(bytes.TrimSpace(remaining)) != 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrProviderRootCAs
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrProviderRootCAs
		}
		roots.AddCert(certificate)
		count++
		remaining = rest
	}
	if count == 0 {
		return nil, ErrProviderRootCAs
	}
	return roots, nil
}

func newDefaultFencingAuthority(loaded config.Config, roots *x509.CertPool) (fencing.Authority, func(), error) {
	parsed, err := url.Parse(loaded.DeploymentEpochSource)
	if err != nil || roots == nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path == "" || parsed.Path == "/" ||
		(parsed.Port() != "" && parsed.Port() != "443") || !egressAllows(loaded.EgressAllowedHosts, parsed.Hostname()) ||
		unsafeAuthorityHost(parsed.Hostname()) {
		return nil, nil, ErrDefaultFencingAuthority
	}
	transport := &http.Transport{
		Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 4, MaxIdleConnsPerHost: 4,
		IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second, ExpectContinueTimeout: time.Second,
		DialContext:     (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname(), RootCAs: roots.Clone()},
	}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	authority, err := fencing.NewHTTPAuthority(parsed.String(), client)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, ErrDefaultFencingAuthority
	}
	var closeOnce sync.Once
	closeTransport := func() {
		closeOnce.Do(transport.CloseIdleConnections)
	}
	return authority, closeTransport, nil
}

func unsafeAuthorityHost(host string) bool {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if normalized == "" || normalized == "localhost" || strings.HasSuffix(normalized, ".localhost") {
		return true
	}
	address := net.ParseIP(normalized)
	return address != nil && (address.IsLoopback() || address.IsUnspecified() || address.IsPrivate() || address.IsLinkLocalUnicast())
}
