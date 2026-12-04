package loadacceptance

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	ErrInvalidCredential = errors.New("phase8 load: invalid credential file")
	ErrUnsafeEndpoint    = errors.New("phase8 load: endpoint is not authorized")
)

const maximumCredentialBytes = 16 * 1024

type Endpoint struct {
	URL       *url.URL
	Loopback  bool
	addresses []net.IP
}

func ReadCredential(path string) ([]byte, error) {
	if path == "" || strings.ContainsAny(path, "\x00\r\n") {
		return nil, ErrInvalidCredential
	}
	// Open and inspect one inode. A separate Lstat followed by os.Open leaves a
	// rename/symlink race in which the checked path can be replaced before it is
	// read. O_NOFOLLOW rejects a final-component symlink; File.Stat below checks
	// the descriptor that is actually consumed.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, ErrInvalidCredential
	}
	file := os.NewFile(uintptr(fd), "phase8-credential")
	if file == nil {
		_ = unix.Close(fd)
		return nil, ErrInvalidCredential
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, ErrInvalidCredential
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return nil, ErrInvalidCredential
	}
	buffer, readErr := io.ReadAll(io.LimitReader(file, maximumCredentialBytes+1))
	if readErr != nil || len(buffer) == 0 || len(buffer) > maximumCredentialBytes {
		zero(buffer)
		return nil, ErrInvalidCredential
	}
	token := append([]byte(nil), buffer...)
	zero(buffer)
	if len(token) > 0 && token[len(token)-1] == '\n' {
		token = token[:len(token)-1]
	}
	if len(token) < 32 || len(token) > maximumCredentialBytes || !safeCredential(token) {
		zero(token)
		return nil, ErrInvalidCredential
	}
	return token, nil
}

func safeCredential(token []byte) bool {
	for _, character := range token {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("-._~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func ZeroCredential(token []byte) { zero(token) }

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func ValidateEndpoint(ctx context.Context, raw, remoteAuthorization string) (Endpoint, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Path != "/v1/messages" || parsed.RawPath != "" || parsed.Hostname() == "" {
		return Endpoint{}, ErrUnsafeEndpoint
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return Endpoint{}, ErrUnsafeEndpoint
	}
	if parsed.Scheme == "https" && remoteAuthorization == RemoteAuthorization {
		return Endpoint{URL: parsed}, nil
	}
	if remoteAuthorization != "" {
		return Endpoint{}, ErrUnsafeEndpoint
	}
	if parsed.Scheme != "http" || !loopbackName(parsed.Hostname()) {
		return Endpoint{}, ErrUnsafeEndpoint
	}
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip", parsed.Hostname())
	if err != nil || len(addresses) == 0 {
		return Endpoint{}, ErrUnsafeEndpoint
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			return Endpoint{}, ErrUnsafeEndpoint
		}
	}
	return Endpoint{URL: parsed, Loopback: true, addresses: addresses}, nil
}

func loopbackName(host string) bool {
	if address := net.ParseIP(host); address != nil {
		return address.IsLoopback()
	}
	host = strings.ToLower(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func NewHTTPClient(endpoint Endpoint, timeout time.Duration) (*http.Client, error) {
	if endpoint.URL == nil || timeout < time.Second || timeout > time.Minute {
		return nil, ErrUnsafeEndpoint
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DisableCompression:    true,
		ForceAttemptHTTP2:     endpoint.URL.Scheme == "https",
		MaxIdleConns:          4096,
		MaxIdleConnsPerHost:   4096,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if endpoint.Loopback {
		if len(endpoint.addresses) == 0 {
			return nil, ErrUnsafeEndpoint
		}
		host := endpoint.URL.Hostname()
		port := endpoint.URL.Port()
		if port == "" {
			port = "80"
		}
		pinned := append([]net.IP(nil), endpoint.addresses...)
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			requestedHost, requestedPort, err := net.SplitHostPort(address)
			if err != nil || !strings.EqualFold(requestedHost, host) || requestedPort != port {
				return nil, ErrUnsafeEndpoint
			}
			var lastErr error
			dialer := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
			for _, target := range pinned {
				connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(target.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, fmt.Errorf("loopback connection failed: %w", lastErr)
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}
