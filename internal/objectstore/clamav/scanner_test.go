package clamav

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

const (
	testTenant = "40000000-0000-4000-8000-00000000000a"
	testObject = "a4300000-0000-4000-8000-000000000001"
)

type staticSource struct {
	content []byte
	err     error
	opens   atomic.Int64
	closes  atomic.Int64
	mu      sync.Mutex
	last    objectstore.Object
}

func (source *staticSource) Open(
	_ context.Context,
	object objectstore.Object,
) (io.ReadCloser, error) {
	source.opens.Add(1)
	source.mu.Lock()
	source.last = object
	source.mu.Unlock()
	if source.err != nil {
		return nil, source.err
	}
	return &trackedReader{
		Reader: bytes.NewReader(append([]byte(nil), source.content...)),
		closed: &source.closes,
	}, nil
}

type trackedReader struct {
	*bytes.Reader
	closed *atomic.Int64
	once   sync.Once
}

func (reader *trackedReader) Close() error {
	reader.once.Do(func() { reader.closed.Add(1) })
	return nil
}

type serverResult struct {
	payload  []byte
	maxChunk uint32
	err      error
}

func TestINSTREAMCleanScanFramesBoundedContentAndVerifiesHash(t *testing.T) {
	t.Parallel()
	payload := []byte("opaque document bytes")
	source := &staticSource{content: payload}
	sessions := make(chan serverResult, 1)
	scanner, err := newWithDialer(testConfig(), source, protocolDialer("stream: OK", sessions))
	if err != nil {
		t.Fatal(err)
	}
	object := testScanObject(payload)
	result, err := scanner.Scan(context.Background(), object)
	if err != nil {
		t.Fatal(err)
	}
	if result != (objectstore.ScanResult{
		Status: "clean", Engine: "clamav", EngineVersion: "1.5.4",
		SignatureVersion: "daily-27800", ResultCode: "clean",
	}) {
		t.Fatalf("unexpected result: %#v", result)
	}
	session := waitSession(t, sessions)
	if session.err != nil || !bytes.Equal(session.payload, payload) ||
		session.maxChunk > uint32(testConfig().ChunkBytes) {
		t.Fatalf("invalid INSTREAM session: %#v", session)
	}
	if source.opens.Load() != 1 || source.closes.Load() != 1 {
		t.Fatalf("source lifecycle mismatch: opens=%d closes=%d", source.opens.Load(), source.closes.Load())
	}
	source.mu.Lock()
	opened := source.last
	source.mu.Unlock()
	if opened.ID != object.ID || opened.TenantID != object.TenantID || opened.Key != object.Key {
		t.Fatalf("source did not receive trusted object coordinates: %#v", opened)
	}
}

func TestTLSINSTREAMUsesVerifiedServerIdentity(t *testing.T) {
	t.Parallel()
	payload := []byte("verified tls content")
	certificate, roots := testTLSMaterial(t, "clamav.internal")
	config := testConfig()
	config.Production = true
	config.AllowPlaintext = false
	config.Address = "clamav.internal:3310"
	config.AllowedAddresses = []string{"clamav.internal:3310"}
	config.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: "clamav.internal",
	}
	sessions := make(chan serverResult, 1)
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go serveINSTREAM(tls.Server(server, &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		}), "stream: OK", sessions)
		return client, nil
	}
	scanner, err := newWithDialer(config, &staticSource{content: payload}, dial)
	if err != nil {
		t.Fatal(err)
	}
	result, err := scanner.Scan(context.Background(), testScanObject(payload))
	if err != nil || result.Status != "clean" {
		t.Fatalf("verified TLS scan failed: %#v %v", result, err)
	}
	if session := waitSession(t, sessions); session.err != nil {
		t.Fatalf("TLS server session failed: %v", session.err)
	}
}

func TestProductionTransportRequiresExactAllowlistAndVerifiedTLS(t *testing.T) {
	t.Parallel()
	source := &staticSource{}
	base := testConfig()
	base.Production = true
	base.AllowPlaintext = false
	base.Address = "clamav.internal:3310"
	base.AllowedAddresses = []string{"clamav.internal:3310"}
	base.TLSConfig = &tls.Config{ServerName: "clamav.internal"}

	accepted, err := New(base, source)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.tlsConfig == base.TLSConfig || accepted.tlsConfig.InsecureSkipVerify ||
		accepted.tlsConfig.MinVersion < tls.VersionTLS12 ||
		accepted.tlsConfig.ServerName != "clamav.internal" {
		t.Fatalf("TLS config was not cloned and hardened: %#v", accepted.tlsConfig)
	}
	tests := []struct {
		name string
		edit func(*Config)
		want error
	}{
		{"missing tls", func(value *Config) { value.TLSConfig = nil }, ErrInvalidConfig},
		{"insecure tls", func(value *Config) { value.TLSConfig.InsecureSkipVerify = true }, ErrInvalidConfig},
		{"wrong sni", func(value *Config) { value.TLSConfig.ServerName = "evil.internal" }, ErrInvalidConfig},
		{"not allowlisted", func(value *Config) { value.Address = "other.internal:3310" }, ErrEndpointDenied},
		{"wildcard allowlist", func(value *Config) { value.AllowedAddresses = []string{"*.internal:3310"} }, ErrInvalidConfig},
		{"plaintext ambiguity", func(value *Config) { value.AllowPlaintext = true }, ErrInvalidConfig},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			value := base
			value.AllowedAddresses = append([]string(nil), base.AllowedAddresses...)
			value.TLSConfig = base.TLSConfig.Clone()
			test.edit(&value)
			if _, err := New(value, source); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestPlaintextRequiresExplicitNonProductionAndUnixRejectsUnsafePaths(t *testing.T) {
	t.Parallel()
	source := &staticSource{}
	plaintext := testConfig()
	plaintext.AllowPlaintext = false
	if _, err := New(plaintext, source); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("implicit TCP plaintext accepted: %v", err)
	}
	plaintext.AllowPlaintext = true
	if _, err := New(plaintext, source); err != nil {
		t.Fatalf("explicit local plaintext rejected: %v", err)
	}

	unix := testConfig()
	unix.Network = NetworkUnix
	unix.Address = "/run/clamav/clamd.sock"
	unix.AllowedAddresses = []string{"/run/clamav/clamd.sock"}
	unix.AllowPlaintext = false
	unix.Production = true
	if _, err := New(unix, source); err != nil {
		t.Fatalf("safe production Unix socket rejected: %v", err)
	}
	for _, path := range []string{"clamd.sock", "/tmp/clamd.sock", "/var/tmp/clamd.sock", "/run/clamav/../evil.sock"} {
		value := unix
		value.Address = path
		value.AllowedAddresses = []string{path}
		if _, err := New(value, source); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("unsafe Unix path accepted: %q %v", path, err)
		}
	}
}

func TestFOUNDAndERRORResponsesReturnOnlyStableCodes(t *testing.T) {
	t.Parallel()
	scanner, err := New(testConfig(), &staticSource{})
	if err != nil {
		t.Fatal(err)
	}
	sensitiveSignature := "Synthetic.Customer.Document.Signature"
	infected, err := scanner.parseResponse([]byte("stream: " + sensitiveSignature + " FOUND"))
	if err != nil || infected.Status != "infected" || infected.ResultCode != "malware_found" {
		t.Fatalf("FOUND response not classified: %#v %v", infected, err)
	}
	if strings.Contains(infected.ResultCode, sensitiveSignature) || strings.Contains(errString(err), sensitiveSignature) {
		t.Fatal("engine signature leaked into result")
	}
	failed, err := scanner.parseResponse([]byte("stream: scan read failure ERROR"))
	if !errors.Is(err, ErrScanFailed) || failed.Status != "error" || failed.ResultCode != "engine_error" {
		t.Fatalf("ERROR response not classified: %#v %v", failed, err)
	}
	for _, response := range []string{
		"stream: OK extra",
		"file: OK",
		"stream: bad\nname FOUND",
		"stream:  FOUND",
		"stream:  ERROR",
		"stream: UNKNOWN",
	} {
		result, err := scanner.parseResponse([]byte(response))
		if !errors.Is(err, ErrProtocol) || result.ResultCode != "protocol_error" {
			t.Fatalf("malformed response accepted: %q %#v %v", response, result, err)
		}
	}
}

func TestSizeIntegrityAndObjectBoundsFailBeforeCleanResult(t *testing.T) {
	t.Parallel()
	payload := []byte("bounded content")
	for _, test := range []struct {
		name      string
		mutate    func(*objectstore.Object)
		wantError error
		wantCode  string
	}{
		{"short source", func(value *objectstore.Object) { value.SizeBytes++ }, ErrSizeMismatch, "size_mismatch"},
		{"long source", func(value *objectstore.Object) { value.SizeBytes-- }, ErrSizeMismatch, "size_mismatch"},
		{"hash mismatch", func(value *objectstore.Object) { value.ContentHash = sha256.Sum256([]byte("other")) }, ErrIntegrityMismatch, "integrity_mismatch"},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			sessions := make(chan serverResult, 1)
			scanner, err := newWithDialer(testConfig(), &staticSource{content: payload}, protocolDialer("stream: OK", sessions))
			if err != nil {
				t.Fatal(err)
			}
			object := testScanObject(payload)
			test.mutate(&object)
			result, err := scanner.Scan(context.Background(), object)
			if !errors.Is(err, test.wantError) || result.Status != "error" || result.ResultCode != test.wantCode {
				t.Fatalf("got %#v %v, want %v/%s", result, err, test.wantError, test.wantCode)
			}
			_ = waitSession(t, sessions)
		})
	}

	config := testConfig()
	config.MaxObjectBytes = int64(len(payload) - 1)
	var dialed atomic.Bool
	scanner, _ := newWithDialer(config, &staticSource{content: payload}, func(context.Context, string, string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("must not dial")
	})
	result, err := scanner.Scan(context.Background(), testScanObject(payload))
	if !errors.Is(err, ErrInvalidObject) || result.ResultCode != "invalid_object" || dialed.Load() {
		t.Fatalf("oversized object crossed boundary: %#v %v dialed=%t", result, err, dialed.Load())
	}
	missingHash := testScanObject(payload)
	missingHash.ContentHash = [32]byte{}
	hashConfig := testConfig()
	hashScanner, _ := newWithDialer(hashConfig, &staticSource{content: payload}, func(context.Context, string, string) (net.Conn, error) {
		dialed.Store(true)
		return nil, errors.New("must not dial")
	})
	result, err = hashScanner.Scan(context.Background(), missingHash)
	if !errors.Is(err, ErrInvalidObject) || result.ResultCode != "invalid_object" || dialed.Load() {
		t.Fatalf("hashless object crossed boundary: %#v %v dialed=%t", result, err, dialed.Load())
	}
}

func TestResponseBoundAndAllTimeoutsAreEnforced(t *testing.T) {
	t.Parallel()
	payload := []byte("timeout content")

	t.Run("bounded response", func(t *testing.T) {
		config := testConfig()
		sessions := make(chan serverResult, 1)
		dial := func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer closeServer(server)
				result := readINSTREAM(server)
				if result.err == nil {
					_, result.err = server.Write(bytes.Repeat([]byte{'x'}, config.MaxResponseBytes+1))
				}
				sessions <- result
			}()
			return client, nil
		}
		scanner, _ := newWithDialer(config, &staticSource{content: payload}, dial)
		result, err := scanner.Scan(context.Background(), testScanObject(payload))
		if !errors.Is(err, ErrProtocol) || result.ResultCode != "protocol_error" {
			t.Fatalf("oversized response accepted: %#v %v", result, err)
		}
		_ = waitSession(t, sessions)
	})

	t.Run("connect timeout", func(t *testing.T) {
		config := testConfig()
		config.ConnectTimeout = 20 * time.Millisecond
		scanner, _ := newWithDialer(config, &staticSource{content: payload}, func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		result, err := scanner.Scan(context.Background(), testScanObject(payload))
		if !errors.Is(err, ErrTimeout) || result.ResultCode != "scan_timeout" {
			t.Fatalf("connect timeout not enforced: %#v %v", result, err)
		}
	})

	t.Run("write timeout", func(t *testing.T) {
		config := testConfig()
		config.WriteTimeout = 20 * time.Millisecond
		dial := func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer closeServer(server)
				time.Sleep(200 * time.Millisecond)
			}()
			return client, nil
		}
		scanner, _ := newWithDialer(config, &staticSource{content: payload}, dial)
		result, err := scanner.Scan(context.Background(), testScanObject(payload))
		if !errors.Is(err, ErrTimeout) || result.ResultCode != "scan_timeout" {
			t.Fatalf("write timeout not enforced: %#v %v", result, err)
		}
	})

	t.Run("read timeout", func(t *testing.T) {
		config := testConfig()
		config.ReadTimeout = 20 * time.Millisecond
		sessions := make(chan serverResult, 1)
		scanner, _ := newWithDialer(config, &staticSource{content: payload}, protocolDialer("", sessions))
		result, err := scanner.Scan(context.Background(), testScanObject(payload))
		if !errors.Is(err, ErrTimeout) || result.ResultCode != "scan_timeout" {
			t.Fatalf("read timeout not enforced: %#v %v", result, err)
		}
		_ = waitSession(t, sessions)
	})

	t.Run("overall timeout", func(t *testing.T) {
		config := testConfig()
		config.ConnectTimeout = 20 * time.Millisecond
		config.ReadTimeout = 40 * time.Millisecond
		config.WriteTimeout = 40 * time.Millisecond
		config.OverallTimeout = 40 * time.Millisecond
		sessions := make(chan serverResult, 1)
		scanner, _ := newWithDialer(config, &staticSource{content: payload}, protocolDialer("", sessions))
		result, err := scanner.Scan(context.Background(), testScanObject(payload))
		if !errors.Is(err, ErrTimeout) || result.ResultCode != "scan_timeout" {
			t.Fatalf("overall timeout not enforced: %#v %v", result, err)
		}
		_ = waitSession(t, sessions)
	})

	t.Run("parent deadline", func(t *testing.T) {
		config := testConfig()
		config.ReadTimeout = 500 * time.Millisecond
		sessions := make(chan serverResult, 1)
		scanner, _ := newWithDialer(config, &staticSource{content: payload}, protocolDialer("", sessions))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		result, err := scanner.Scan(ctx, testScanObject(payload))
		if !errors.Is(err, context.DeadlineExceeded) || result.ResultCode != "scan_timeout" {
			t.Fatalf("parent deadline misclassified: %#v %v", result, err)
		}
		_ = waitSession(t, sessions)
	})
}

func TestCancellationAndSourceFailuresRemainFailClosed(t *testing.T) {
	t.Parallel()
	payload := []byte("cancel content")
	failedSource := &staticSource{err: errors.New("synthetic secret-bearing source error")}
	scanner, _ := newWithDialer(testConfig(), failedSource, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("must not dial")
	})
	result, err := scanner.Scan(context.Background(), testScanObject(payload))
	if !errors.Is(err, ErrSourceUnavailable) || result.ResultCode != "source_unavailable" ||
		strings.Contains(err.Error(), "secret-bearing") {
		t.Fatalf("source failure leaked or opened: %#v %v", result, err)
	}

	sessions := make(chan serverResult, 1)
	scanner, _ = newWithDialer(testConfig(), &staticSource{content: payload}, protocolDialer("", sessions))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var canceledResult objectstore.ScanResult
	var canceledError error
	go func() {
		canceledResult, canceledError = scanner.Scan(ctx, testScanObject(payload))
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("canceled scan did not stop")
	}
	if !errors.Is(canceledError, context.Canceled) || canceledResult.ResultCode != "canceled" {
		t.Fatalf("cancellation not preserved: %#v %v", canceledResult, canceledError)
	}
	_ = waitSession(t, sessions)
}

func TestScannerIsRaceSafeAcrossConcurrentScans(t *testing.T) {
	payload := []byte("concurrent content")
	source := &staticSource{content: payload}
	sessions := make(chan serverResult, 64)
	scanner, err := newWithDialer(testConfig(), source, protocolDialer("stream: OK", sessions))
	if err != nil {
		t.Fatal(err)
	}
	const callers = 48
	start := make(chan struct{})
	errorsChannel := make(chan error, callers)
	var group sync.WaitGroup
	for range callers {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			result, scanErr := scanner.Scan(context.Background(), testScanObject(payload))
			if scanErr == nil && result.Status != "clean" {
				scanErr = errors.New("unexpected scan result")
			}
			errorsChannel <- scanErr
		}()
	}
	close(start)
	group.Wait()
	close(errorsChannel)
	for err := range errorsChannel {
		if err != nil {
			t.Errorf("concurrent scan failed: %v", err)
		}
	}
	for range callers {
		if session := waitSession(t, sessions); session.err != nil {
			t.Errorf("concurrent server failed: %v", session.err)
		}
	}
	if source.opens.Load() != callers || source.closes.Load() != callers {
		t.Fatalf("source lifecycle lost under concurrency: %d/%d", source.opens.Load(), source.closes.Load())
	}
}

func protocolDialer(response string, sessions chan<- serverResult) dialContext {
	return func(_ context.Context, network, address string) (net.Conn, error) {
		if network != NetworkTCP || address != "clamav.local:3310" {
			return nil, ErrEndpointDenied
		}
		client, server := net.Pipe()
		go serveINSTREAM(server, response, sessions)
		return client, nil
	}
}

func serveINSTREAM(connection net.Conn, response string, sessions chan<- serverResult) {
	defer closeServer(connection)
	result := readINSTREAM(connection)
	if result.err == nil {
		if response == "" {
			var probe [1]byte
			_, _ = connection.Read(probe[:])
		} else {
			_, result.err = connection.Write(append([]byte(response), 0))
		}
	}
	sessions <- result
}

func readINSTREAM(connection net.Conn) serverResult {
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	command := make([]byte, len("zINSTREAM\x00"))
	if _, err := io.ReadFull(connection, command); err != nil {
		return serverResult{err: err}
	}
	if string(command) != "zINSTREAM\x00" {
		return serverResult{err: errors.New("invalid command")}
	}
	var result serverResult
	for {
		var header [4]byte
		if _, err := io.ReadFull(connection, header[:]); err != nil {
			result.err = err
			return result
		}
		length := binary.BigEndian.Uint32(header[:])
		if length == 0 {
			return result
		}
		if length > maximumChunkBytes {
			result.err = errors.New("oversized chunk")
			return result
		}
		if length > result.maxChunk {
			result.maxChunk = length
		}
		chunk := make([]byte, int(length))
		if _, err := io.ReadFull(connection, chunk); err != nil {
			result.err = err
			return result
		}
		result.payload = append(result.payload, chunk...)
	}
}

func waitSession(t *testing.T, sessions <-chan serverResult) serverResult {
	t.Helper()
	select {
	case result := <-sessions:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("ClamAV test session did not stop")
		return serverResult{}
	}
}

func testConfig() Config {
	return Config{
		Network: NetworkTCP, Address: "clamav.local:3310",
		AllowedAddresses: []string{"clamav.local:3310"},
		AllowPlaintext:   true,
		ConnectTimeout:   500 * time.Millisecond,
		ReadTimeout:      500 * time.Millisecond, WriteTimeout: 500 * time.Millisecond,
		OverallTimeout: 2 * time.Second,
		MaxObjectBytes: 1024, ChunkBytes: 5, MaxResponseBytes: 64,
		EngineVersion: "1.5.4", SignatureVersion: "daily-27800",
	}
}

func testScanObject(payload []byte) objectstore.Object {
	key, _ := objectstore.BuildKey(testTenant, "documents", testObject)
	return objectstore.Object{
		ID: testObject, TenantID: testTenant, Bucket: "tenant-documents", Key: key,
		State: "quarantined", ScanStatus: "pending", SizeBytes: int64(len(payload)),
		ContentHash: sha256.Sum256(payload),
	}
}

func testTLSMaterial(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	_, authorityKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	authorityTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic ClamAV Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authorityTemplate, authorityTemplate, authorityKey.Public(), authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := x509.ParseCertificate(authorityDER)
	if err != nil {
		t.Fatal(err)
	}
	_, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dnsName},
		DNSNames: []string{dnsName}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, authority, serverKey.Public(), authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	return tls.Certificate{
		Certificate: [][]byte{serverDER, authorityDER},
		PrivateKey:  serverKey,
	}, roots
}

func closeServer(connection net.Conn) {
	_ = connection.Close()
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
