package smpp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServerProductionTLSRealTCPBind(t *testing.T) {
	certificateFile, keyFile, roots := writeTestCertificate(t)
	config := testServerConfig()
	config.Environment = "production-primary"
	config.AllowPlaintext = false
	config.TLSCertFile = certificateFile
	config.TLSKeyFile = keyFile

	server, err := NewServerWithInboundResolver(config, newFakeRepository(), &fakeSubmitter{}, tlsInboundResolver{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for server.Address() == "" {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("TLS listener did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}

	dialer := &net.Dialer{Timeout: time.Second}
	connection, err := tls.DialWithDialer(dialer, "tcp", server.Address(), &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: "127.0.0.1",
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if state := connection.ConnectionState(); !state.HandshakeComplete || state.Version < tls.VersionTLS12 {
		t.Fatalf("TLS state=%+v", state)
	}
	writeTestPDU(t, connection, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if response := readTestPDU(t, connection); response.CommandID != CommandBindTransmitterResp || response.CommandStatus != StatusOK {
		t.Fatalf("TLS bind response=%+v", response)
	}
	_ = connection.Close()
	cancel()
	select {
	case runErr := <-done:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Fatalf("TLS server shutdown: %v", runErr)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("TLS server did not drain")
	}
}

type tlsInboundResolver struct{}

func (tlsInboundResolver) ResolveInbound(context.Context, Principal, Delivery) (InboundPayload, error) {
	return InboundPayload{}, ErrInboundPayloadUnavailable
}

func writeTestCertificate(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SMPP integration test"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificateFile := filepath.Join(directory, "server.crt")
	keyFile := filepath.Join(directory, "server.key")
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	if err := os.WriteFile(certificateFile, certificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certificatePEM) {
		t.Fatal("test certificate was not accepted as a root")
	}
	return certificateFile, keyFile, roots
}
