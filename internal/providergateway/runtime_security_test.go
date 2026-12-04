package providergateway

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"net/http/httptest"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestLoadProviderRootCAsAcceptsOnlyBoundedCertificateProjection(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	certificate, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "provider-roots.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	roots, err := loadProviderRootCAs(mapLookup(map[string]string{providerRootCAFileEnvironment: path}))
	if err != nil || roots == nil {
		t.Fatalf("roots=%v err=%v", roots, err)
	}
	if _, err := certificate.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		t.Fatalf("projected certificate absent: %v", err)
	}

	if err := os.Chmod(path, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProviderRootCAs(mapLookup(map[string]string{providerRootCAFileEnvironment: path})); !errors.Is(err, ErrProviderRootCAs) {
		t.Fatalf("writable projection error=%v", err)
	}
	if _, err := loadProviderRootCAs(mapLookup(map[string]string{providerRootCAFileEnvironment: "relative.pem"})); !errors.Is(err, ErrProviderRootCAs) {
		t.Fatalf("relative projection error=%v", err)
	}
	bad := filepath.Join(directory, "not-a-certificate.pem")
	if err := os.WriteFile(bad, []byte("PRIVATE KEY MUST NOT PARSE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProviderRootCAs(mapLookup(map[string]string{providerRootCAFileEnvironment: bad})); !errors.Is(err, ErrProviderRootCAs) {
		t.Fatalf("malformed projection error=%v", err)
	}
}

func TestDefaultFencingAuthorityRequiresExactHTTPSAllowlistAndPublicHost(t *testing.T) {
	roots, err := loadProviderRootCAs(mapLookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	base := config.Config{
		DeploymentEpochSource: "https://epoch.control.example/v1/deployments/current",
		EgressAllowedHosts:    []string{"epoch.control.example"},
	}
	authority, closeTransport, err := newDefaultFencingAuthority(base, roots)
	if err != nil || authority == nil || closeTransport == nil {
		t.Fatalf("authority=%v close-present=%t err=%v", authority, closeTransport != nil, err)
	}
	closeTransport()
	closeTransport()

	for _, endpoint := range []string{
		"http://epoch.control.example/v1/deployments/current",
		"https://localhost/v1/deployments/current",
		"https://127.0.0.1/v1/deployments/current",
		"https://epoch.control.example/",
		"https://epoch.control.example/v1/deployments/current?tenant=attacker",
		"https://user@epoch.control.example/v1/deployments/current",
		"https://epoch.control.example:8443/v1/deployments/current",
		"https://not-allowed.example/v1/deployments/current",
	} {
		candidate := base
		candidate.DeploymentEpochSource = endpoint
		if _, closeFn, err := newDefaultFencingAuthority(candidate, roots); !errors.Is(err, ErrDefaultFencingAuthority) {
			if closeFn != nil {
				closeFn()
			}
			t.Fatalf("unsafe endpoint %q error=%v", endpoint, err)
		}
	}
}
