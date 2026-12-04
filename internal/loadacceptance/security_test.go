package loadacceptance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCredentialMustBeOwnedRegularMode0600File(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "bearer")
	secret := strings.Repeat("token-safe_", 12)
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	credential, err := ReadCredential(path)
	if err != nil || string(credential) != secret {
		t.Fatalf("read credential: len=%d err=%v", len(credential), err)
	}
	ZeroCredential(credential)
	for _, value := range credential {
		if value != 0 {
			t.Fatal("credential was not zeroed")
		}
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCredential(path); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("group-readable credential returned %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "bearer-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCredential(link); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("symlink credential returned %v", err)
	}
}

func TestEndpointPolicyDefaultsToLoopbackAndRequiresExactRemoteHTTPSGate(t *testing.T) {
	ctx := context.Background()
	local, err := ValidateEndpoint(ctx, "http://127.0.0.1:8080/v1/messages", "")
	if err != nil || !local.Loopback {
		t.Fatalf("loopback endpoint: %#v err=%v", local, err)
	}
	denied := []struct {
		endpoint, authorization string
	}{
		{"http://example.com/v1/messages", RemoteAuthorization},
		{"https://example.com/v1/messages", ""},
		{"https://example.com/v1/messages", "almost"},
		{"https://example.com/v1/messages?token=forbidden", RemoteAuthorization},
		{"https://user@example.com/v1/messages", RemoteAuthorization},
		{"https://example.com/v1/messages/", RemoteAuthorization},
	}
	for _, test := range denied {
		if _, err := ValidateEndpoint(ctx, test.endpoint, test.authorization); !errors.Is(err, ErrUnsafeEndpoint) {
			t.Fatalf("unsafe endpoint %q returned %v", test.endpoint, err)
		}
	}
	remote, err := ValidateEndpoint(ctx, "https://example.com/v1/messages", RemoteAuthorization)
	if err != nil || remote.Loopback || remote.URL.Scheme != "https" {
		t.Fatalf("authorized remote endpoint: %#v err=%v", remote, err)
	}
}
