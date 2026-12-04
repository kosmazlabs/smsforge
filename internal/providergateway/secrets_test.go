package providergateway

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDirectoryCredentialBackendIsRootedBoundedAndRedacted(t *testing.T) {
	directory := t.TempDir()
	reference := "vault://secret/providers/operator-a"
	if err := os.WriteFile(filepath.Join(directory, string(CredentialAPIKey)), []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("must-not-be-read"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(directory, string(CredentialSMPPPassword))); err != nil {
		t.Fatal(err)
	}
	backend, err := NewDirectoryCredentialBackend(directory, reference)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := backend.ReadCredential(context.Background(), reference, CredentialAPIKey)
	if err != nil || string(secret) != "0123456789abcdef" {
		t.Fatalf("secret read failed: %v", err)
	}
	zero(secret)
	for _, test := range []struct {
		reference string
		field     CredentialField
	}{
		{"vault://secret/providers/other", CredentialAPIKey},
		{reference, CredentialField("../outside")},
		{reference, CredentialSMPPPassword},
	} {
		if _, err := backend.ReadCredential(context.Background(), test.reference, test.field); !errors.Is(err, ErrProviderCredentialUnavailable) {
			t.Fatalf("unsafe credential read: %v", err)
		} else if strings.Contains(err.Error(), reference) || strings.Contains(err.Error(), "outside") {
			t.Fatalf("credential detail leaked: %v", err)
		}
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadCredential(context.Background(), reference, CredentialAPIKey); !errors.Is(err, ErrProviderCredentialUnavailable) {
		t.Fatalf("closed backend read: %v", err)
	}
}

func TestAdapterSecretProviderCopiesZerosAndRedactsBackendFailures(t *testing.T) {
	backend := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialAPIKey: []byte("0123456789abcdef"),
	}}
	bridge, err := newAdapterSecretProvider("vault://secret/providers/operator-a", backend)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := bridge.ReadSecret(context.Background(), string(CredentialAPIKey))
	if err != nil || string(secret) != "0123456789abcdef" {
		t.Fatalf("secret=%q err=%v", secret, err)
	}
	backend.mu.Lock()
	for _, character := range backend.last {
		if character != 0 {
			backend.mu.Unlock()
			t.Fatal("backend-provided plaintext was not zeroed")
		}
	}
	backend.mu.Unlock()
	zero(secret)

	backend.err = errors.New("sentinel-super-secret-backend-detail")
	if _, err := bridge.ReadSecret(context.Background(), string(CredentialAPIKey)); !errors.Is(err, ErrProviderCredentialUnavailable) {
		t.Fatalf("backend error = %v", err)
	} else if strings.Contains(err.Error(), "sentinel") {
		t.Fatalf("backend error leaked: %v", err)
	}
}

type recordingCredentials struct {
	mu     sync.Mutex
	values map[CredentialField][]byte
	err    error
	last   []byte
}

func (backend *recordingCredentials) ReadCredential(_ context.Context, _ string, field CredentialField) ([]byte, error) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.err != nil {
		return nil, backend.err
	}
	backend.last = append([]byte(nil), backend.values[field]...)
	return backend.last, nil
}
