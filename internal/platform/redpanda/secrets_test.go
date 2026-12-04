package redpanda

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectorySecretProviderIsRootedBoundedAndRedacted(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, string(SASLUsernameRef)), []byte("relay-principal\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	provider, err := NewDirectorySecretProvider(directory)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := provider.Read(context.Background(), SASLUsernameRef)
	if err != nil || string(secret.Bytes()) != "relay-principal\n" {
		t.Fatalf("read secret = %q, %v", secret.Bytes(), err)
	}
	if strings.Contains(secret.String(), "relay-principal") || strings.Contains(secret.GoString(), "relay-principal") {
		t.Fatal("secret formatting exposed bytes")
	}
	for _, reference := range []SecretRef{"../outside", "/etc/passwd", "nested/value", "..data"} {
		if _, err := provider.Read(context.Background(), reference); !errors.Is(err, ErrSecret) {
			t.Errorf("reference %q error = %v", reference, err)
		}
	}
	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
	if err := provider.Close(); err != nil {
		t.Fatalf("second close = %v", err)
	}
	if _, err := provider.Read(context.Background(), SASLUsernameRef); !errors.Is(err, ErrSecret) {
		t.Fatalf("read after close = %v", err)
	}
}

func TestDirectorySecretProviderAllowsOnlySafeRegularFiles(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	provider, err := NewDirectorySecretProvider(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()

	if err := os.WriteFile(filepath.Join(directory, "world-writable"), []byte("secret"), 0o622); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(directory, "world-writable"), 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Read(context.Background(), "world-writable"); !errors.Is(err, ErrSecret) {
		t.Fatalf("world-writable secret error = %v", err)
	}
	if err := os.Mkdir(filepath.Join(directory, "directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Read(context.Background(), "directory"); !errors.Is(err, ErrSecret) {
		t.Fatalf("directory secret error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "empty"), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Read(context.Background(), "empty"); !errors.Is(err, ErrSecret) {
		t.Fatalf("empty secret error = %v", err)
	}
}

func TestDirectorySecretProviderSupportsProjectedRelativeSymlink(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	if err := os.Mkdir(filepath.Join(directory, "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "..data", "username"), []byte("principal"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/username", filepath.Join(directory, string(SASLUsernameRef))); err != nil {
		t.Fatal(err)
	}
	provider, err := NewDirectorySecretProvider(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	secret, err := provider.Read(context.Background(), SASLUsernameRef)
	if err != nil || string(secret.Bytes()) != "principal" {
		t.Fatalf("projected secret = %q, %v", secret.Bytes(), err)
	}
}

func TestDirectorySecretProviderHonorsCanceledContext(t *testing.T) {
	t.Parallel()
	provider, err := NewDirectorySecretProvider(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := provider.Read(ctx, SASLUsernameRef); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read = %v", err)
	}
}
