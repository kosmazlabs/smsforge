package webhook

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirectorySecretResolverFreshBoundedProjectionAndRotation(t *testing.T) {
	directory := t.TempDir()
	reference := "vault://webhooks/tenant-a/endpoint-one"
	name, err := ProjectedSecretFileName(reference)
	if err != nil || strings.Contains(name, "tenant-a") || strings.Contains(name, "endpoint") {
		t.Fatalf("name=%q err=%v", name, err)
	}
	now := time.Date(2026, 8, 24, 14, 0, 0, 0, time.UTC)
	writeProjectedSecret(t, filepath.Join(directory, name), "v1", []byte(strings.Repeat("a", 32)), now)
	resolver, err := NewDirectorySecretResolver(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	first, err := resolver.Resolve(context.Background(), reference, now)
	if err != nil || first.Version != "v1" || string(first.Key) != strings.Repeat("a", 32) {
		t.Fatalf("first=%#v err=%v", first, err)
	}
	writeProjectedSecret(t, filepath.Join(directory, name), "v2", []byte(strings.Repeat("b", 32)), now)
	second, err := resolver.Resolve(context.Background(), reference, now)
	if err != nil || second.Version != "v2" || string(second.Key) != strings.Repeat("b", 32) ||
		string(first.Key) != strings.Repeat("a", 32) {
		t.Fatalf("rotation first=%#v second=%#v err=%v", first, second, err)
	}
	zeroBytes(first.Key)
	zeroBytes(second.Key)
}

func TestDirectorySecretResolverRejectsUnsafeExpiredAndCanceledWithoutLeak(t *testing.T) {
	directory := t.TempDir()
	reference := "vault://webhooks/sentinel-reference"
	name, _ := ProjectedSecretFileName(reference)
	now := time.Date(2026, 8, 24, 15, 0, 0, 0, time.UTC)
	path := filepath.Join(directory, name)
	writeProjectedSecret(t, path, "v1", []byte(strings.Repeat("s", 32)), now.Add(-3*time.Hour))
	resolver, err := NewDirectorySecretResolver(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	if _, err := resolver.Resolve(context.Background(), reference, now); !errors.Is(err, ErrSecretUnavailable) ||
		strings.Contains(err.Error(), reference) || strings.Contains(err.Error(), directory) ||
		strings.Contains(err.Error(), "ssss") {
		t.Fatalf("expired err=%v", err)
	}
	if _, err := resolver.Resolve(context.Background(), "vault://../escape", now); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("unsafe ref err=%v", err)
	}
	writeProjectedSecret(t, path, "v1", []byte(strings.Repeat("s", 32)), now)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(context.Background(), reference, now); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("writable secret err=%v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := resolver.Resolve(canceled, reference, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled err=%v", err)
	}
}

func TestDirectorySecretResolverCloseIsIdempotentAndFailClosed(t *testing.T) {
	resolver, err := NewDirectorySecretResolver(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := resolver.Close(); err != nil {
		t.Fatal(err)
	}
	if err := resolver.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(
		context.Background(), "vault://webhooks/tenant/endpoint", time.Now().UTC(),
	); !errors.Is(err, ErrSecretUnavailable) {
		t.Fatalf("closed err=%v", err)
	}
}

func writeProjectedSecret(t *testing.T, path, version string, key []byte, activeAt time.Time) {
	t.Helper()
	contents := version + "\n" +
		activeAt.Add(-time.Hour).Format(time.RFC3339Nano) + "\n" +
		activeAt.Add(time.Hour).Format(time.RFC3339Nano) + "\n" +
		base64.StdEncoding.EncodeToString(key) + "\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}
