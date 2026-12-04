package redpanda

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

const maxSecretBytes = 256 * 1024

// SecretRef is a logical file name inside a pre-provisioned secret directory.
// It is deliberately not a URI and cannot select an arbitrary filesystem path.
type SecretRef string

// Secret prevents accidental formatting of credential bytes. Bytes returns a
// defensive copy; callers should erase it as soon as the downstream library
// has parsed the value.
type Secret struct{ value []byte }

func (Secret) String() string   { return "[redacted]" }
func (Secret) GoString() string { return "[redacted]" }

func (secret Secret) Bytes() []byte { return append([]byte(nil), secret.value...) }

type SecretProvider interface {
	Read(context.Context, SecretRef) (Secret, error)
}

// DirectorySecretProvider uses os.Root so relative symlinks used by projected
// Kubernetes Secrets are supported, while traversal and symlink escape from
// the configured root are rejected by the standard library.
type DirectorySecretProvider struct {
	mu     sync.RWMutex
	root   *os.Root
	closed bool
}

func NewDirectorySecretProvider(directory string) (*DirectorySecretProvider, error) {
	if directory == "" || !strings.HasPrefix(directory, "/") || strings.ContainsAny(directory, "\x00\r\n") {
		return nil, ErrSecret
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrSecret
	}
	return &DirectorySecretProvider{root: root}, nil
}

func (provider *DirectorySecretProvider) Read(ctx context.Context, reference SecretRef) (Secret, error) {
	if provider == nil || ctx == nil || !validSecretRef(reference) {
		return Secret{}, ErrSecret
	}
	if err := ctx.Err(); err != nil {
		return Secret{}, err
	}
	provider.mu.RLock()
	defer provider.mu.RUnlock()
	if provider.closed || provider.root == nil {
		return Secret{}, ErrSecret
	}
	file, err := provider.root.Open(string(reference))
	if err != nil {
		return Secret{}, ErrSecret
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxSecretBytes ||
		info.Mode().Perm()&0o022 != 0 {
		return Secret{}, ErrSecret
	}
	value, err := io.ReadAll(io.LimitReader(file, maxSecretBytes+1))
	if err != nil || len(value) < 1 || len(value) > maxSecretBytes {
		zero(value)
		return Secret{}, ErrSecret
	}
	if err := ctx.Err(); err != nil {
		zero(value)
		return Secret{}, err
	}
	return Secret{value: value}, nil
}

func (provider *DirectorySecretProvider) Close() error {
	if provider == nil {
		return nil
	}
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.closed {
		return nil
	}
	provider.closed = true
	if provider.root == nil {
		return nil
	}
	err := provider.root.Close()
	provider.root = nil
	if err != nil {
		return ErrSecret
	}
	return nil
}

func validSecretRef(reference SecretRef) bool {
	value := string(reference)
	if len(value) < 1 || len(value) > 128 || value == "." || value == ".." ||
		strings.Contains(value, "..") || strings.ContainsAny(value, "/\\\x00\r\n") {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-') {
			return false
		}
	}
	return true
}

func readSecret(ctx context.Context, provider SecretProvider, reference SecretRef) ([]byte, error) {
	if provider == nil {
		return nil, ErrSecret
	}
	secret, err := provider.Read(ctx, reference)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, ErrSecret
	}
	value := secret.Bytes()
	zero(secret.value)
	if len(value) == 0 {
		return nil, ErrSecret
	}
	return value, nil
}

func credentialString(value []byte) (string, error) {
	trimmed := strings.TrimSpace(string(value))
	if len(trimmed) < 1 || len(trimmed) > 4096 || strings.ContainsAny(trimmed, "\x00\r\n") {
		return "", ErrSecret
	}
	return trimmed, nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

// RedactedError is useful to callers that need field context without ever
// attaching a secret value or provider error string.
func redactedSecretError(field string) error {
	return fmt.Errorf("%s: %w", field, ErrSecret)
}

var _ SecretProvider = (*DirectorySecretProvider)(nil)
