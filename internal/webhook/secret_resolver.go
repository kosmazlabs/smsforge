package webhook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const maximumProjectedSecretBytes = 8 * 1024

var ErrSecretUnavailable = errors.New("webhook secret unavailable")

// DirectorySecretResolver reads Vault-Agent/projected signing material without
// interpreting the Vault/KMS reference as a path. The filename is the SHA-256
// of the exact reference and every Resolve performs a fresh bounded read.
type DirectorySecretResolver struct {
	mu     sync.RWMutex
	root   *os.Root
	closed bool
}

func NewDirectorySecretResolver(directory string) (*DirectorySecretResolver, error) {
	if directory == "" || !strings.HasPrefix(directory, "/") ||
		strings.ContainsAny(directory, "\x00\r\n") {
		return nil, ErrSecretUnavailable
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrSecretUnavailable
	}
	return &DirectorySecretResolver{root: root}, nil
}

// ProjectedSecretFileName is safe to expose to deployment tooling. It reveals
// neither the reference nor signing material.
func ProjectedSecretFileName(reference string) (string, error) {
	if !validProjectedSecretReference(reference) {
		return "", ErrSecretUnavailable
	}
	digest := sha256.Sum256([]byte(reference))
	return hex.EncodeToString(digest[:]) + ".secret", nil
}

// File format is exactly four LF-separated lines: version, not-before RFC3339,
// not-after RFC3339, and standard-base64 key bytes. A final LF is optional.
func (resolver *DirectorySecretResolver) Resolve(
	ctx context.Context,
	reference string,
	at time.Time,
) (Secret, error) {
	if resolver == nil || ctx == nil || at.IsZero() {
		return Secret{}, ErrSecretUnavailable
	}
	if err := ctx.Err(); err != nil {
		return Secret{}, err
	}
	name, err := ProjectedSecretFileName(reference)
	if err != nil {
		return Secret{}, ErrSecretUnavailable
	}
	resolver.mu.RLock()
	defer resolver.mu.RUnlock()
	if resolver.closed || resolver.root == nil {
		return Secret{}, ErrSecretUnavailable
	}
	file, err := resolver.root.Open(name)
	if err != nil {
		return Secret{}, ErrSecretUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 ||
		info.Size() > maximumProjectedSecretBytes || info.Mode().Perm()&0o022 != 0 {
		return Secret{}, ErrSecretUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximumProjectedSecretBytes+1))
	if err != nil || len(raw) < 1 || len(raw) > maximumProjectedSecretBytes {
		zeroBytes(raw)
		return Secret{}, ErrSecretUnavailable
	}
	defer zeroBytes(raw)
	if bytes.ContainsRune(raw, '\r') {
		return Secret{}, ErrSecretUnavailable
	}
	raw = bytes.TrimSuffix(raw, []byte{'\n'})
	fields := bytes.Split(raw, []byte{'\n'})
	if len(fields) != 4 || !validSecretVersion(fields[0]) {
		return Secret{}, ErrSecretUnavailable
	}
	notBefore, beforeErr := time.Parse(time.RFC3339Nano, string(fields[1]))
	notAfter, afterErr := time.Parse(time.RFC3339Nano, string(fields[2]))
	if beforeErr != nil || afterErr != nil || !notAfter.After(notBefore) ||
		at.UTC().Before(notBefore.UTC()) || !at.UTC().Before(notAfter.UTC()) {
		return Secret{}, ErrSecretUnavailable
	}
	key := make([]byte, base64.StdEncoding.DecodedLen(len(fields[3])))
	count, decodeErr := base64.StdEncoding.Decode(key, fields[3])
	if decodeErr != nil {
		zeroBytes(key)
		return Secret{}, ErrSecretUnavailable
	}
	key = key[:count]
	if len(key) < 32 || len(key) > 4096 {
		zeroBytes(key)
		return Secret{}, ErrSecretUnavailable
	}
	return Secret{
		Version: string(fields[0]), Key: key,
		NotBefore: notBefore.UTC(), NotAfter: notAfter.UTC(),
	}, nil
}

func (resolver *DirectorySecretResolver) Close() error {
	if resolver == nil {
		return nil
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if resolver.closed {
		return nil
	}
	resolver.closed = true
	if resolver.root == nil {
		return nil
	}
	err := resolver.root.Close()
	resolver.root = nil
	if err != nil {
		return ErrSecretUnavailable
	}
	return nil
}

func validProjectedSecretReference(reference string) bool {
	if len(reference) < 12 || len(reference) > 512 ||
		strings.TrimSpace(reference) != reference ||
		strings.ContainsAny(reference, "\x00\r\n\t *?") {
		return false
	}
	parsed, err := url.Parse(reference)
	if err != nil || (parsed.Scheme != "vault" && parsed.Scheme != "kms" &&
		parsed.Scheme != "secret") || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || strings.Contains(parsed.Host, "..") || strings.Contains(parsed.Path, "..") {
		return false
	}
	return parsed.Host != "" || (parsed.Path != "" && parsed.Path != "/")
}

func validSecretVersion(value []byte) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == '-') {
			return false
		}
	}
	return true
}

var _ SecretResolver = (*DirectorySecretResolver)(nil)
