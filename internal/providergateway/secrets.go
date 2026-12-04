package providergateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
)

const maximumCredentialBytes = 4096

var (
	ErrCredentialBackendUnavailable  = errors.New("provider gateway: credential backend unavailable")
	ErrProviderCredentialUnavailable = errors.New("provider gateway: provider credential unavailable")
)

// CredentialField is a closed logical key inside the configured Vault/KMS
// object. It can never be supplied by an event or interpreted as a path.
type CredentialField string

const (
	CredentialAPIKey          CredentialField = "api-key"
	CredentialSMPPSystemID    CredentialField = "smpp-system-id"
	CredentialSMPPPassword    CredentialField = "smpp-password"
	CredentialTelnyxPublicKey CredentialField = "telnyx-public-key"
	CredentialPayloadAEADKey  CredentialField = "payload-aead-key"
)

// CredentialBackend resolves one field from one approved Vault/KMS reference.
// Implementations must return fresh bytes, must not cache plaintext, and must
// not include reference/value/backend details in returned errors.
type CredentialBackend interface {
	ReadCredential(context.Context, string, CredentialField) ([]byte, error)
}

// DirectoryCredentialBackend reads Vault-Agent/projected-secret files through
// an os.Root boundary. It is a local projection backend, not a path-based
// interpretation of the Vault reference.
type DirectoryCredentialBackend struct {
	mu                sync.RWMutex
	root              *os.Root
	expectedReference string
	closed            bool
}

func NewDirectoryCredentialBackend(directory, expectedReference string) (*DirectoryCredentialBackend, error) {
	if directory == "" || !strings.HasPrefix(directory, "/") || strings.ContainsAny(directory, "\x00\r\n") ||
		!approvedSecretReference(expectedReference) {
		return nil, ErrCredentialBackendUnavailable
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrCredentialBackendUnavailable
	}
	return &DirectoryCredentialBackend{root: root, expectedReference: expectedReference}, nil
}

func (backend *DirectoryCredentialBackend) ReadCredential(
	ctx context.Context,
	reference string,
	field CredentialField,
) ([]byte, error) {
	if backend == nil || ctx == nil || reference == "" || !validCredentialField(field) {
		return nil, ErrProviderCredentialUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	backend.mu.RLock()
	defer backend.mu.RUnlock()
	if backend.closed || backend.root == nil || reference != backend.expectedReference {
		return nil, ErrProviderCredentialUnavailable
	}
	file, err := backend.root.Open(string(field))
	if err != nil {
		return nil, ErrProviderCredentialUnavailable
	}
	defer file.Close()
	information, err := file.Stat()
	if err != nil || !information.Mode().IsRegular() || information.Size() < 1 ||
		information.Size() > maximumCredentialBytes || information.Mode().Perm()&0o022 != 0 {
		return nil, ErrProviderCredentialUnavailable
	}
	secret, err := io.ReadAll(io.LimitReader(file, maximumCredentialBytes+1))
	if err != nil || len(secret) < 1 || len(secret) > maximumCredentialBytes {
		zero(secret)
		return nil, ErrProviderCredentialUnavailable
	}
	if err := ctx.Err(); err != nil {
		zero(secret)
		return nil, err
	}
	return secret, nil
}

func (backend *DirectoryCredentialBackend) Close() error {
	if backend == nil {
		return nil
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.closed {
		return nil
	}
	backend.closed = true
	if backend.root == nil {
		return nil
	}
	err := backend.root.Close()
	backend.root = nil
	if err != nil {
		return ErrCredentialBackendUnavailable
	}
	return nil
}

type adapterSecretProvider struct {
	reference string
	backend   CredentialBackend
}

func newAdapterSecretProvider(reference string, backend CredentialBackend) (*adapterSecretProvider, error) {
	if !approvedSecretReference(reference) || backend == nil {
		return nil, ErrCredentialBackendUnavailable
	}
	return &adapterSecretProvider{reference: reference, backend: backend}, nil
}

// ReadSecret satisfies both REST and SMPP adapter secret-provider contracts.
// The adapter sees only a closed logical alias, while the backend receives the
// configured Vault/KMS reference plus the corresponding field.
func (provider *adapterSecretProvider) ReadSecret(ctx context.Context, alias string) ([]byte, error) {
	if provider == nil || provider.backend == nil || ctx == nil {
		return nil, ErrProviderCredentialUnavailable
	}
	field, ok := credentialAlias(alias)
	if !ok {
		return nil, ErrProviderCredentialUnavailable
	}
	secret, err := provider.backend.ReadCredential(ctx, provider.reference, field)
	if err != nil {
		zero(secret)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, ErrProviderCredentialUnavailable
	}
	if !validCredential(field, secret) {
		zero(secret)
		return nil, ErrProviderCredentialUnavailable
	}
	owned := append([]byte(nil), secret...)
	zero(secret)
	return owned, nil
}

func preflightCredentials(ctx context.Context, secrets *adapterSecretProvider, aliases ...string) error {
	if ctx == nil || secrets == nil || len(aliases) == 0 {
		return ErrProviderCredentialUnavailable
	}
	for _, alias := range aliases {
		secret, err := secrets.ReadSecret(ctx, alias)
		if err != nil {
			zero(secret)
			return ErrProviderCredentialUnavailable
		}
		zero(secret)
	}
	return nil
}

func credentialAlias(alias string) (CredentialField, bool) {
	switch alias {
	case string(CredentialAPIKey):
		return CredentialAPIKey, true
	case string(CredentialSMPPSystemID):
		return CredentialSMPPSystemID, true
	case string(CredentialSMPPPassword):
		return CredentialSMPPPassword, true
	case string(CredentialTelnyxPublicKey):
		return CredentialTelnyxPublicKey, true
	case string(CredentialPayloadAEADKey):
		return CredentialPayloadAEADKey, true
	default:
		return "", false
	}
}

func validCredentialField(field CredentialField) bool {
	_, ok := credentialAlias(string(field))
	return ok
}

func validCredential(field CredentialField, secret []byte) bool {
	minimum, maximum := 1, maximumCredentialBytes
	switch field {
	case CredentialAPIKey:
		minimum = 16
	case CredentialSMPPSystemID:
		maximum = 15
	case CredentialSMPPPassword:
		maximum = 8
	case CredentialTelnyxPublicKey:
		decoded, err := base64.StdEncoding.Strict().DecodeString(string(secret))
		valid := err == nil && len(decoded) == ed25519.PublicKeySize
		zero(decoded)
		if !valid {
			return false
		}
	case CredentialPayloadAEADKey:
		decoded, err := base64.StdEncoding.Strict().DecodeString(string(secret))
		valid := err == nil && len(decoded) == 32
		zero(decoded)
		if !valid {
			return false
		}
	default:
		return false
	}
	if len(secret) < minimum || len(secret) > maximum {
		return false
	}
	for _, character := range secret {
		if character == 0 || character == '\r' || character == '\n' {
			return false
		}
	}
	return true
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ CredentialBackend = (*DirectoryCredentialBackend)(nil)
