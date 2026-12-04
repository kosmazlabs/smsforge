package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
)

var ErrKeyMaterialUnavailable = errors.New("auth runtime: external key material unavailable")

// LocalKeyMaterial is permitted only for local/CI composition. Production
// receives versioned material from an injected Vault/KMS adapter instead.
type LocalKeyMaterial struct{ key [sha256.Size]byte }

func NewLocalKeyMaterial(secret string, production bool) (*LocalKeyMaterial, error) {
	if production || len(secret) < 16 {
		return nil, ErrKeyMaterialUnavailable
	}
	return &LocalKeyMaterial{key: sha256.Sum256([]byte("sms/auth/api-key/v1\x00" + secret))}, nil
}

func (material *LocalKeyMaterial) CurrentHMACKey(context.Context) (int, []byte, error) {
	if material == nil || material.key == ([sha256.Size]byte{}) {
		return 0, nil, ErrKeyMaterialUnavailable
	}
	return 1, append([]byte(nil), material.key[:]...), nil
}

func (material *LocalKeyMaterial) HMACKey(_ context.Context, version int) ([]byte, error) {
	if material == nil || version != 1 || material.key == ([sha256.Size]byte{}) {
		return nil, ErrKeyMaterialUnavailable
	}
	return append([]byte(nil), material.key[:]...), nil
}

type UnavailableKeyMaterial struct{}

func (UnavailableKeyMaterial) CurrentHMACKey(context.Context) (int, []byte, error) {
	return 0, nil, ErrKeyMaterialUnavailable
}

func (UnavailableKeyMaterial) HMACKey(context.Context, int) ([]byte, error) {
	return nil, ErrKeyMaterialUnavailable
}
