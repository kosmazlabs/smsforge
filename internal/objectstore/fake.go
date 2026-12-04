package objectstore

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"sync"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var ErrNotFound = errors.New("objectstore: object not found")

type FakeRepository struct {
	mu      sync.RWMutex
	objects map[string]Object
}

func NewFakeRepository(environment core.Environment, objects ...Object) (*FakeRepository, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	repository := &FakeRepository{objects: make(map[string]Object, len(objects))}
	for _, object := range objects {
		repository.objects[object.TenantID+"\x00"+object.Key] = object
	}
	return repository, nil
}

func (r *FakeRepository) Lookup(_ context.Context, tenantID, key string) (Object, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	object, ok := r.objects[tenantID+"\x00"+key]
	if !ok {
		return Object{}, ErrNotFound
	}
	return object, nil
}

type FakeSigner struct {
	key []byte
}

func NewFakeSigner(environment core.Environment, key []byte) (*FakeSigner, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	if len(key) < 32 {
		return nil, ErrInvalidRequest
	}
	return &FakeSigner{key: append([]byte(nil), key...)}, nil
}

func (s *FakeSigner) Sign(_ context.Context, request SignRequest) (SignedURL, error) {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(request.TenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(request.Key))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(request.Op))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(strconv.FormatInt(request.Expires.Unix(), 10)))
	signature := hex.EncodeToString(mac.Sum(nil))
	query := url.Values{
		"expires": {strconv.FormatInt(request.Expires.Unix(), 10)},
		"op":      {string(request.Op)},
		"sig":     {signature},
	}
	return SignedURL{
		URL:       "https://objectstore.example.invalid/" + request.Key + "?" + query.Encode(),
		ExpiresAt: request.Expires,
	}, nil
}

type MemoryEvidence struct {
	mu      sync.Mutex
	records []AccessEvidence
	Fail    bool
}

func (m *MemoryEvidence) Record(_ context.Context, record AccessEvidence) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail {
		return ErrAuditUnavailable
	}
	m.records = append(m.records, record)
	return nil
}

func (m *MemoryEvidence) Records() []AccessEvidence {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AccessEvidence(nil), m.records...)
}

type FakeScanner struct {
	Result ScanResult
	Err    error
}

func NewFakeScanner(environment core.Environment, result ScanResult) (*FakeScanner, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	return &FakeScanner{Result: result}, nil
}

func (s *FakeScanner) Scan(_ context.Context, _ Object) (ScanResult, error) {
	return s.Result, s.Err
}
