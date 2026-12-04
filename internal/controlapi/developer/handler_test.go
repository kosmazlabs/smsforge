package developer

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

type testClock struct{ at time.Time }

func (clock testClock) Now() time.Time { return clock.at }

func TestValidateAPIKeyCreatePolicy(t *testing.T) {
	now := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	handler := &Handler{clock: testClock{at: now}}
	valid := apiKeyCreateRequest{
		ServiceAccountID: "50000000-0000-4000-8000-00000000000a",
		Scopes:           []string{"tenant.read", "message.read"},
		IPAllowlist:      []string{"127.0.0.1/32", "2001:db8::1/128"},
		ExpiresAt:        now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
	}
	expiresAt, cidrs, ok := handler.validateAPIKeyCreate(valid)
	if !ok || !expiresAt.Equal(now.Add(30*24*time.Hour)) || len(cidrs) != 2 {
		t.Fatalf("valid read-only policy rejected: ok=%v expires=%s cidrs=%v", ok, expiresAt, cidrs)
	}

	tests := map[string]apiKeyCreateRequest{
		"send scope":      {ServiceAccountID: valid.ServiceAccountID, Scopes: []string{"message.send"}, IPAllowlist: valid.IPAllowlist, ExpiresAt: valid.ExpiresAt},
		"duplicate scope": {ServiceAccountID: valid.ServiceAccountID, Scopes: []string{"tenant.read", "tenant.read"}, IPAllowlist: valid.IPAllowlist, ExpiresAt: valid.ExpiresAt},
		"world cidr":      {ServiceAccountID: valid.ServiceAccountID, Scopes: valid.Scopes, IPAllowlist: []string{"0.0.0.0/0"}, ExpiresAt: valid.ExpiresAt},
		"excess ttl":      {ServiceAccountID: valid.ServiceAccountID, Scopes: valid.Scopes, IPAllowlist: valid.IPAllowlist, ExpiresAt: now.Add(91 * 24 * time.Hour).Format(time.RFC3339)},
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, ok := handler.validateAPIKeyCreate(input); ok {
				t.Fatal("unsafe API key policy accepted")
			}
		})
	}
}

func TestValidateSMPPCreatePolicy(t *testing.T) {
	now := time.Date(2026, 8, 24, 10, 0, 0, 0, time.UTC)
	handler := &Handler{clock: testClock{at: now}}
	valid := smppCreateRequest{
		ServiceAccountID: "50000000-0000-4000-8000-00000000000a",
		SystemID:         "tenant.dev",
		BrandID:          "80000000-0000-4000-8000-000000000001",
		IPAllowlist:      []string{"127.0.0.1/32"},
		AllowedClasses:   []string{"transactional", "otp"},
		MaxTPS:           100,
		MaxBinds:         2,
		WindowSize:       20,
		ExpiresAt:        now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		SenderHeaderIDs:  []string{"81000000-0000-4000-8000-000000000001"},
	}
	projected, ok := handler.validateSMPPCreate(valid)
	if !ok || projected.SystemID != valid.SystemID || len(projected.IPAllowlist) != 1 {
		t.Fatalf("valid SMPP policy rejected: ok=%v projected=%+v", ok, projected)
	}

	invalid := valid
	invalid.MaxTPS, invalid.MaxBinds = 1, 2
	if _, ok := handler.validateSMPPCreate(invalid); ok {
		t.Fatal("SMPP max_binds greater than max_tps accepted")
	}
	invalid = valid
	invalid.SenderHeaderIDs = []string{valid.SenderHeaderIDs[0], valid.SenderHeaderIDs[0]}
	if _, ok := handler.validateSMPPCreate(invalid); ok {
		t.Fatal("duplicate sender header accepted")
	}
}

func TestNewPasswordUsesBoundedRandomMaterial(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 24)
	handler := &Handler{random: bytes.NewReader(raw)}
	password, err := handler.newPassword()
	if err != nil {
		t.Fatalf("newPassword: %v", err)
	}
	want := base64.RawURLEncoding.EncodeToString(raw)
	if string(password) != want || len(password) != 32 {
		t.Fatalf("password=%q len=%d, want=%q len=32", password, len(password), want)
	}

	handler.random = errorReader{}
	if password, err = handler.newPassword(); !errors.Is(err, ErrUnavailable) || password != nil {
		t.Fatalf("random failure must fail closed: password=%q err=%v", password, err)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("entropy unavailable") }
