package apikey

import (
	"crypto/sha256"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testSendAuthorizationScope() SendAuthorizationScope {
	return SendAuthorizationScope{
		DeploymentID: "30000000-0000-4000-8000-000000000001", TenantID: "40000000-0000-4000-8000-00000000000a",
		ActorID: "a0800000-0000-4000-8000-000000000001", KeyID: "a0800000-0000-4000-8000-000000000011",
		ServiceAccountID: "50000000-0000-4000-8000-00000000000a", Scopes: []string{"tenant.read", "message.send"},
		IPAllowlist:   []netip.Prefix{netip.MustParsePrefix("2001:db8::/64"), netip.MustParsePrefix("192.0.2.0/24")},
		SendExpiresAt: time.Unix(1800000000, 123456000), KeyExpiresAt: time.Unix(1800003600, 654321000),
	}
}

func TestSendAuthorizationScopeCanonicalCrossLanguageVector(t *testing.T) {
	scope := testSendAuthorizationScope()
	beforeScopes, beforeCIDRs := append([]string(nil), scope.Scopes...), append([]netip.Prefix(nil), scope.IPAllowlist...)
	got, err := scope.Hash()
	if err != nil {
		t.Fatal(err)
	}
	// Independent literal framing, also asserted in the PostgreSQL attack suite.
	want := sha256.Sum256([]byte("sms-platform/api-key-send/v1\n" +
		"30000000-0000-4000-8000-000000000001\n40000000-0000-4000-8000-00000000000a\n" +
		"a0800000-0000-4000-8000-000000000001\na0800000-0000-4000-8000-000000000011\n" +
		"50000000-0000-4000-8000-00000000000a\nmessage.send,tenant.read\n" +
		"192.0.2.0/24,2001:db8::/64\n1800000000123456\n1800003600654321"))
	if got != want || !reflect.DeepEqual(scope.Scopes, beforeScopes) || !reflect.DeepEqual(scope.IPAllowlist, beforeCIDRs) {
		t.Fatal("canonical hash mismatch or caller-owned input modified")
	}
	scope.Scopes[0], scope.Scopes[1] = scope.Scopes[1], scope.Scopes[0]
	scope.IPAllowlist[0], scope.IPAllowlist[1] = scope.IPAllowlist[1], scope.IPAllowlist[0]
	scope.SendExpiresAt = scope.SendExpiresAt.In(time.FixedZone("TR", 3*60*60))
	if reordered, err := scope.Hash(); err != nil || reordered != want {
		t.Fatal("order/timezone changed canonical scope")
	}
}

func TestSendAuthorizationScopeBindsEveryAuthorityField(t *testing.T) {
	mutations := map[string]func(*SendAuthorizationScope){
		"deployment":  func(s *SendAuthorizationScope) { s.DeploymentID = "30000000-0000-4000-8000-000000000002" },
		"tenant":      func(s *SendAuthorizationScope) { s.TenantID = "40000000-0000-4000-8000-00000000000b" },
		"actor":       func(s *SendAuthorizationScope) { s.ActorID = "a0800000-0000-4000-8000-000000000002" },
		"key":         func(s *SendAuthorizationScope) { s.KeyID = "a0800000-0000-4000-8000-000000000012" },
		"account":     func(s *SendAuthorizationScope) { s.ServiceAccountID = "50000000-0000-4000-8000-00000000000b" },
		"scopes":      func(s *SendAuthorizationScope) { s.Scopes = append(s.Scopes, "message.read") },
		"network":     func(s *SendAuthorizationScope) { s.IPAllowlist[1] = netip.MustParsePrefix("192.0.2.128/25") },
		"send expiry": func(s *SendAuthorizationScope) { s.SendExpiresAt = s.SendExpiresAt.Add(time.Microsecond) },
		"key expiry":  func(s *SendAuthorizationScope) { s.KeyExpiresAt = s.KeyExpiresAt.Add(time.Microsecond) },
	}
	baseline, _ := testSendAuthorizationScope().Hash()
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			scope := testSendAuthorizationScope()
			mutate(&scope)
			if got, err := scope.Hash(); err != nil || got == baseline {
				t.Fatal("changed authority did not produce a different valid hash")
			}
		})
	}
}

func TestSendAuthorizationScopeRejectsAmbiguousOrUnboundedInput(t *testing.T) {
	mutations := map[string]func(*SendAuthorizationScope){
		"zero UUID":           func(s *SendAuthorizationScope) { s.KeyID = "00000000-0000-0000-0000-000000000000" },
		"uppercase UUID":      func(s *SendAuthorizationScope) { s.ActorID = strings.ToUpper(s.ActorID) },
		"delimiter injection": func(s *SendAuthorizationScope) { s.ActorID += "\n" },
		"no send scope":       func(s *SendAuthorizationScope) { s.Scopes = []string{"tenant.read"} },
		"unknown scope":       func(s *SendAuthorizationScope) { s.Scopes = []string{"message.send", "admin"} },
		"duplicate scope":     func(s *SendAuthorizationScope) { s.Scopes = []string{"message.send", "message.send"} },
		"empty scopes":        func(s *SendAuthorizationScope) { s.Scopes = nil },
		"empty network":       func(s *SendAuthorizationScope) { s.IPAllowlist = nil },
		"any IPv4":            func(s *SendAuthorizationScope) { s.IPAllowlist = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} },
		"any IPv6":            func(s *SendAuthorizationScope) { s.IPAllowlist = []netip.Prefix{netip.MustParsePrefix("::/0")} },
		"mapped IPv4": func(s *SendAuthorizationScope) {
			s.IPAllowlist = []netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.0/120")}
		},
		"duplicate network": func(s *SendAuthorizationScope) { s.IPAllowlist = append(s.IPAllowlist, s.IPAllowlist[0]) },
		"invalid network":   func(s *SendAuthorizationScope) { s.IPAllowlist = []netip.Prefix{{}} },
		"zero time":         func(s *SendAuthorizationScope) { s.SendExpiresAt = time.Time{} },
		"sub-microsecond":   func(s *SendAuthorizationScope) { s.SendExpiresAt = s.SendExpiresAt.Add(time.Nanosecond) },
		"overlong send":     func(s *SendAuthorizationScope) { s.SendExpiresAt = s.KeyExpiresAt.Add(time.Microsecond) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			scope := testSendAuthorizationScope()
			mutate(&scope)
			if got, err := scope.Hash(); err != ErrInvalidInput || got != ([sha256.Size]byte{}) {
				t.Fatal("invalid scope accepted or emitted a hash")
			}
		})
	}
}
