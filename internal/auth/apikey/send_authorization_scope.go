package apikey

import (
	"crypto/sha256"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SendAuthorizationScope is the exact non-secret operation presented to an
// e-sign verifier. The key UUID must be allocated before signing; random key
// material is allocated only after verification. The hash is NOT authority by
// itself: persistence must verify the matching stored e-sign evidence.
type SendAuthorizationScope struct {
	DeploymentID     string
	TenantID         string
	ActorID          string
	KeyID            string
	ServiceAccountID string
	Scopes           []string
	IPAllowlist      []netip.Prefix
	SendExpiresAt    time.Time
	KeyExpiresAt     time.Time
}

// Hash implements private.api_key_send_scope_hash_v1. It rejects ambiguous
// precision, mapped IPv4, duplicate entries, and open/empty network restrictions.
// Clock-relative issuance and certificate validity are separate DB checks.
func (scope SendAuthorizationScope) Hash() ([sha256.Size]byte, error) {
	for _, id := range []string{scope.DeploymentID, scope.TenantID, scope.ActorID, scope.KeyID, scope.ServiceAccountID} {
		if !canonicalScopeUUID(id) {
			return [sha256.Size]byte{}, ErrInvalidInput
		}
	}
	if len(scope.Scopes) < 1 || len(scope.Scopes) > 3 || len(scope.IPAllowlist) < 1 || len(scope.IPAllowlist) > maximumCIDRs ||
		!scopeTime(scope.SendExpiresAt) || !scopeTime(scope.KeyExpiresAt) || scope.SendExpiresAt.After(scope.KeyExpiresAt) {
		return [sha256.Size]byte{}, ErrInvalidInput
	}
	scopes := append([]string(nil), scope.Scopes...)
	sort.Strings(scopes)
	for index, permission := range scopes {
		if (permission != "tenant.read" && permission != "message.read" && permission != "message.send") ||
			(index > 0 && scopes[index-1] == permission) {
			return [sha256.Size]byte{}, ErrInvalidInput
		}
	}
	if !hasExactScope(scopes, "message.send") {
		return [sha256.Size]byte{}, ErrInvalidInput
	}
	cidrs := make([]string, len(scope.IPAllowlist))
	for index, prefix := range scope.IPAllowlist {
		if !prefix.IsValid() || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return [sha256.Size]byte{}, ErrInvalidInput
		}
		cidrs[index] = prefix.Masked().String()
	}
	sort.Strings(cidrs)
	for index := 1; index < len(cidrs); index++ {
		if cidrs[index] == cidrs[index-1] {
			return [sha256.Size]byte{}, ErrInvalidInput
		}
	}
	fields := []string{
		"sms-platform/api-key-send/v1", scope.DeploymentID, scope.TenantID, scope.ActorID,
		scope.KeyID, scope.ServiceAccountID, strings.Join(scopes, ","), strings.Join(cidrs, ","),
		strconv.FormatInt(scope.SendExpiresAt.UnixMicro(), 10), strconv.FormatInt(scope.KeyExpiresAt.UnixMicro(), 10),
	}
	return sha256.Sum256([]byte(strings.Join(fields, "\n"))), nil
}

func scopeTime(value time.Time) bool {
	return !value.IsZero() && value.Year() >= 2000 && value.Year() <= 9999 && value.Nanosecond()%1000 == 0
}

func canonicalScopeUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
