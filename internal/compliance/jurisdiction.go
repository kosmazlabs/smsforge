package compliance

import "strings"

// JurisdictionPolicy is returned as a value, so callers cannot mutate the
// canonical TR profile. Legal controls are intentionally not configuration.
type JurisdictionPolicy struct {
	Profile               Jurisdiction
	RequireESign          bool
	RequireKEP            bool
	RequireIYSCommercial  bool
	RequireVerifiedDomain bool
	BlockShorteners       bool
	RequireAuditArchive   bool
	DefaultSuffixReserve  uint8
}

var trPolicy = JurisdictionPolicy{
	Profile: JurisdictionTR, RequireESign: true, RequireKEP: true,
	RequireIYSCommercial: true, RequireVerifiedDomain: true,
	BlockShorteners: true, RequireAuditArchive: true, DefaultSuffixReserve: 5,
}

var intlPolicy = JurisdictionPolicy{
	Profile: JurisdictionINTL, RequireAuditArchive: true,
}

// ResolveJurisdiction fails closed. Empty is never interpreted as a default at
// dispatch time; onboarding is responsible for persisting the explicit TR default.
func ResolveJurisdiction(raw string) (JurisdictionPolicy, error) {
	switch Jurisdiction(strings.TrimSpace(raw)) {
	case JurisdictionTR:
		return trPolicy, nil
	case JurisdictionINTL:
		return intlPolicy, nil
	default:
		return JurisdictionPolicy{}, deny(CodeJurisdictionUnknown, ErrJurisdiction)
	}
}

// AssertNoTRBypass rejects every attempt to weaken a TR hard gate. The input is
// for startup validation only and must never be populated from a tenant request.
func AssertNoTRBypass(profile Jurisdiction, disabledGates []string) error {
	if profile != JurisdictionTR || len(disabledGates) == 0 {
		return nil
	}
	for _, gate := range disabledGates {
		switch strings.ToLower(strings.TrimSpace(gate)) {
		case "esign", "kep", "iys", "header", "blacklist", "content", "verified_domain", "audit":
			return deny(CodeTRHardGateImmutable, ErrTRHardGate)
		}
	}
	return nil
}
