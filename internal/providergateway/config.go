// Package providergateway owns the provider-gateway process composition. It
// deliberately keeps provider choice, broker subscriptions, and credentials
// outside event/request data.
package providergateway

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

const (
	ModeDisabled    = "disabled"
	ModeMock        = "mock"
	ModeTelnyxREST  = "telnyx_rest"
	ModeTelnyxSMPP  = "telnyx_smpp"
	ModeGenericSMPP = "generic_smpp"

	DispatchTopic = "messages.dispatch.v1"
	OTPTopic      = "messages.priority.otp.v1"
	ConsumerGroup = "provider-gateway-dispatch-v1"
	ConsumerID    = "sms-provider-gateway"

	defaultActorID         = "f0000000-0000-4000-8000-000000000001"
	defaultSecretDirectory = "/var/run/secrets/sms-platform/provider"
)

var ErrInvalidRuntimeConfig = errors.New("provider gateway: invalid runtime configuration")

// RuntimeConfig is the provider-gateway-only, non-secret startup contract.
// Secret values are never environment variables; ProviderCredentialRef is an
// opaque Vault/KMS reference handed to a CredentialBackend.
type RuntimeConfig struct {
	Mode                    string
	ProviderID              string
	ActorID                 string
	CallbackTenantID        string
	MaintenanceTenantID     string
	ProviderCredentialRef   string
	ProviderSecretDirectory string

	MockScenario string
	MockEpoch    uint64

	LocalNetworkFixture bool
	LocalFixtureEpoch   uint64

	RESTBaseURL              string
	TelnyxMessagingProfileID string
	TelnyxTenantProfiles     map[string]string

	SMPPEndpoint       string
	SMPPTLS            bool
	SMPPServerName     string
	SMPPSystemType     string
	SMPPConcatMode     provider.ConcatMode
	MaxTPS             uint32
	SupportsAlpha      bool
	SupportsConcat     bool
	SupportsUCS2       bool
	SupportsTRNLI      bool
	SupportsDLR        bool
	SupportsMO         bool
	SupportedCountries []string
}

// ApprovedTopics returns a fresh copy of the only topics this process may
// subscribe to. Neither environment variables nor events can widen this set.
func ApprovedTopics() []string {
	return []string{DispatchTopic, OTPTopic}
}

// LoadRuntimeConfig derives provider-gateway-specific settings from already
// validated platform configuration and a deterministic lookup function.
func LoadRuntimeConfig(loaded config.Config, lookup config.LookupEnv) (RuntimeConfig, error) {
	if lookup == nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	if loaded.SiteRole == config.SiteRoleWarmStandby || loaded.SiteRole == config.SiteRoleRestore {
		return RuntimeConfig{Mode: ModeDisabled}, nil
	}
	mode := strings.ToLower(strings.TrimSpace(loaded.ProviderMode))
	providerID := strings.TrimSpace(value(lookup, "PROVIDER_ID", defaultProviderID(mode)))
	actorID := strings.TrimSpace(value(lookup, "PROVIDER_GATEWAY_ACTOR_ID", defaultActorID))
	maximumTPS, err := uintValue(lookup, "PROVIDER_MAX_TPS", 100, 1, 100_000)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	smppTLS, err := boolValue(lookup, "PROVIDER_SMPP_TLS", true)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	supportsAlpha, err := boolValue(lookup, "PROVIDER_SUPPORTS_ALPHA_SENDER", true)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	supportsConcat, err := boolValue(lookup, "PROVIDER_SUPPORTS_CONCAT", true)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	supportsUCS2, err := boolValue(lookup, "PROVIDER_SUPPORTS_UCS2", true)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	supportsTRNLI, err := boolValue(lookup, "PROVIDER_SUPPORTS_TR_NLI", false)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	supportsDLR, err := boolValue(lookup, "PROVIDER_SUPPORTS_DLR", true)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	supportsMO, err := boolValue(lookup, "PROVIDER_SUPPORTS_MO", true)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	mockEpoch, err := uintValue(lookup, "PROVIDER_MOCK_DEPLOYMENT_EPOCH", 1, 1, ^uint64(0))
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	localNetworkFixture, err := boolValue(lookup, "PROVIDER_LOCAL_NETWORK_FIXTURE", false)
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	localFixtureEpoch, err := optionalCanonicalUintValue(lookup, "PROVIDER_LOCAL_FIXTURE_EPOCH")
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	concatMode := provider.ConcatMode(strings.ToLower(strings.TrimSpace(value(lookup, "PROVIDER_SMPP_CONCAT_MODE", string(provider.ConcatUDH)))))
	countries := csv(value(lookup, "PROVIDER_SUPPORTED_COUNTRIES", "TR"))

	telnyxTenantProfiles, err := parseUUIDMap(lookup, "PROVIDER_TELNYX_TENANT_PROFILES")
	if err != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}

	result := RuntimeConfig{
		Mode: mode, ProviderID: providerID, ActorID: actorID,
		CallbackTenantID:         strings.TrimSpace(value(lookup, "PROVIDER_CALLBACK_TENANT_ID", "")),
		MaintenanceTenantID:      strings.TrimSpace(value(lookup, "PROVIDER_MAINTENANCE_TENANT_ID", "")),
		ProviderCredentialRef:    loaded.ProviderCredentialRef,
		ProviderSecretDirectory:  value(lookup, "PROVIDER_SECRET_DIRECTORY", defaultSecretDirectory),
		MockScenario:             strings.TrimSpace(value(lookup, "PROVIDER_MOCK_SCENARIO", "")),
		MockEpoch:                mockEpoch,
		LocalNetworkFixture:      localNetworkFixture,
		LocalFixtureEpoch:        localFixtureEpoch,
		RESTBaseURL:              strings.TrimSpace(value(lookup, "PROVIDER_REST_BASE_URL", "")),
		TelnyxMessagingProfileID: strings.TrimSpace(value(lookup, "TELNYX_MESSAGING_PROFILE_ID", "")),
		TelnyxTenantProfiles:     telnyxTenantProfiles,
		SMPPEndpoint:             strings.TrimSpace(value(lookup, "PROVIDER_SMPP_ENDPOINT", "")),
		SMPPTLS:                  smppTLS,
		SMPPServerName:           strings.TrimSpace(value(lookup, "PROVIDER_SMPP_SERVER_NAME", "")),
		SMPPSystemType:           strings.TrimSpace(value(lookup, "PROVIDER_SMPP_SYSTEM_TYPE", "")),
		SMPPConcatMode:           concatMode, MaxTPS: uint32(maximumTPS),
		SupportsAlpha: supportsAlpha, SupportsConcat: supportsConcat,
		SupportsUCS2: supportsUCS2, SupportsTRNLI: supportsTRNLI,
		SupportsDLR: supportsDLR, SupportsMO: supportsMO,
		SupportedCountries: countries,
	}
	if validateRuntimeConfig(loaded, result, lookup) != nil {
		return RuntimeConfig{}, ErrInvalidRuntimeConfig
	}
	return result, nil
}

func passiveProductionSite(loaded config.Config) bool {
	return (loaded.Environment == config.EnvironmentProductionDR && loaded.SiteRole == config.SiteRoleWarmStandby) ||
		(loaded.Environment == config.EnvironmentRestore && loaded.SiteRole == config.SiteRoleRestore)
}

func validateRuntimeConfig(loaded config.Config, candidate RuntimeConfig, lookup config.LookupEnv) error {
	if !safeIdentifier(candidate.ProviderID, 128) || !validUUID(candidate.ActorID) ||
		(candidate.CallbackTenantID != "" && !validUUID(candidate.CallbackTenantID)) ||
		(candidate.MaintenanceTenantID != "" && !validUUID(candidate.MaintenanceTenantID)) ||
		candidate.MaxTPS == 0 || candidate.ProviderSecretDirectory == "" ||
		!strings.HasPrefix(candidate.ProviderSecretDirectory, "/") ||
		strings.ContainsAny(candidate.ProviderSecretDirectory, "\x00\r\n") ||
		!validCountries(candidate.SupportedCountries) ||
		(candidate.SMPPConcatMode != provider.ConcatUDH && candidate.SMPPConcatMode != provider.ConcatSARTLV &&
			candidate.SMPPConcatMode != provider.ConcatProviderManaged) {
		return ErrInvalidRuntimeConfig
	}
	if (candidate.CallbackTenantID != "" && candidate.MaintenanceTenantID != "" &&
		candidate.CallbackTenantID != candidate.MaintenanceTenantID) ||
		(maintenancePrimary(loaded) && !candidate.LocalNetworkFixture && !validUUID(candidate.MaintenanceTenantID)) {
		return ErrInvalidRuntimeConfig
	}
	if candidate.LocalNetworkFixture {
		if !exactLocalNetworkFixture(loaded, candidate) {
			return ErrInvalidRuntimeConfig
		}
	} else if candidate.LocalFixtureEpoch != 0 {
		return ErrInvalidRuntimeConfig
	}
	if loaded.IsProduction() {
		if _, explicitlyConfigured := lookup("PROVIDER_GATEWAY_ACTOR_ID"); !explicitlyConfigured ||
			candidate.ActorID == defaultActorID {
			return ErrInvalidRuntimeConfig
		}
	}
	switch candidate.Mode {
	case ModeMock:
		if (loaded.Environment != config.EnvironmentLocal && loaded.Environment != config.EnvironmentCI) ||
			candidate.MockScenario == "" || candidate.MockEpoch == 0 {
			return ErrInvalidRuntimeConfig
		}
	case ModeTelnyxREST:
		if (candidate.TelnyxMessagingProfileID != "" && !validUUID(candidate.TelnyxMessagingProfileID)) ||
			(!validUUID(candidate.TelnyxMessagingProfileID) && len(candidate.TelnyxTenantProfiles) == 0) ||
			candidate.SupportsTRNLI || !approvedSecretReference(candidate.ProviderCredentialRef) {
			return ErrInvalidRuntimeConfig
		}
		if len(candidate.TelnyxTenantProfiles) > 0 {
			if _, err := resolveTelnyxProfileTenants(candidate); err != nil {
				return ErrInvalidRuntimeConfig
			}
		}
		if !localFixtureEnvironment(loaded.Environment) && (candidate.SupportsDLR || candidate.SupportsMO) {
			if _, err := resolveTelnyxProfileTenants(candidate); err != nil {
				return ErrInvalidRuntimeConfig
			}
		}
		if loaded.IsProduction() && !egressAllows(loaded.EgressAllowedHosts, "api.telnyx.com") {
			return ErrInvalidRuntimeConfig
		}
	case ModeTelnyxSMPP:
		if candidate.SupportsTRNLI || !approvedSecretReference(candidate.ProviderCredentialRef) {
			return ErrInvalidRuntimeConfig
		}
		if !localFixtureEnvironment(loaded.Environment) && (candidate.SupportsDLR || candidate.SupportsMO) &&
			!validUUID(candidate.CallbackTenantID) {
			return ErrInvalidRuntimeConfig
		}
		if loaded.IsProduction() {
			if !candidate.SMPPTLS || !egressAllows(loaded.EgressAllowedHosts, "smpp.telnyx.com") ||
				(candidate.SMPPEndpoint != "" && candidate.SMPPEndpoint != "smpp.telnyx.com:2775") {
				return ErrInvalidRuntimeConfig
			}
		} else if candidate.SMPPEndpoint == "" {
			return ErrInvalidRuntimeConfig
		}
	case ModeGenericSMPP:
		if !approvedSecretReference(candidate.ProviderCredentialRef) || candidate.SMPPEndpoint == "" {
			return ErrInvalidRuntimeConfig
		}
		if !localFixtureEnvironment(loaded.Environment) && (candidate.SupportsDLR || candidate.SupportsMO) &&
			!validUUID(candidate.CallbackTenantID) {
			return ErrInvalidRuntimeConfig
		}
		host, _, err := net.SplitHostPort(candidate.SMPPEndpoint)
		if err != nil || host == "" || (loaded.IsProduction() &&
			(!candidate.SMPPTLS || !egressAllows(loaded.EgressAllowedHosts, host))) {
			return ErrInvalidRuntimeConfig
		}
	default:
		return ErrInvalidRuntimeConfig
	}
	if (candidate.Mode == ModeTelnyxSMPP || candidate.Mode == ModeGenericSMPP) &&
		(len(candidate.SMPPSystemType) > 12 || strings.ContainsAny(candidate.SMPPSystemType, "\x00\r\n")) {
		return ErrInvalidRuntimeConfig
	}
	return nil
}

func maintenancePrimary(loaded config.Config) bool {
	if loaded.SiteRole != config.SiteRolePrimary {
		return false
	}
	switch loaded.Environment {
	case config.EnvironmentLocal, config.EnvironmentCI, config.EnvironmentStaging,
		config.EnvironmentProductionPrimary:
		return true
	default:
		return false
	}
}

func maintenanceActive(loaded config.Config, runtime RuntimeConfig) bool {
	return !runtime.LocalNetworkFixture && maintenancePrimary(loaded) && validUUID(runtime.MaintenanceTenantID)
}

func exactLocalNetworkFixture(loaded config.Config, runtime RuntimeConfig) bool {
	return runtime.LocalNetworkFixture && runtime.LocalFixtureEpoch > 0 &&
		runtime.Mode == ModeGenericSMPP && runtime.SupportsDLR && !runtime.SupportsMO &&
		!runtime.SMPPTLS && runtime.SMPPServerName == "" && localFixtureSMPPEndpoint(runtime.SMPPEndpoint) &&
		!loaded.RealSendEnabled &&
		loaded.SiteRole == config.SiteRolePrimary && localFixtureEnvironment(loaded.Environment)
}

func localFixtureSMPPEndpoint(endpoint string) bool {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || port == "" {
		return false
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 || strconv.FormatUint(portNumber, 10) != port {
		return false
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func defaultProviderID(mode string) string {
	switch mode {
	case ModeMock:
		return "mock"
	case ModeTelnyxREST, ModeTelnyxSMPP:
		return "telnyx"
	default:
		return ""
	}
}

func value(lookup config.LookupEnv, name, fallback string) string {
	if raw, ok := lookup(name); ok && strings.TrimSpace(raw) != "" {
		return strings.TrimSpace(raw)
	}
	return fallback
}

func boolValue(lookup config.LookupEnv, name string, fallback bool) (bool, error) {
	raw, ok := lookup(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, ErrInvalidRuntimeConfig
	}
	return parsed, nil
}

func uintValue(lookup config.LookupEnv, name string, fallback, minimum, maximum uint64) (uint64, error) {
	raw, ok := lookup(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, ErrInvalidRuntimeConfig
	}
	return parsed, nil
}

func optionalCanonicalUintValue(lookup config.LookupEnv, name string) (uint64, error) {
	raw, ok := lookup(name)
	if !ok {
		return 0, nil
	}
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, ErrInvalidRuntimeConfig
	}
	parsed, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != raw {
		return 0, ErrInvalidRuntimeConfig
	}
	return parsed, nil
}

func csv(raw string) []string {
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if normalized := strings.ToUpper(strings.TrimSpace(part)); normalized != "" {
			result = append(result, normalized)
		}
	}
	return result
}

func validCountries(countries []string) bool {
	if len(countries) == 0 || len(countries) > 64 {
		return false
	}
	seen := make(map[string]struct{}, len(countries))
	for _, country := range countries {
		if len(country) != 2 || strings.ToUpper(country) != country {
			return false
		}
		for _, character := range country {
			if character < 'A' || character > 'Z' {
				return false
			}
		}
		if _, duplicate := seen[country]; duplicate {
			return false
		}
		seen[country] = struct{}{}
	}
	return true
}

func approvedSecretReference(reference string) bool {
	if len(reference) < 9 || len(reference) > 512 || strings.TrimSpace(reference) != reference ||
		strings.Contains(reference, "..") {
		return false
	}
	payload := ""
	switch {
	case strings.HasPrefix(reference, "vault://"):
		payload = strings.TrimPrefix(reference, "vault://")
	case strings.HasPrefix(reference, "kms://"):
		payload = strings.TrimPrefix(reference, "kms://")
	default:
		return false
	}
	if len(payload) < 3 {
		return false
	}
	for _, character := range payload {
		if !((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:/-", character)) {
			return false
		}
	}
	return true
}

func egressAllows(allowed []string, host string) bool {
	normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, candidate := range allowed {
		if strings.ToLower(strings.TrimSuffix(strings.TrimSpace(candidate), ".")) == normalized {
			return true
		}
	}
	return false
}

func safeIdentifier(input string, maximum int) bool {
	if len(input) < 1 || len(input) > maximum || strings.TrimSpace(input) != input ||
		strings.ContainsAny(input, "\x00\r\n\t/") {
		return false
	}
	for _, character := range input {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}

func parseUUIDMap(lookup config.LookupEnv, name string) (map[string]string, error) {
	raw, ok := lookup(name)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	entries := strings.Split(raw, ",")
	if len(entries) > 256 {
		return nil, ErrInvalidRuntimeConfig
	}
	result := make(map[string]string, len(entries))
	seenValues := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		pair := strings.TrimSpace(entry)
		if pair == "" {
			return nil, ErrInvalidRuntimeConfig
		}
		parts := strings.Split(pair, "=")
		if len(parts) != 2 {
			return nil, ErrInvalidRuntimeConfig
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if !validUUID(key) || !validUUID(val) {
			return nil, ErrInvalidRuntimeConfig
		}
		if _, dupKey := result[key]; dupKey {
			return nil, ErrInvalidRuntimeConfig
		}
		if _, dupVal := seenValues[val]; dupVal {
			return nil, ErrInvalidRuntimeConfig
		}
		result[key] = val
		seenValues[val] = struct{}{}
	}
	return result, nil
}

// resolveTelnyxProfileTenants returns a validated 1-to-1 map of Telnyx
// messaging_profile_id -> SMSForge tenant_id for fail-closed multi-tenant
// callback authentication and outbound profile routing.
func resolveTelnyxProfileTenants(runtime RuntimeConfig) (map[string]string, error) {
	profiles := make(map[string]string, len(runtime.TelnyxTenantProfiles)+1)
	seenTenants := make(map[string]string, len(runtime.TelnyxTenantProfiles)+1)
	if len(runtime.TelnyxTenantProfiles) > 256 {
		return nil, ErrInvalidRuntimeConfig
	}
	for profileID, tenantID := range runtime.TelnyxTenantProfiles {
		if !validUUID(profileID) || !validUUID(tenantID) {
			return nil, ErrInvalidRuntimeConfig
		}
		if existingProfile, dup := seenTenants[tenantID]; dup && existingProfile != profileID {
			return nil, ErrInvalidRuntimeConfig
		}
		profiles[profileID] = tenantID
		seenTenants[tenantID] = profileID
	}
	if runtime.TelnyxMessagingProfileID != "" && runtime.CallbackTenantID != "" {
		if !validUUID(runtime.TelnyxMessagingProfileID) || !validUUID(runtime.CallbackTenantID) {
			return nil, ErrInvalidRuntimeConfig
		}
		if existingTenant, exists := profiles[runtime.TelnyxMessagingProfileID]; exists && existingTenant != runtime.CallbackTenantID {
			return nil, ErrInvalidRuntimeConfig
		}
		if existingProfile, exists := seenTenants[runtime.CallbackTenantID]; exists && existingProfile != runtime.TelnyxMessagingProfileID {
			return nil, ErrInvalidRuntimeConfig
		}
		profiles[runtime.TelnyxMessagingProfileID] = runtime.CallbackTenantID
		seenTenants[runtime.CallbackTenantID] = runtime.TelnyxMessagingProfileID
	}
	if len(profiles) == 0 {
		return nil, ErrInvalidRuntimeConfig
	}
	return profiles, nil
}

func resolveTelnyxTenantProfiles(runtime RuntimeConfig) (map[string]string, error) {
	if len(runtime.TelnyxTenantProfiles) == 0 && (runtime.CallbackTenantID == "" || runtime.TelnyxMessagingProfileID == "") {
		return nil, nil
	}
	profileToTenant, err := resolveTelnyxProfileTenants(runtime)
	if err != nil {
		return nil, err
	}
	tenantToProfile := make(map[string]string, len(profileToTenant))
	for profileID, tenantID := range profileToTenant {
		tenantToProfile[tenantID] = profileID
	}
	return tenantToProfile, nil
}

func validUUID(input string) bool {
	if len(input) != 36 || input[8] != '-' || input[13] != '-' || input[18] != '-' || input[23] != '-' {
		return false
	}
	for index, character := range input {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return input[14] >= '1' && input[14] <= '8' && strings.ContainsRune("89ab", rune(input[19]))
}
