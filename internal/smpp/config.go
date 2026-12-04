package smpp

import (
	"strconv"
	"strings"
	"time"

	platformconfig "github.com/kosmazlabs/smsforge/internal/platform/config"
)

// LoadConfig derives the SMPP listener configuration from already-validated
// shared process configuration. Plaintext is never implicit, including local
// development: SMPP_ALLOW_PLAINTEXT=true must be deliberately supplied.
func LoadConfig(base platformconfig.Config, lookup platformconfig.LookupEnv) (Config, error) {
	if lookup == nil {
		return Config{}, ErrInvalidConfig
	}
	result := DefaultConfig(base.Environment, base.DeploymentID)
	result.Address = envValue(lookup, "SMPP_ADDR", result.Address)
	result.TLSCertFile = envValue(lookup, "SMPP_TLS_CERT_FILE", "")
	result.TLSKeyFile = envValue(lookup, "SMPP_TLS_KEY_FILE", "")
	var err error
	if result.AllowPlaintext, err = envBool(lookup, "SMPP_ALLOW_PLAINTEXT", false); err != nil {
		return Config{}, err
	}
	if result.MaxPDUBytes, err = envUint32(lookup, "SMPP_MAX_PDU_BYTES", result.MaxPDUBytes); err != nil {
		return Config{}, err
	}
	if result.MaxConnections, err = envInt(lookup, "SMPP_MAX_CONNECTIONS", result.MaxConnections); err != nil {
		return Config{}, err
	}
	for key, target := range map[string]*time.Duration{
		"SMPP_READ_TIMEOUT":       &result.ReadTimeout,
		"SMPP_WRITE_TIMEOUT":      &result.WriteTimeout,
		"SMPP_IDLE_TIMEOUT":       &result.IdleTimeout,
		"SMPP_ENQUIRE_INTERVAL":   &result.EnquireInterval,
		"SMPP_ENQUIRE_TIMEOUT":    &result.EnquireTimeout,
		"SMPP_BIND_LEASE_REFRESH": &result.BindLeaseRefresh,
		"SMPP_DELIVERY_POLL":      &result.DeliveryPoll,
		"SMPP_OPERATION_TIMEOUT":  &result.OperationTimeout,
		"SMPP_DRAIN_TIMEOUT":      &result.DrainTimeout,
	} {
		if *target, err = envDuration(lookup, key, *target); err != nil {
			return Config{}, err
		}
	}
	if err := result.Validate(); err != nil {
		return Config{}, err
	}
	return result, nil
}

func envValue(lookup platformconfig.LookupEnv, key, fallback string) string {
	value, found := lookup(key)
	if !found {
		return fallback
	}
	return strings.TrimSpace(value)
}

func envBool(lookup platformconfig.LookupEnv, key string, fallback bool) (bool, error) {
	value, found := lookup(key)
	if !found {
		return fallback, nil
	}
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return false, ErrInvalidConfig
	}
	return parsed, nil
}

func envInt(lookup platformconfig.LookupEnv, key string, fallback int) (int, error) {
	value, found := lookup(key)
	if !found {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, ErrInvalidConfig
	}
	return parsed, nil
}

func envUint32(lookup platformconfig.LookupEnv, key string, fallback uint32) (uint32, error) {
	value, found := lookup(key)
	if !found {
		return fallback, nil
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
	if err != nil {
		return 0, ErrInvalidConfig
	}
	return uint32(parsed), nil
}

func envDuration(lookup platformconfig.LookupEnv, key string, fallback time.Duration) (time.Duration, error) {
	value, found := lookup(key)
	if !found {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil {
		return 0, ErrInvalidConfig
	}
	return parsed, nil
}
