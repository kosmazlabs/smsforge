package integrations

import "errors"

// Environment is the runtime isolation boundary used when selecting adapters.
type Environment string

const (
	EnvironmentLocal             Environment = "local"
	EnvironmentCI                Environment = "ci"
	EnvironmentTest              Environment = "test"
	EnvironmentStaging           Environment = "staging"
	EnvironmentProductionPrimary Environment = "production-primary"
	EnvironmentProductionDR      Environment = "production-dr"
	EnvironmentRestore           Environment = "restore"
)

// ErrFakeAdapterForbidden intentionally contains no environment/config value, so it
// is safe to surface through a startup health check.
var ErrFakeAdapterForbidden = errors.New("fake integration adapter is forbidden in this environment")

// ValidateFakeEnvironment fails closed. Fakes are allowed only in the three
// explicitly isolated environments named by the fake-adapter contract.
func ValidateFakeEnvironment(environment Environment) error {
	switch environment {
	case EnvironmentLocal, EnvironmentCI, EnvironmentTest:
		return nil
	default:
		return ErrFakeAdapterForbidden
	}
}
