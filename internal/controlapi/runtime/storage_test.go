package runtime

import (
	"errors"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestLocalObjectClientRequiresExactBucketsAndSecrets(t *testing.T) {
	t.Parallel()
	loaded := config.Config{
		Environment: config.EnvironmentLocal,
		S3Endpoint:  "http://object-store:9000", S3Region: "local",
		S3Buckets: append([]string(nil), requiredObjectBuckets...),
	}
	secrets := map[string]string{
		"S3_ACCESS_KEY_ID":     "local-access",
		"S3_SECRET_ACCESS_KEY": "local-secret-at-least-16-bytes",
	}
	lookup := func(name string) (string, bool) { value, ok := secrets[name]; return value, ok }
	client, err := newLocalObjectClient(loaded, lookup)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()

	for _, mutate := range []func(*config.Config){
		func(candidate *config.Config) { candidate.Environment = config.EnvironmentProductionPrimary },
		func(candidate *config.Config) { candidate.S3Endpoint = "https://object-store:9000" },
		func(candidate *config.Config) { candidate.S3Buckets = candidate.S3Buckets[:5] },
	} {
		candidate := loaded
		mutate(&candidate)
		if _, err := newLocalObjectClient(candidate, lookup); !errors.Is(err, ErrExternalSecurityPorts) {
			t.Fatalf("error = %v, want fail-closed storage port error", err)
		}
	}
	delete(secrets, "S3_SECRET_ACCESS_KEY")
	if _, err := newLocalObjectClient(loaded, lookup); !errors.Is(err, ErrExternalSecurityPorts) {
		t.Fatalf("missing secret error = %v", err)
	}
}

func TestExactObjectBucketSetRejectsDuplicatesAndExtras(t *testing.T) {
	t.Parallel()
	if !hasExactObjectBuckets(requiredObjectBuckets) {
		t.Fatal("canonical object bucket set rejected")
	}
	duplicate := append(append([]string(nil), requiredObjectBuckets[:5]...), requiredObjectBuckets[0])
	if hasExactObjectBuckets(duplicate) {
		t.Fatal("duplicate bucket accepted")
	}
	if hasExactObjectBuckets(append(append([]string(nil), requiredObjectBuckets...), "extra")) {
		t.Fatal("extra bucket accepted")
	}
}

func TestExternalSecurityPortsRequiredOutsideLocalAndCI(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{config.EnvironmentLocal, config.EnvironmentCI} {
		if requiresExternalSecurityPorts(config.Config{Environment: environment}) {
			t.Fatalf("%s unexpectedly rejected local fixtures", environment)
		}
	}
	for _, environment := range []string{
		config.EnvironmentStaging,
		config.EnvironmentRestore,
		config.EnvironmentProductionPrimary,
		config.EnvironmentProductionDR,
	} {
		if !requiresExternalSecurityPorts(config.Config{Environment: environment}) {
			t.Fatalf("%s accepted synthetic security ports", environment)
		}
	}
}
