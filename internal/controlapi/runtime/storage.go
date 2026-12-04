package runtime

import (
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

var requiredObjectBuckets = []string{
	"tenant-documents", "imports-quarantine", "exports",
	"kep-evidence", "audit-evidence", "branding", "media-assets",
}

type environmentLookup func(string) (string, bool)

var lookupEnvironment environmentLookup = os.LookupEnv

func newLocalObjectClient(
	loaded config.Config,
	lookup environmentLookup,
) (*s3.Client, error) {
	if loaded.IsProduction() || lookup == nil || !hasExactObjectBuckets(loaded.S3Buckets) {
		return nil, ErrExternalSecurityPorts
	}
	accessKey, accessOK := lookup("S3_ACCESS_KEY_ID")
	secretKey, secretOK := lookup("S3_SECRET_ACCESS_KEY")
	if !accessOK || !secretOK || strings.TrimSpace(accessKey) != accessKey ||
		strings.TrimSpace(secretKey) != secretKey || accessKey == "" || secretKey == "" {
		return nil, ErrExternalSecurityPorts
	}
	endpoint, err := url.Parse(loaded.S3Endpoint)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() == "" {
		// Plain HTTP and private service discovery are local/CI-only.
		return nil, ErrExternalSecurityPorts
	}
	sessionToken, _ := lookup("S3_SESSION_TOKEN")
	client, err := s3.New(s3.Config{
		Endpoint: loaded.S3Endpoint, Region: loaded.S3Region,
		AccessKeyID: accessKey, SecretAccessKey: secretKey, SessionToken: sessionToken,
		AllowedHosts: []string{endpoint.Hostname()}, PathStyle: true,
		Production: false, AllowPrivateIPs: true, HTTPTimeout: 20 * time.Second,
	})
	if err != nil {
		return nil, ErrExternalSecurityPorts
	}
	return client, nil
}

func hasExactObjectBuckets(actual []string) bool {
	if len(actual) != len(requiredObjectBuckets) {
		return false
	}
	seen := make(map[string]struct{}, len(actual))
	for _, bucket := range actual {
		if _, duplicate := seen[bucket]; duplicate {
			return false
		}
		seen[bucket] = struct{}{}
	}
	for _, required := range requiredObjectBuckets {
		if _, ok := seen[required]; !ok {
			return false
		}
	}
	return true
}
