package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kosmazlabs/smsforge/internal/loadacceptance"
)

type options struct {
	profileFile          string
	profile              string
	endpoint             string
	credentialFile       string
	evidenceFile         string
	remoteAuthorization  string
	planAuthorization    string
	tenantID             string
	brandID              string
	headerID             string
	recipientsPerRequest int
	requestTimeout       time.Duration
	identity             loadacceptance.ReleaseIdentity
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("phase8-load-driver", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var configuration options
	flags.StringVar(&configuration.profileFile, "profile-file", "tests/phase8-load-profiles.json", "checked-in Phase 8 profile JSON")
	flags.StringVar(&configuration.profile, "profile", "preflight", "preflight or plan (preflight is the safe default)")
	flags.StringVar(&configuration.endpoint, "endpoint", loadacceptance.DefaultEndpoint, "exact POST /v1/messages endpoint")
	flags.StringVar(&configuration.credentialFile, "credential-file", "", "owned regular mode-0600 bearer file (secret value is never a flag)")
	flags.StringVar(&configuration.evidenceFile, "evidence-file", "-", "new evidence JSON file, or - for stdout; existing files are never overwritten")
	flags.StringVar(&configuration.remoteAuthorization, "remote-authorization", "", "exact non-secret authorization required for remote HTTPS")
	flags.StringVar(&configuration.planAuthorization, "plan-authorization", "", "exact non-secret authorization required for the full plan")
	flags.StringVar(&configuration.tenantID, "tenant-id", loadacceptance.DefaultTenantID, "tenant UUID")
	flags.StringVar(&configuration.brandID, "brand-id", loadacceptance.DefaultBrandID, "approved brand UUID")
	flags.StringVar(&configuration.headerID, "header-id", loadacceptance.DefaultHeaderID, "approved sender-header UUID")
	flags.IntVar(&configuration.recipientsPerRequest, "recipients-per-request", 100, "synthetic recipients per logical request (1-1000)")
	flags.DurationVar(&configuration.requestTimeout, "request-timeout", 15*time.Second, "bounded timeout per HTTP attempt")
	flags.StringVar(&configuration.identity.SourceRevision, "source-revision", "", "full lowercase source commit SHA")
	flags.StringVar(&configuration.identity.MigrationReleaseSHA256, "migration-release-sha256", "", "migration release SHA-256")
	flags.StringVar(&configuration.identity.ImageSetSHA256, "image-set-sha256", "", "exercised image-set SHA-256")
	flags.StringVar(&configuration.identity.DeploymentManifestSHA256, "deployment-manifest-sha256", "", "rendered deployment manifest SHA-256")
	flags.StringVar(&configuration.identity.EnvironmentManifestSHA256, "environment-manifest-sha256", "", "non-PII environment manifest SHA-256")
	flags.StringVar(&configuration.identity.DriverSourceSHA256, "driver-source-sha256", "", "load-driver source SHA-256")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: phase8-load-driver [options]")
		fmt.Fprintln(stderr, "Preflight is diagnostic-only. Full plan execution additionally requires:")
		fmt.Fprintln(stderr, "  --plan-authorization="+loadacceptance.PlanAuthorization)
		fmt.Fprintln(stderr, "Remote execution additionally requires HTTPS and:")
		fmt.Fprintln(stderr, "  --remote-authorization="+loadacceptance.RemoteAuthorization)
		flags.PrintDefaults()
	}
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	if flags.NArg() != 0 || configuration.credentialFile == "" ||
		configuration.evidenceFile == "" || strings.ContainsAny(configuration.evidenceFile, "\x00\r\n") {
		flags.Usage()
		return 2
	}

	document, profileDigest, err := loadacceptance.LoadProfile(configuration.profileFile)
	if err != nil {
		return report(stderr, err)
	}
	selected, err := document.Select(configuration.profile, configuration.planAuthorization, configuration.identity)
	if err != nil {
		return report(stderr, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	endpoint, err := loadacceptance.ValidateEndpoint(ctx, configuration.endpoint, configuration.remoteAuthorization)
	if err != nil {
		return report(stderr, err)
	}
	credential, err := loadacceptance.ReadCredential(configuration.credentialFile)
	if err != nil {
		return report(stderr, err)
	}
	defer loadacceptance.ZeroCredential(credential)
	client, err := loadacceptance.NewHTTPClient(endpoint, configuration.requestTimeout)
	if err != nil {
		return report(stderr, err)
	}
	driver, err := loadacceptance.New(loadacceptance.Config{
		ProfileName: configuration.profile, ProfileSHA256: profileDigest, Profile: selected,
		Endpoint: endpoint, Credential: credential, TenantID: configuration.tenantID,
		BrandID: configuration.brandID, HeaderID: configuration.headerID,
		RecipientsPerRequest: configuration.recipientsPerRequest, Client: client,
		ReleaseIdentity: configuration.identity,
	})
	if err != nil {
		return report(stderr, err)
	}
	evidence, successful, runErr := driver.Run(ctx)
	encoded, marshalErr := evidence.Marshal()
	if marshalErr != nil {
		return report(stderr, errors.New("phase8 load: evidence encoding failed"))
	}
	if err := writeEvidence(configuration.evidenceFile, stdout, encoded); err != nil {
		return report(stderr, err)
	}
	if runErr != nil {
		return report(stderr, errors.New("phase8 load: run interrupted or failed"))
	}
	if !successful {
		return report(stderr, errors.New("phase8 load: diagnostic completed with failures"))
	}
	return 0
}

func writeEvidence(path string, stdout io.Writer, encoded []byte) error {
	if path == "-" {
		if _, err := stdout.Write(append(encoded, '\n')); err != nil {
			return errors.New("phase8 load: evidence write failed")
		}
		return nil
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return errors.New("phase8 load: evidence file must be new and writable")
	}
	writeErr := error(nil)
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		writeErr = errors.New("phase8 load: evidence write failed")
	} else if err := file.Sync(); err != nil {
		writeErr = errors.New("phase8 load: evidence sync failed")
	}
	if err := file.Close(); writeErr == nil && err != nil {
		writeErr = errors.New("phase8 load: evidence close failed")
	}
	return writeErr
}

func report(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, err)
	return 1
}
