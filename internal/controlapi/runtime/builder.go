package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	authpostgres "github.com/kosmazlabs/smsforge/internal/auth/postgres"
	authruntime "github.com/kosmazlabs/smsforge/internal/auth/runtime"
	billingpostgres "github.com/kosmazlabs/smsforge/internal/billing/postgres"
	campaignpostgres "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	compliancepostgres "github.com/kosmazlabs/smsforge/internal/compliance/postgres"
	"github.com/kosmazlabs/smsforge/internal/contacts"
	contactspostgres "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/customer"
	customerpostgres "github.com/kosmazlabs/smsforge/internal/controlapi/customer/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/developer"
	developerpostgres "github.com/kosmazlabs/smsforge/internal/controlapi/developer/postgres"
	controlhttp "github.com/kosmazlabs/smsforge/internal/controlapi/httpapi"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
	phase2postgres "github.com/kosmazlabs/smsforge/internal/controlapi/phase2/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase4"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase5"
	"github.com/kosmazlabs/smsforge/internal/controlapi/platformops"
	coreintegrations "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/messageapi"
	"github.com/kosmazlabs/smsforge/internal/messaging/localfixture"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	objectpostgres "github.com/kosmazlabs/smsforge/internal/objectstore/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	onboardingpostgres "github.com/kosmazlabs/smsforge/internal/onboarding/postgres"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	reportingpostgres "github.com/kosmazlabs/smsforge/internal/reporting/postgres"
)

var (
	ErrExternalSecurityPorts = errors.New("control api runtime: production KMS/object/step-up ports unavailable")
	ErrDependency            = errors.New("control api runtime: dependency construction failed")
)

type PIIProtector interface {
	phase2.Protector
	phase4.Protector
	phase5.PaymentTokenProtector
	contacts.Tokenizer
	contactspostgres.PIIEncryptor
}

type Ports struct {
	APIKeyMaterial     apikey.KeyMaterialProvider
	PII                PIIProtector
	ObjectPresigner    s3.Presigner
	ObjectInspector    objectstore.UploadInspector
	ObjectContent      objectstore.AvailableContentSource
	StepUp             controlhttp.StepUpAuthorizer
	CampaignTestSender phase4.TestSender
	CampaignSnapshots  phase4.SnapshotFinalizer
	Payment            payment.PaymentAdapter
	CursorKey          []byte
}

// Builder returns an app.MainWithBuilder-compatible composition root. Missing
// production security ports are represented by fail-closed adapters so the
// graph can be tested, while readiness prevents the listener from opening.
func Builder(ports Ports) app.Builder {
	return func(ctx context.Context, loaded config.Config, logger *slog.Logger) (dependencies app.Dependencies, err error) {
		if ctx == nil {
			return app.Dependencies{}, ErrDependency
		}
		secureRuntime := requiresExternalSecurityPorts(loaded)
		pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
			ConnectionString: loaded.DatabaseURL, ApplicationName: "sms-control-api",
			DeploymentID: loaded.DeploymentID, RequiredRole: "svc_control_api",
			Production: secureRuntime,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		complete := false
		var ownedObjectClient *s3.Client
		var ownedTestSendPool *platformpostgres.Pool
		defer func() {
			if !complete {
				pool.Close()
				if ownedTestSendPool != nil {
					ownedTestSendPool.Close()
				}
				if ownedObjectClient != nil {
					ownedObjectClient.Close()
				}
			}
		}()

		objectPresigner := ports.ObjectPresigner
		objectInspector := ports.ObjectInspector
		if objectInspector == nil {
			objectInspector, _ = objectPresigner.(objectstore.UploadInspector)
		}
		objectContent := ports.ObjectContent
		if objectContent == nil {
			objectContent, _ = objectPresigner.(objectstore.AvailableContentSource)
		}
		externalComplete := ports.APIKeyMaterial != nil && ports.PII != nil &&
			objectPresigner != nil && objectInspector != nil && objectContent != nil &&
			ports.StepUp != nil && ports.Payment != nil && ports.CampaignTestSender != nil &&
			ports.CampaignSnapshots != nil && len(ports.CursorKey) >= 32
		keyMaterial := ports.APIKeyMaterial
		protector := ports.PII
		stepUp := ports.StepUp
		paymentAdapter := ports.Payment
		testSender := ports.CampaignTestSender
		snapshotFinalizer := ports.CampaignSnapshots
		cursorKey := append([]byte(nil), ports.CursorKey...)
		if loaded.AllowsLocalFixtures() {
			if objectPresigner == nil || objectInspector == nil || objectContent == nil {
				ownedObjectClient, err = newLocalObjectClient(loaded, lookupEnvironment)
				if err != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, err)
				}
				if objectPresigner == nil {
					objectPresigner = ownedObjectClient
				}
				if objectInspector == nil {
					objectInspector = ownedObjectClient
				}
				if objectContent == nil {
					objectContent = ownedObjectClient
				}
			}
			if keyMaterial == nil {
				keyMaterial, err = authruntime.NewLocalKeyMaterial(loaded.Secrets.APISecret, false)
				if err != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, err)
				}
			}
			if protector == nil {
				protector, err = newLocalProtector(loaded.Secrets.APISecret, false)
				if err != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, err)
				}
			}
			if stepUp == nil {
				localStepUp, localStepUpErr := authruntime.NewLocalStepUpAuthorizer(loaded.Environment)
				if localStepUpErr != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, localStepUpErr)
				}
				stepUp = localStepUp
			}
			if paymentAdapter == nil {
				paymentAdapter, err = payment.NewFakePayment(coreintegrations.ScenarioConfig{
					Environment: coreintegrations.Environment(loaded.Environment),
					ScenarioID:  payment.Scenario3DSSuccess,
					Clock:       coreintegrations.NewManualClock(time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)),
					IDs:         coreintegrations.NewCounterIDSource("control-phase5-local"),
				})
				if err != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, err)
				}
			}
			if len(cursorKey) < 32 {
				digest := sha256.Sum256([]byte("sms/control/cursor/v1\x00" + loaded.Secrets.APISecret))
				cursorKey = append([]byte(nil), digest[:]...)
			}
		}
		if keyMaterial == nil {
			keyMaterial = authruntime.UnavailableKeyMaterial{}
		}
		if protector == nil {
			protector = unavailableProtector{}
		}
		if stepUp == nil {
			stepUp = unavailableStepUp{}
		}
		if objectInspector == nil {
			objectInspector = unavailableObjectInspector{}
		}
		if objectContent == nil {
			objectContent = unavailableObjectContent{}
		}
		if len(cursorKey) < 32 {
			cursorKey = make([]byte, 32)
			if _, randomErr := rand.Read(cursorKey); randomErr != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, randomErr)
			}
		}

		issuer, err := authruntime.IssuerFromSupabasePublicURL(loaded.SupabasePublicURL)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		auth, err := authruntime.New(authruntime.Config{
			Pool: pool, DeploymentID: loaded.DeploymentID, Issuer: issuer,
			Audience: "authenticated", JWKSURL: loaded.JWKSURL,
			AllowedOrigins: loaded.CORSAllowedOrigins, Production: secureRuntime,
			APIKeyMaterial: keyMaterial,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		developerRepository, err := developerpostgres.New(pool, loaded.DeploymentID)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		apiKeyIssuanceStore, err := developerpostgres.NewAPIKeyIssuanceStore(developerRepository)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		developerAPIKeys, err := apikey.New(apikey.Config{
			Keys: keyMaterial, Repository: apiKeyIssuanceStore,
			AllowedScopes: []string{"tenant.read", "message.read"},
			SendScopes:    []string{},
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		onboarding, err := onboardingpostgres.New(pool, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		contactsRepository, err := contactspostgres.New(pool, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		campaignRepository, err := campaignpostgres.New(pool, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if loaded.AllowsLocalFixtures() && (snapshotFinalizer == nil || testSender == nil) {
			localPII, ok := protector.(*localProtector)
			if !ok {
				return app.Dependencies{}, errors.Join(ErrDependency, ErrExternalSecurityPorts)
			}
			fixturePorts, fixtureErr := localfixture.New(loaded.DeploymentID, loaded.Secrets.APISecret)
			if fixtureErr != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, fixtureErr)
			}
			clock := messageapi.SystemClock{}
			if snapshotFinalizer == nil {
				snapshotFinalizer = &localSnapshotFinalizer{
					repository: campaignRepository, protector: localPII,
					quotes: fixturePorts.Quotes, clock: clock,
				}
			}
			if testSender == nil {
				connection, exists := lookupEnvironment("CAMPAIGN_TEST_SEND_DATABASE_URL")
				connection = strings.TrimSpace(connection)
				if !exists || connection == "" {
					return app.Dependencies{}, errors.Join(ErrDependency, ErrExternalSecurityPorts)
				}
				ownedTestSendPool, err = platformpostgres.Open(ctx, platformpostgres.Config{
					ConnectionString: connection, ApplicationName: "sms-control-campaign-test-send",
					DeploymentID: loaded.DeploymentID, RequiredRole: "svc_ingest", Production: false,
					MinConnections: 1, MaxConnections: 4,
				})
				if err != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, err)
				}
				application, applicationErr := messageapi.NewApplication(messageapi.Dependencies{
					Pool: ownedTestSendPool, DeploymentID: loaded.DeploymentID,
					SendGate: fixturePorts.SendGate, Consent: fixturePorts.Consent, Quotes: fixturePorts.Quotes,
					Balance: fixturePorts.Balance, Protection: fixturePorts.Protection,
					PolicyVersion: "campaign-test-send-local-v1", QuoteTTL: 5 * time.Minute,
					JurisdictionProfile: loaded.JurisdictionProfile,
				})
				if applicationErr != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, applicationErr)
				}
				testSender = &localCampaignTestSender{
					repository: campaignRepository, protector: localPII,
					submitter: application.Submitter, clock: clock,
				}
			}
		}
		consentRepository, err := compliancepostgres.New(pool)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		billingRepository, err := billingpostgres.New(pool, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		reportingRepository, err := reportingpostgres.New(pool, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		workbooks, err := contacts.NewStreamingWorkbookOpener(contacts.DefaultXLSXLimits())
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		imports, err := contactspostgres.NewRunner(pool, protector, protector, workbooks)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		idempotency, err := phase2postgres.New(pool, phase2postgres.Config{
			TTL: 24 * time.Hour, MaxEntries: 100_000, FinalizeTimeout: 5 * time.Second,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		objectRepository, err := objectpostgres.NewRepository(pool, loaded.DeploymentID)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		objectEvidence, err := objectpostgres.NewEvidenceRecorder(pool, loaded.DeploymentID)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		objects := s3.Authorizer{
			Repository: objectRepository,
			Presigner:  objectPresigner,
			Evidence:   objectEvidence,
		}
		objectLifecycle, err := objectstore.NewLifecycle(
			objectRepository, objectInspector, loaded.MaxUploadBytes,
		)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		importSource, err := objectstore.NewVerifiedImportSource(
			objectRepository, objectContent, loaded.MaxUploadBytes,
		)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		phase2Handler, err := phase2.New(phase2.Config{
			DeploymentID: loaded.DeploymentID, Authorizer: auth.Authorizer,
			Onboarding: onboarding, Contacts: contactsRepository, Imports: imports,
			ImportSource: importSource,
			Protector:    protector, Objects: objects, Lifecycle: objectLifecycle,
			Idempotency: idempotency,
			Workbooks:   workbooks, Production: secureRuntime,
			MaxJSONBytes: 1 << 20, MaxFileBytes: loaded.MaxUploadBytes,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		phase4Handler, err := phase4.New(phase4.Config{
			DeploymentID: loaded.DeploymentID, Authorizer: auth.Authorizer,
			Repository: campaignRepository, Consents: consentRepository,
			Protector: protector, StepUp: stepUp, TestSender: testSender, Snapshots: snapshotFinalizer,
			Idempotency: idempotency, Production: secureRuntime,
			MaxJSONBytes: 1 << 20,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		phase5Handler, err := phase5.New(phase5.Config{
			DeploymentID: loaded.DeploymentID, Authorizer: auth.Authorizer,
			Billing: billingRepository, Reporting: reportingRepository,
			Protector: protector, StepUp: stepUp, Payment: paymentAdapter, Idempotency: idempotency,
			Production: secureRuntime, MaxJSONBytes: 1 << 20,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		developerHandler, err := developer.New(developer.Config{
			DeploymentID: loaded.DeploymentID, Authorizer: auth.Authorizer,
			Repository: developerRepository, APIKeys: developerAPIKeys,
			StepUp: stepUp, MaxJSONBytes: 1 << 20,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		customerRepository, err := customerpostgres.New(pool, loaded.DeploymentID, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		customerHandler, err := customer.New(customer.Config{
			DeploymentID: loaded.DeploymentID, Authorizer: auth.Authorizer,
			Repository: customerRepository, StepUp: stepUp, MaxJSONBytes: 32 << 10,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		platformRepository, err := platformops.NewRepository(
			pool, loaded.DeploymentID, cursorKey,
		)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		platformHandler, err := platformops.New(platformops.Config{
			DeploymentID: loaded.DeploymentID, Repository: platformRepository,
			MaxJSONBytes: 1 << 16,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		tenantHandler := http.NewServeMux()
		if err := phase2.Mount(tenantHandler, phase2Handler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if err := phase4.Mount(tenantHandler, phase4Handler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if err := phase5.MountTenant(tenantHandler, phase5Handler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if err := developer.Mount(tenantHandler, developerHandler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if err := customer.Mount(tenantHandler, customerHandler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		tenantHandler.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
			writer.Header().Set("Cache-Control", "no-store")
			writer.WriteHeader(http.StatusNotFound)
			_, _ = writer.Write([]byte("{\"error\":{\"code\":\"not_found\",\"message\":\"request could not be completed\",\"request_id\":\"\",\"retryable\":false,\"details\":{}}}\n"))
		})
		adminHandler := http.NewServeMux()
		if err := platformops.Mount(adminHandler, platformHandler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		if err := phase5.MountAdmin(adminHandler, phase5Handler); err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		adminHandler.HandleFunc("/", func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
			writer.Header().Set("Cache-Control", "no-store")
			writer.WriteHeader(http.StatusNotFound)
			_, _ = writer.Write([]byte("{\"error\":{\"code\":\"not_found\",\"message\":\"request could not be completed\",\"request_id\":\"\",\"retryable\":false,\"details\":{}}}\n"))
		})
		handler, err := controlhttp.New(controlhttp.Config{
			Auth: auth.Handler, Tenant: tenantHandler, Admin: adminHandler, StepUp: stepUp,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		integrity, err := platformpostgres.NewRuntimeIntegritySource(pool)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		complete = true
		_ = logger
		return app.Dependencies{
			RuntimeIntegrity: integrity, Handler: handler,
			Ready: func(readyContext context.Context) error {
				if pingErr := pool.Ping(readyContext); pingErr != nil {
					return pingErr
				}
				if authErr := authpostgres.VerifyRuntimeSurface(readyContext, pool, loaded.DeploymentID); authErr != nil {
					return authErr
				}
				if secureRuntime && !externalComplete {
					return ErrExternalSecurityPorts
				}
				return nil
			},
			Close: func(context.Context) error {
				pool.Close()
				if ownedTestSendPool != nil {
					ownedTestSendPool.Close()
				}
				if ownedObjectClient != nil {
					ownedObjectClient.Close()
				}
				return nil
			},
		}, nil
	}
}

func requiresExternalSecurityPorts(loaded config.Config) bool {
	return !loaded.AllowsLocalFixtures()
}

type unavailableStepUp struct{}

func (unavailableStepUp) Authorize(context.Context, authhttp.Identity, string) error {
	return ErrExternalSecurityPorts
}

type unavailableObjectInspector struct{}

func (unavailableObjectInspector) InspectUploaded(
	context.Context,
	objectstore.Object,
) (objectstore.UploadInspection, error) {
	return objectstore.UploadInspection{}, ErrExternalSecurityPorts
}

type unavailableObjectContent struct{}

func (unavailableObjectContent) OpenAvailable(
	context.Context,
	objectstore.Object,
) (io.ReadCloser, error) {
	return nil, ErrExternalSecurityPorts
}
