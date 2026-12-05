// Package runtime owns the message-api production composition root. All
// request-time authorization and durable writes are delegated to PostgreSQL or
// explicit external ports; missing ports never receive permissive fallbacks.
package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/auth/apikey"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	authpostgres "github.com/kosmazlabs/smsforge/internal/auth/postgres"
	authruntime "github.com/kosmazlabs/smsforge/internal/auth/runtime"
	"github.com/kosmazlabs/smsforge/internal/messageapi"
	messagehttp "github.com/kosmazlabs/smsforge/internal/messageapi/httpapi"
	messagepostgres "github.com/kosmazlabs/smsforge/internal/messageapi/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/localfixture"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	"github.com/kosmazlabs/smsforge/internal/otp"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/providergateway"
)

var (
	ErrDependency            = errors.New("message api runtime: dependency construction failed")
	ErrExternalSecurityPorts = errors.New("message api runtime: production send-gate-or-brand-authority/consent/quote/balance/protection/key/step-up ports unavailable")
)

// Ports are the only replaceable production edges. Implementations must use
// authoritative services or durable stores; the builder does not contain an
// in-memory success path.
type Ports struct {
	APIKeyMaterial apikey.KeyMaterialProvider
	SendGate       worker.SendGatePort
	BrandAuthority messagepostgres.BrandAuthority
	Consent        worker.ConsentPort
	Quotes         worker.QuotePort
	Balance        worker.BalancePort
	Protection     worker.ProtectionPort
	StepUp         messagehttp.StepUpAuthorizer
	CursorKey      []byte
	OTPPolicies    otp.PolicyProvider
	OTPRenderer    otp.TemplateRenderer
	OTPStore       otp.Store
}

// Builder returns an app.MainWithBuilder-compatible dependency graph.
func Builder(ports Ports) app.Builder {
	return func(ctx context.Context, loaded config.Config, logger *slog.Logger) (dependencies app.Dependencies, err error) {
		if ctx == nil {
			return app.Dependencies{}, ErrDependency
		}
		localFixtures := loaded.AllowsLocalFixtures()
		if !localFixtures {
			if configErr := validateProductionPortConfig(ports); configErr != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, configErr)
			}
		}
		pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
			ConnectionString: loaded.DatabaseURL,
			ApplicationName:  "sms-message-api",
			DeploymentID:     loaded.DeploymentID,
			RequiredRole:     "svc_ingest",
			Production:       loaded.IsProduction(),
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		var ownedProviderCredentials *providergateway.DirectoryCredentialBackend
		complete := false
		defer func() {
			if !complete {
				pool.Close()
				if ownedProviderCredentials != nil {
					_ = ownedProviderCredentials.Close()
				}
			}
		}()

		sendGate := ports.SendGate
		if sendGate == nil && !localFixtures {
			sendGate, err = messagepostgres.NewSendGate(pool, messagepostgres.SendGateConfig{
				DeploymentID: loaded.DeploymentID,
				Brands:       ports.BrandAuthority,
			})
			if err != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, err)
			}
		}
		protection := ports.Protection
		if !localFixtures && protection == nil {
			directory := "/var/run/secrets/sms-platform/provider"
			if configured, exists := os.LookupEnv("PROVIDER_SECRET_DIRECTORY"); exists {
				directory = strings.TrimSpace(configured)
			}
			ownedProviderCredentials, err = providergateway.NewDirectoryCredentialBackend(directory, loaded.ProviderCredentialRef)
			if err != nil {
				return app.Dependencies{}, ErrExternalSecurityPorts
			}
			protection, err = providergateway.NewRoutingPayloadProtection(
				ctx, loaded.DeploymentID, loaded.ProviderCredentialRef, ownedProviderCredentials,
			)
			if err != nil {
				return app.Dependencies{}, ErrExternalSecurityPorts
			}
		}
		externalComplete := ports.APIKeyMaterial != nil && sendGate != nil && ports.Consent != nil &&
			ports.Quotes != nil && ports.Balance != nil && protection != nil &&
			ports.StepUp != nil && len(ports.CursorKey) >= 32 &&
			ports.OTPPolicies != nil && ports.OTPRenderer != nil && ports.OTPStore != nil
		if !localFixtures && !externalComplete {
			return app.Dependencies{}, ErrExternalSecurityPorts
		}
		keyMaterial := ports.APIKeyMaterial
		cursorKey := append([]byte(nil), ports.CursorKey...)
		consent := ports.Consent
		quotes := ports.Quotes
		balance := ports.Balance
		stepUp := ports.StepUp
		otpPolicies := ports.OTPPolicies
		otpRenderer := ports.OTPRenderer
		otpStore := ports.OTPStore
		if localFixtures {
			if keyMaterial == nil {
				keyMaterial, err = authruntime.NewLocalKeyMaterial(loaded.Secrets.APISecret, false)
				if err != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, err)
				}
			}
			if len(cursorKey) < 32 {
				digest := sha256.Sum256([]byte("sms/message/cursor/v1\x00" + loaded.Secrets.APISecret))
				cursorKey = append([]byte(nil), digest[:]...)
			}
			fixturePorts, fixtureErr := localfixture.New(loaded.DeploymentID, loaded.Secrets.APISecret)
			if fixtureErr != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, fixtureErr)
			}
			if consent == nil {
				consent = fixturePorts.Consent
			}
			if sendGate == nil {
				sendGate = fixturePorts.SendGate
			}
			if quotes == nil {
				quotes = fixturePorts.Quotes
			}
			if balance == nil {
				balance = fixturePorts.Balance
			}
			if protection == nil {
				protection = fixturePorts.Protection
			}
			if stepUp == nil {
				localStepUp, stepUpErr := authruntime.NewLocalStepUpAuthorizer(loaded.Environment)
				if stepUpErr != nil {
					return app.Dependencies{}, errors.Join(ErrDependency, stepUpErr)
				}
				stepUp = localStepUp
			}
		}
		if keyMaterial == nil {
			keyMaterial = authruntime.UnavailableKeyMaterial{}
		}
		if len(cursorKey) < 32 {
			cursorKey = make([]byte, 32)
			if _, randomErr := rand.Read(cursorKey); randomErr != nil {
				return app.Dependencies{}, errors.Join(ErrDependency, randomErr)
			}
		}
		if consent == nil {
			consent = unavailableConsent{}
		}
		if quotes == nil {
			quotes = unavailableQuotes{}
		}
		if balance == nil {
			balance = unavailableBalance{}
		}
		if protection == nil {
			protection = unavailableProtection{}
		}
		if stepUp == nil {
			stepUp = unavailableStepUp{}
		}
		if otpPolicies == nil {
			otpPolicies = unavailableOTPPolicies{}
		}
		if otpRenderer == nil {
			otpRenderer = unavailableOTPRenderer{}
		}
		if otpStore == nil {
			otpStore = unavailableOTPStore{}
		}

		issuer, err := authruntime.IssuerFromSupabasePublicURL(loaded.SupabasePublicURL)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		auth, err := authruntime.New(authruntime.Config{
			Pool: pool, DeploymentID: loaded.DeploymentID, Issuer: issuer,
			Audience: "authenticated", JWKSURL: loaded.JWKSURL,
			AllowedOrigins: loaded.CORSAllowedOrigins, Production: !localFixtures,
			APIKeyMaterial: keyMaterial,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		application, err := messageapi.NewApplication(messageapi.Dependencies{
			Pool: pool, DeploymentID: loaded.DeploymentID,
			SendGate: sendGate, Consent: consent, Quotes: quotes, Balance: balance, Protection: protection,
			PolicyVersion: "message-preview-v1", QuoteTTL: 5 * time.Minute,
			JurisdictionProfile: loaded.JurisdictionProfile,
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		queries, err := messagepostgres.New(pool, cursorKey)
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		otpWorkflow, err := otp.New(otp.Config{
			Keys: keyMaterial, Policies: otpPolicies, Renderer: otpRenderer,
			Store: otpStore, IDs: messageapi.CryptoIDs{},
		})
		if err != nil {
			return app.Dependencies{}, errors.Join(ErrDependency, err)
		}
		handler, err := messagehttp.New(messagehttp.Config{
			DeploymentID: loaded.DeploymentID, Auth: auth.Handler,
			Submitter: application.Submitter, Previewer: application.Previewer,
			Queries: queries, StepUp: stepUp, OTP: otpWorkflow,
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
			RuntimeIntegrity: integrity,
			Handler:          handler,
			Ready: func(readyContext context.Context) error {
				if pingErr := pool.Ping(readyContext); pingErr != nil {
					return pingErr
				}
				if authErr := authpostgres.VerifyIngestRuntimeSurface(readyContext, pool, loaded.DeploymentID); authErr != nil {
					return authErr
				}
				return nil
			},
			Close: func(context.Context) error {
				pool.Close()
				if ownedProviderCredentials != nil {
					return ownedProviderCredentials.Close()
				}
				return nil
			},
		}, nil
	}
}

// validateProductionPortConfig distinguishes edges that the composition root
// can construct from existing authoritative infrastructure from edges that
// still require explicit production implementations. Exactly one SendGate or
// BrandAuthority input is required: the latter lets Builder compose the
// svc_ingest SQL half, while rejecting both prevents ambiguous policy order.
// Protection is optional because it is constructed from the projected provider
// credential. No other nil edge is substituted.
func validateProductionPortConfig(ports Ports) error {
	hasSendGate := ports.SendGate != nil
	hasBrandAuthority := ports.BrandAuthority != nil
	if hasSendGate == hasBrandAuthority || ports.APIKeyMaterial == nil ||
		ports.Consent == nil || ports.Quotes == nil ||
		ports.Balance == nil || ports.StepUp == nil || len(ports.CursorKey) < 32 ||
		len(ports.CursorKey) > 4096 || ports.OTPPolicies == nil ||
		ports.OTPRenderer == nil || ports.OTPStore == nil {
		return ErrExternalSecurityPorts
	}
	return nil
}

type unavailableConsent struct{}

func (unavailableConsent) Check(context.Context, worker.Identity, string, messaging.ServerMessageClass) (worker.ConsentDisposition, error) {
	return "", ErrExternalSecurityPorts
}

type unavailableQuotes struct{}

func (unavailableQuotes) Quote(context.Context, worker.Identity, string, map[string]string, messaging.ServerMessageClass) (messaging.Quote, error) {
	return messaging.Quote{}, ErrExternalSecurityPorts
}

type unavailableBalance struct{}

func (unavailableBalance) Authorize(context.Context, worker.Identity, int64, string, string) (bool, error) {
	return false, ErrExternalSecurityPorts
}

type unavailableProtection struct{}

func (unavailableProtection) Protect(context.Context, worker.Identity, string, string) (worker.ProtectedPayload, error) {
	return worker.ProtectedPayload{}, ErrExternalSecurityPorts
}

type unavailableStepUp struct{}

func (unavailableStepUp) Authorize(context.Context, authhttp.Identity, string) error {
	return ErrExternalSecurityPorts
}

type unavailableOTPPolicies struct{}

func (unavailableOTPPolicies) Current(context.Context, otp.Identity) (otp.Policy, error) {
	return otp.Policy{}, ErrExternalSecurityPorts
}

type unavailableOTPRenderer struct{}

func (unavailableOTPRenderer) RenderVerifiedOTP(
	_ context.Context,
	_ otp.Identity,
	_, _ string,
	code *otp.Secret,
) (otp.RenderedTemplate, error) {
	if code != nil {
		code.Destroy()
	}
	return otp.RenderedTemplate{}, ErrExternalSecurityPorts
}

type unavailableOTPStore struct{}

func (unavailableOTPStore) Issue(_ context.Context, command otp.IssueCommand) (otp.IssueResult, error) {
	if command.Recipient != nil {
		command.Recipient.Destroy()
	}
	if command.RenderedBody != nil {
		command.RenderedBody.Destroy()
	}
	return otp.IssueResult{}, ErrExternalSecurityPorts
}

func (unavailableOTPStore) Verify(_ context.Context, command otp.VerifyCommand) (otp.VerifyResult, error) {
	if command.Code != nil {
		command.Code.Destroy()
	}
	if command.RemoteIP != nil {
		command.RemoteIP.Destroy()
	}
	if command.DeviceID != nil {
		command.DeviceID.Destroy()
	}
	return otp.VerifyResult{}, ErrExternalSecurityPorts
}
