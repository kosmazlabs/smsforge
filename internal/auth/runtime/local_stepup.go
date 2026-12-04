package runtime

import (
	"context"
	"errors"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

var ErrLocalStepUpForbidden = errors.New("auth runtime: local step-up fixture forbidden")

// LocalStepUpAuthorizer is an explicit local/CI fixture. Authentication and
// tenant authorization have already run; this adapter replaces only the
// external MFA/e-sign proof during synthetic local flows.
type LocalStepUpAuthorizer struct{}

func NewLocalStepUpAuthorizer(environment string) (LocalStepUpAuthorizer, error) {
	if environment != config.EnvironmentLocal && environment != config.EnvironmentCI {
		return LocalStepUpAuthorizer{}, ErrLocalStepUpForbidden
	}
	return LocalStepUpAuthorizer{}, nil
}

func (LocalStepUpAuthorizer) Authorize(ctx context.Context, identity authhttp.Identity, action string) error {
	if ctx == nil || ctx.Err() != nil || identity.Principal.Validate() != nil {
		return ErrLocalStepUpForbidden
	}
	switch action {
	case "message.send", "platform.review",
		"template.approve", "campaign.approve", "campaign.schedule",
		"campaign.test_send", "consent.ret", "api_key.manage",
		"smpp.credential.manage", "webhook.manage",
		"customer.otp_policy.update", "settings.company.update":
		return nil
	default:
		return ErrLocalStepUpForbidden
	}
}
