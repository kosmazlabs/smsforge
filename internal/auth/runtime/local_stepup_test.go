package runtime

import (
	"context"
	"errors"
	"testing"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
)

func TestLocalStepUpIsEnvironmentAndActionClosed(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{config.EnvironmentStaging, config.EnvironmentRestore, config.EnvironmentProductionPrimary, config.EnvironmentProductionDR} {
		if _, err := NewLocalStepUpAuthorizer(environment); !errors.Is(err, ErrLocalStepUpForbidden) {
			t.Fatalf("environment %s accepted: %v", environment, err)
		}
	}
	authorizer, err := NewLocalStepUpAuthorizer(config.EnvironmentCI)
	if err != nil {
		t.Fatal(err)
	}
	identity := authhttp.Identity{Principal: platformauth.Principal{SubjectID: "synthetic-user", Kind: platformauth.PrincipalUser}}
	allowed := []string{
		"message.send", "platform.review", "template.approve", "campaign.approve",
		"campaign.schedule", "campaign.test_send", "consent.ret", "api_key.manage",
		"smpp.credential.manage", "webhook.manage",
	}
	for _, action := range allowed {
		if err := authorizer.Authorize(context.Background(), identity, action); err != nil {
			t.Fatalf("allowed action %s rejected: %v", action, err)
		}
	}
	if err := authorizer.Authorize(context.Background(), identity, "unknown"); !errors.Is(err, ErrLocalStepUpForbidden) {
		t.Fatalf("unknown action accepted: %v", err)
	}
}
