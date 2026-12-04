package postgres

import (
	"context"
	"regexp"
	"strings"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

type RequestScope struct {
	ActorID   string
	RequestID string
	Reason    string
}

type requestScopeKey struct{}

// WithRequestScope accepts only server-verified identifiers. Finance writes
// deliberately have no anonymous or actor-less fallback.
func WithRequestScope(ctx context.Context, scope RequestScope) (context.Context, error) {
	if ctx == nil || !validUUID(scope.ActorID) || !validUUID(scope.RequestID) ||
		!reasonPattern.MatchString(scope.Reason) {
		return nil, ErrInvalidScope
	}
	return context.WithValue(ctx, requestScopeKey{}, scope), nil
}

func transactionScope(ctx context.Context, deploymentID, tenantID string) (platformpostgres.Scope, string, error) {
	if ctx == nil || !validUUID(deploymentID) || !validUUID(tenantID) {
		return platformpostgres.Scope{}, "", ErrInvalidScope
	}
	metadata, ok := ctx.Value(requestScopeKey{}).(RequestScope)
	if !ok || !validUUID(metadata.ActorID) || !validUUID(metadata.RequestID) ||
		!reasonPattern.MatchString(metadata.Reason) {
		return platformpostgres.Scope{}, "", ErrInvalidScope
	}
	return platformpostgres.Scope{
		DeploymentID: deploymentID,
		TenantID:     tenantID,
		ActorID:      metadata.ActorID,
		RequestID:    metadata.RequestID,
	}, metadata.Reason, nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
