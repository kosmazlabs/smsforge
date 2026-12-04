package developer

import (
	"context"
)

type mutationContextKey struct{}

// WithMutation binds the server-verified tenant/actor/request context and the
// exact request-body hash to an API-key issuance repository call. It is never
// populated from JSON or query parameters.
func WithMutation(ctx context.Context, mutation Mutation) (context.Context, error) {
	if ctx == nil || !validMutation(mutation) {
		return nil, ErrInvalidRequest
	}
	return context.WithValue(ctx, mutationContextKey{}, mutation), nil
}

func MutationFromContext(ctx context.Context) (Mutation, bool) {
	if ctx == nil {
		return Mutation{}, false
	}
	mutation, ok := ctx.Value(mutationContextKey{}).(Mutation)
	return mutation, ok && validMutation(mutation)
}

func validMutation(mutation Mutation) bool {
	return validUUID(mutation.Scope.DeploymentID) && validUUID(mutation.Scope.TenantID) &&
		validUUID(mutation.Scope.ActorID) && validUUID(mutation.Scope.RequestID) &&
		validIdempotencyKey(mutation.IdempotencyKey)
}
