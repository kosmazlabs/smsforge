package postgres

import (
	"context"
	"strings"

	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

// Reviewer is constructed with the svc_compliance pool. It is deliberately
// separate from the tenant-facing Repository so public handlers cannot gain
// review mutation through a type assertion or an accidental route.
type Reviewer struct {
	transactions TenantTransactor
}

func NewReviewer(pool *platformpostgres.Pool) (*Reviewer, error) {
	return NewReviewerWithTransactor(PoolTransactor{Pool: pool})
}

func NewReviewerWithTransactor(transactions TenantTransactor) (*Reviewer, error) {
	if transactions == nil {
		return nil, ErrInvalidInput
	}
	return &Reviewer{transactions: transactions}, nil
}

type ReviewInput struct {
	ID            string
	TargetID      string
	Decision      string
	ReasonCode    string
	ReasonText    string
	PolicyVersion string
}

func (reviewer *Reviewer) ReviewApplication(
	ctx context.Context,
	scope platformpostgres.Scope,
	input ReviewInput,
) (Review, error) {
	return reviewer.insertReview(ctx, scope, input, "application")
}

func (reviewer *Reviewer) ReviewHeader(
	ctx context.Context,
	scope platformpostgres.Scope,
	input ReviewInput,
) (Review, error) {
	return reviewer.insertReview(ctx, scope, input, "header")
}

func (reviewer *Reviewer) ReviewDomain(
	ctx context.Context,
	scope platformpostgres.Scope,
	input ReviewInput,
) (Review, error) {
	return reviewer.insertReview(ctx, scope, input, "domain")
}

func (reviewer *Reviewer) insertReview(
	ctx context.Context,
	scope platformpostgres.Scope,
	input ReviewInput,
	kind string,
) (Review, error) {
	if reviewer == nil || !validActorScope(scope) || !validUUID(input.ID) ||
		!validUUID(input.TargetID) || !reasonCodePattern.MatchString(input.ReasonCode) ||
		strings.TrimSpace(input.ReasonText) == "" || len(input.ReasonText) > 1000 ||
		!validPolicyVersion(input.PolicyVersion) || !validDecision(kind, input.Decision) {
		return Review{}, ErrInvalidInput
	}
	var table, targetColumn string
	switch kind {
	case "application":
		table, targetColumn = "onboarding.reviews", "application_id"
	case "header":
		table, targetColumn = "compliance.header_reviews", "header_id"
	case "domain":
		table, targetColumn = "compliance.domain_reviews", "domain_id"
	default:
		return Review{}, ErrInvalidInput
	}
	var result Review
	err := reviewer.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		query := `
			INSERT INTO ` + table + ` (
				id, deployment_id, tenant_id, ` + targetColumn + `,
				reviewer_actor_id, decision, reason_code, reason_text,
				policy_version, request_id
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, ` + targetColumn + `, reviewer_actor_id, decision,
				reason_code, reason_text, policy_version, request_id, created_at`
		return database.QueryRow(ctx, query,
			input.ID, scope.DeploymentID, scope.TenantID, input.TargetID,
			scope.ActorID, input.Decision, input.ReasonCode, input.ReasonText,
			input.PolicyVersion, scope.RequestID,
		).Scan(
			&result.ID, &result.TargetID, &result.ActorID, &result.Decision,
			&result.ReasonCode, &result.ReasonText, &result.PolicyVersion,
			&result.RequestID, &result.CreatedAt,
		)
	})
	if err != nil {
		return Review{}, classify(err)
	}
	return result, nil
}

func validDecision(kind, decision string) bool {
	switch kind {
	case "application":
		return decision == "start_review" || decision == "request_correction" ||
			decision == "approve" || decision == "reject"
	case "header", "domain":
		return decision == "start_review" || decision == "request_correction" ||
			decision == "approve" || decision == "reject" || decision == "suspend"
	default:
		return false
	}
}

func validPolicyVersion(value string) bool {
	return len(value) >= 1 && len(value) <= 128 &&
		strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n\t")
}
