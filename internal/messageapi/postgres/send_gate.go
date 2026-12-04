package postgres

import (
	"context"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

// BrandAuthority must verify that the requested brand is active and belongs to
// the authenticated deployment/tenant. false is an opaque policy denial; an
// error is dependency unavailability. The current svc_ingest schema surface
// cannot implement this check, so production must inject an authoritative edge.
type BrandAuthority interface {
	AuthorizeBrand(context.Context, worker.Identity, string) (bool, error)
}

// SendGateConfig pins the adapter to one deployment. Tenant, actor and request
// scope still come from the already-authenticated request and are installed as
// transaction-local PostgreSQL settings by TenantTransactor.
type SendGateConfig struct {
	DeploymentID string
	Brands       BrandAuthority
}

// SendGate is the production, read-only onboarding/header authorization edge
// for message acceptance. Its PostgreSQL half uses the narrowly columned,
// FORCE-RLS svc_ingest reads that already exist and needs no wider grant or
// SECURITY DEFINER function. A separate Brands authority is mandatory because
// that SQL surface cannot authorize the requested brand.
//
// Active-tenant/principal validation is performed immediately before this port
// by the authentication boundary: user credentials resolve a fresh active
// membership and API keys resolve through an active tenant/service-account
// record. The schema does not currently expose platform.tenants to svc_ingest,
// so this adapter must not be used without that authenticated boundary.
type SendGate struct {
	transactions TenantTransactor
	deploymentID string
	brands       BrandAuthority
}

func NewSendGate(pool *platformpostgres.Pool, config SendGateConfig) (*SendGate, error) {
	if pool == nil {
		return nil, ErrInvalidInput
	}
	return NewSendGateWithTransactor(poolTransactor{pool: pool}, config)
}

func NewSendGateWithTransactor(
	transactions TenantTransactor,
	config SendGateConfig,
) (*SendGate, error) {
	if transactions == nil || !validUUID(config.DeploymentID) || config.Brands == nil {
		return nil, ErrInvalidInput
	}
	return &SendGate{transactions: transactions, deploymentID: config.DeploymentID, brands: config.Brands}, nil
}

func (gate *SendGate) Authorize(ctx context.Context, request worker.SendGateRequest) error {
	if gate == nil || gate.transactions == nil || gate.brands == nil || ctx == nil || ctx.Err() != nil ||
		!gate.validRequest(request) {
		return worker.ErrSendGateUnavailable
	}

	authorizedBrand, brandErr := gate.brands.AuthorizeBrand(ctx, request.Identity, request.BrandID)
	if brandErr != nil {
		return worker.ErrSendGateUnavailable
	}
	if !authorizedBrand {
		return worker.ErrHeaderNotApproved
	}

	scope := platformpostgres.Scope{
		DeploymentID: gate.deploymentID,
		TenantID:     request.Identity.TenantID,
		ActorID:      request.Identity.PrincipalID,
		RequestID:    request.Identity.RequestID,
	}
	decision := ""
	err := gate.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return database.QueryRow(ctx, `
			WITH approved_applications AS (
				SELECT application.id
				  FROM onboarding.applications AS application
				 WHERE application.deployment_id = $1
				   AND application.tenant_id = $2
				   AND application.status = 'approved'
			)
			SELECT CASE
				WHEN NOT EXISTS (SELECT 1 FROM approved_applications)
					THEN 'onboarding_incomplete'
				WHEN NOT EXISTS (
					SELECT 1
					  FROM onboarding.contracts AS contract
					  JOIN approved_applications AS application
					    ON application.id = contract.application_id
					 WHERE contract.deployment_id = $1
					   AND contract.tenant_id = $2
					   AND contract.status = 'active'
					   AND contract.valid_from <= statement_timestamp()
					   AND (contract.valid_until IS NULL OR contract.valid_until > statement_timestamp())
				) THEN 'contract_inactive'
				WHEN NOT EXISTS (
					SELECT 1
					  FROM compliance.sender_headers AS header
					 WHERE header.deployment_id = $1
					   AND header.tenant_id = $2
					   AND header.id = $3
					   AND header.status = 'approved'
				) THEN 'header_not_approved'
				ELSE 'allowed'
			END
		`, gate.deploymentID, request.Identity.TenantID, request.HeaderID).Scan(&decision)
	})
	if err != nil {
		return worker.ErrSendGateUnavailable
	}

	switch decision {
	case "allowed":
		return nil
	case "onboarding_incomplete":
		return worker.ErrOnboardingIncomplete
	case "contract_inactive":
		return worker.ErrContractInactive
	case "header_not_approved":
		return worker.ErrHeaderNotApproved
	default:
		return worker.ErrSendGateUnavailable
	}
}

func (gate *SendGate) validRequest(request worker.SendGateRequest) bool {
	if request.Identity.DeploymentID != gate.deploymentID ||
		!validUUID(request.Identity.TenantID) ||
		!validUUID(request.Identity.PrincipalID) ||
		!validUUID(request.Identity.RequestID) ||
		!validUUID(request.BrandID) || !validUUID(request.HeaderID) {
		return false
	}
	switch request.Class {
	case messaging.ServerClassCommercial,
		messaging.ServerClassTransactional,
		messaging.ServerClassOTP:
		return true
	default:
		return false
	}
}

var _ worker.SendGatePort = (*SendGate)(nil)
