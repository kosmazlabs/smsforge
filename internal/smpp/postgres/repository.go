// Package postgres implements the SMPP persistence port through bounded,
// svc_ingest-only database functions. It never exposes a raw/global pgx pool.
package postgres

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/platform/postgres"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

var (
	ErrInvalidConfig = errors.New("invalid SMPP PostgreSQL configuration")
	ErrInvalidScope  = errors.New("invalid SMPP PostgreSQL request scope")
	ErrCorruptRecord = errors.New("corrupt SMPP PostgreSQL result")
	ErrUnavailable   = errors.New("SMPP PostgreSQL unavailable")
)

type Row interface {
	Scan(dest ...any) error
}

type transaction interface {
	QueryRow(context.Context, string, ...any) Row
}

type scopedRunner interface {
	WithinDeployment(context.Context, postgres.Scope, func(transaction) error) error
	WithinTenant(context.Context, postgres.Scope, func(transaction) error) error
}

type poolRunner struct{ pool *postgres.Pool }

func (runner poolRunner) WithinDeployment(ctx context.Context, scope postgres.Scope, callback func(transaction) error) error {
	return runner.pool.WithinDeploymentTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{tx}) })
}

func (runner poolRunner) WithinTenant(ctx context.Context, scope postgres.Scope, callback func(transaction) error) error {
	return runner.pool.WithinTenantTx(ctx, scope, func(tx pgx.Tx) error { return callback(pgxTransaction{tx}) })
}

type pgxTransaction struct{ pgx.Tx }

func (tx pgxTransaction) QueryRow(ctx context.Context, query string, args ...any) Row {
	return tx.Tx.QueryRow(ctx, query, args...)
}

type Repository struct {
	runner       scopedRunner
	deploymentID string
}

func NewRepository(pool *postgres.Pool, deploymentID string) (*Repository, error) {
	if pool == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return newRepository(poolRunner{pool: pool}, deploymentID)
}

func newRepository(runner scopedRunner, deploymentID string) (*Repository, error) {
	if runner == nil || !validUUID(deploymentID) {
		return nil, ErrInvalidConfig
	}
	return &Repository{runner: runner, deploymentID: deploymentID}, nil
}

func (repository *Repository) Bind(ctx context.Context, request smpp.BindRequest) (smpp.Principal, bool, error) {
	if repository == nil || ctx == nil || request.DeploymentID != repository.deploymentID ||
		!validUUID(request.ConnectionID) || !validSystemID(request.SystemID) || !validPassword(request.Password) ||
		!validRemoteIP(request.RemoteIP) || (request.Mode != smpp.BindTransmitter && request.Mode != smpp.BindTransceiver) {
		return smpp.Principal{}, false, ErrInvalidScope
	}
	scope := postgres.Scope{DeploymentID: repository.deploymentID, RequestID: request.ConnectionID}
	var principal smpp.Principal
	var authenticated bool
	var tenantID, principalID, credentialID, brandID, mode *string
	var tps, window *int32
	var allowedClasses []string
	var leaseUntil *time.Time
	err := repository.runner.WithinDeployment(ctx, scope, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT authenticated, tenant_id, principal_id, credential_id, brand_id,
			       bind_mode, max_tps, window_size, allowed_classes, lease_until
			  FROM iam.smpp_bind($1,$2,$3,$4,$5)
		`, request.SystemID, request.Password, request.RemoteIP.String(), request.ConnectionID, string(request.Mode)).Scan(
			&authenticated, &tenantID, &principalID, &credentialID, &brandID,
			&mode, &tps, &window, &allowedClasses, &leaseUntil,
		)
	})
	if err != nil {
		return smpp.Principal{}, false, mapError(err)
	}
	if !authenticated {
		if tenantID != nil || principalID != nil || credentialID != nil || brandID != nil || mode != nil ||
			tps != nil || window != nil || allowedClasses != nil || leaseUntil != nil {
			return smpp.Principal{}, false, ErrCorruptRecord
		}
		return smpp.Principal{}, false, nil
	}
	if tenantID == nil || principalID == nil || credentialID == nil || brandID == nil || mode == nil ||
		tps == nil || window == nil || leaseUntil == nil || *tps < 1 || *window < 1 {
		return smpp.Principal{}, false, ErrCorruptRecord
	}
	principal = smpp.Principal{
		DeploymentID: repository.deploymentID, TenantID: *tenantID, PrincipalID: *principalID,
		CredentialID: *credentialID, BrandID: *brandID, ConnectionID: request.ConnectionID,
		Mode: smpp.BindMode(*mode), TPS: uint32(*tps), Window: uint32(*window),
		AllowedClasses: append([]string(nil), allowedClasses...), LeaseUntil: leaseUntil.UTC(),
	}
	if !validPrincipal(principal, request.Mode) {
		return smpp.Principal{}, false, ErrCorruptRecord
	}
	return principal, true, nil
}

func (repository *Repository) RenewBind(ctx context.Context, principal smpp.Principal) (bool, error) {
	if err := repository.validatePrincipal(principal); err != nil {
		return false, err
	}
	var renewed bool
	err := repository.withPrincipal(ctx, principal, func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT iam.smpp_renew_bind($1,$2,$3)`,
			principal.TenantID, principal.CredentialID, principal.ConnectionID).Scan(&renewed)
	})
	return renewed, mapError(err)
}

func (repository *Repository) CloseBind(ctx context.Context, principal smpp.Principal) error {
	if err := repository.validatePrincipal(principal); err != nil {
		return err
	}
	var closed bool
	err := repository.withPrincipal(ctx, principal, func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT iam.smpp_close_bind($1,$2,$3)`,
			principal.TenantID, principal.CredentialID, principal.ConnectionID).Scan(&closed)
	})
	if err != nil {
		return mapError(err)
	}
	if !closed {
		return ErrCorruptRecord
	}
	return nil
}

func (repository *Repository) AuthorizeSubmit(
	ctx context.Context,
	principal smpp.Principal,
	sourceAddress string,
	messageClass string,
) (smpp.SubmitAuthorization, bool, error) {
	if err := repository.validatePrincipal(principal); err != nil || !validSource(sourceAddress) || !allowedClass(principal, messageClass) {
		return smpp.SubmitAuthorization{}, false, ErrInvalidScope
	}
	var authorization smpp.SubmitAuthorization
	var authorized bool
	var headerID, brandID *string
	err := repository.withPrincipal(ctx, principal, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT authorized, header_id, brand_id
			  FROM iam.smpp_authorize_submit($1,$2,$3,$4,$5,$6)
		`, principal.TenantID, principal.PrincipalID, principal.CredentialID,
			principal.ConnectionID, sourceAddress, messageClass).Scan(&authorized, &headerID, &brandID)
	})
	if err != nil {
		return smpp.SubmitAuthorization{}, false, mapError(err)
	}
	if !authorized {
		if headerID != nil || brandID != nil {
			return smpp.SubmitAuthorization{}, false, ErrCorruptRecord
		}
		return smpp.SubmitAuthorization{}, false, nil
	}
	if headerID == nil || brandID == nil || !validUUID(*headerID) || !validUUID(*brandID) {
		return smpp.SubmitAuthorization{}, false, ErrCorruptRecord
	}
	authorization.HeaderID, authorization.BrandID = *headerID, *brandID
	return authorization, true, nil
}

func (repository *Repository) RecordSubmission(
	ctx context.Context,
	principal smpp.Principal,
	messageID string,
	registeredDelivery bool,
) error {
	if err := repository.validatePrincipal(principal); err != nil || !validUUID(messageID) {
		return ErrInvalidScope
	}
	var recorded bool
	err := repository.withPrincipal(ctx, principal, func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT messaging.smpp_record_submission($1,$2,$3,$4,$5)`,
			principal.TenantID, principal.PrincipalID, principal.CredentialID, messageID, registeredDelivery).Scan(&recorded)
	})
	if err != nil {
		return mapError(err)
	}
	if !recorded {
		return ErrCorruptRecord
	}
	return nil
}

func (repository *Repository) ClaimDelivery(
	ctx context.Context,
	principal smpp.Principal,
	sequence uint32,
) (smpp.Delivery, bool, error) {
	if err := repository.validatePrincipal(principal); err != nil || principal.Mode != smpp.BindTransceiver || sequence == 0 || sequence > 0x7fffffff {
		return smpp.Delivery{}, false, ErrInvalidScope
	}
	var delivery smpp.Delivery
	var found bool
	var kind, eventID, messageID, sourceAddress, canonicalStatus *string
	var encryptedSourceRef, encryptedBodyRef, inboundAction *string
	var occurredAt *time.Time
	var returnedSequence, attemptCount *int32
	err := repository.withPrincipal(ctx, principal, func(tx transaction) error {
		return tx.QueryRow(ctx, `
			SELECT found, delivery_kind, event_id, message_id, service_address,
			       canonical_status, provider_occurred_at, encrypted_source_ref,
			       encrypted_body_ref, inbound_action, sequence_number, attempt_count
			  FROM messaging.smpp_claim_delivery_v2($1,$2,$3,$4)
		`, principal.TenantID, principal.CredentialID, principal.ConnectionID, int32(sequence)).Scan(
			&found, &kind, &eventID, &messageID, &sourceAddress, &canonicalStatus,
			&occurredAt, &encryptedSourceRef, &encryptedBodyRef, &inboundAction,
			&returnedSequence, &attemptCount,
		)
	})
	if err != nil {
		return smpp.Delivery{}, false, mapError(err)
	}
	if !found {
		if kind != nil || eventID != nil || messageID != nil || sourceAddress != nil || canonicalStatus != nil || occurredAt != nil || encryptedSourceRef != nil || encryptedBodyRef != nil || inboundAction != nil || returnedSequence != nil || attemptCount != nil {
			return smpp.Delivery{}, false, ErrCorruptRecord
		}
		return smpp.Delivery{}, false, nil
	}
	if kind == nil || eventID == nil || sourceAddress == nil || occurredAt == nil ||
		returnedSequence == nil || attemptCount == nil || *returnedSequence < 1 || *attemptCount < 1 {
		return smpp.Delivery{}, false, ErrCorruptRecord
	}
	delivery = smpp.Delivery{Kind: smpp.DeliveryKind(*kind), EventID: *eventID, SourceAddress: *sourceAddress,
		ProviderOccurredAt: occurredAt.UTC(), Sequence: uint32(*returnedSequence), AttemptCount: uint32(*attemptCount)}
	if delivery.Kind == smpp.DeliveryReceipt {
		if messageID == nil || canonicalStatus == nil || encryptedSourceRef != nil || encryptedBodyRef != nil || inboundAction != nil {
			return smpp.Delivery{}, false, ErrCorruptRecord
		}
		delivery.MessageID = *messageID
		delivery.CanonicalStatus = *canonicalStatus
	} else if delivery.Kind == smpp.DeliveryInbound {
		if messageID != nil || canonicalStatus != nil || encryptedSourceRef == nil || encryptedBodyRef == nil || inboundAction == nil {
			return smpp.Delivery{}, false, ErrCorruptRecord
		}
		delivery.EncryptedSourceRef = *encryptedSourceRef
		delivery.EncryptedBodyRef = *encryptedBodyRef
		delivery.InboundAction = *inboundAction
	} else {
		return smpp.Delivery{}, false, ErrCorruptRecord
	}
	if delivery.Sequence != sequence || !validDelivery(delivery) {
		return smpp.Delivery{}, false, ErrCorruptRecord
	}
	return delivery, true, nil
}

func (repository *Repository) SettleDelivery(
	ctx context.Context,
	principal smpp.Principal,
	delivery smpp.Delivery,
	acknowledged bool,
	sequence uint32,
) error {
	if err := repository.validatePrincipal(principal); err != nil || principal.Mode != smpp.BindTransceiver ||
		!validDelivery(delivery) || sequence == 0 || delivery.Sequence != sequence || sequence > 0x7fffffff {
		return ErrInvalidScope
	}
	var settled bool
	err := repository.withPrincipal(ctx, principal, func(tx transaction) error {
		return tx.QueryRow(ctx, `SELECT messaging.smpp_settle_delivery_v2($1,$2,$3,$4,$5,$6,$7)`,
			principal.TenantID, principal.CredentialID, principal.ConnectionID, string(delivery.Kind),
			delivery.EventID, int32(sequence), acknowledged).Scan(&settled)
	})
	if err != nil {
		return mapError(err)
	}
	if !settled {
		return ErrCorruptRecord
	}
	return nil
}

func (repository *Repository) withPrincipal(ctx context.Context, principal smpp.Principal, callback func(transaction) error) error {
	if ctx == nil || callback == nil {
		return ErrInvalidScope
	}
	return repository.runner.WithinTenant(ctx, postgres.Scope{
		DeploymentID: repository.deploymentID, TenantID: principal.TenantID,
		ActorID: principal.PrincipalID, RequestID: principal.ConnectionID,
	}, callback)
}

func (repository *Repository) validatePrincipal(principal smpp.Principal) error {
	if repository == nil || principal.DeploymentID != repository.deploymentID || !validPrincipal(principal, principal.Mode) {
		return ErrInvalidScope
	}
	return nil
}

func mapError(err error) error {
	if err == nil || errors.Is(err, ErrInvalidScope) || errors.Is(err, ErrCorruptRecord) || errors.Is(err, ErrInvalidConfig) {
		return err
	}
	return ErrUnavailable
}

func validPrincipal(principal smpp.Principal, mode smpp.BindMode) bool {
	if !validUUID(principal.DeploymentID) || !validUUID(principal.TenantID) || !validUUID(principal.PrincipalID) ||
		!validUUID(principal.CredentialID) || !validUUID(principal.BrandID) || !validUUID(principal.ConnectionID) ||
		principal.Mode != mode || (mode != smpp.BindTransmitter && mode != smpp.BindTransceiver) ||
		principal.TPS < 1 || principal.TPS > 100000 || principal.Window < 1 || principal.Window > 10000 ||
		principal.LeaseUntil.IsZero() || len(principal.AllowedClasses) < 1 || len(principal.AllowedClasses) > 3 {
		return false
	}
	seen := map[string]struct{}{}
	for _, class := range principal.AllowedClasses {
		if class != "commercial" && class != "transactional" && class != "otp" {
			return false
		}
		if _, duplicate := seen[class]; duplicate {
			return false
		}
		seen[class] = struct{}{}
	}
	return true
}

func validDelivery(delivery smpp.Delivery) bool {
	if !validUUID(delivery.EventID) || delivery.Sequence == 0 ||
		delivery.AttemptCount < 1 || delivery.AttemptCount > 100 || delivery.ProviderOccurredAt.IsZero() ||
		!validSource(delivery.SourceAddress) {
		return false
	}
	if delivery.Kind == smpp.DeliveryReceipt {
		return validUUID(delivery.MessageID) && delivery.EncryptedSourceRef == "" && delivery.EncryptedBodyRef == "" && delivery.InboundAction == "" &&
			(delivery.CanonicalStatus == "DELIVERED" || delivery.CanonicalStatus == "UNDELIVERED" || delivery.CanonicalStatus == "EXPIRED" || delivery.CanonicalStatus == "REJECTED_BY_PROVIDER")
	}
	return delivery.Kind == smpp.DeliveryInbound && delivery.MessageID == "" && delivery.CanonicalStatus == "" &&
		validReference(delivery.EncryptedSourceRef) && validReference(delivery.EncryptedBodyRef) &&
		(delivery.InboundAction == "message" || delivery.InboundAction == "ret")
}

func validReference(value string) bool {
	return len(value) >= 9 && len(value) <= 512 &&
		(strings.HasPrefix(value, "enc://") || strings.HasPrefix(value, "vault://")) &&
		!strings.ContainsAny(value, " \t\r\n\x00")
}

func validSystemID(value string) bool {
	return len(value) >= 3 && len(value) <= smpp.MaxSystemIDBytes && safeOpaque(value)
}

func validPassword(value []byte) bool {
	if len(value) < 8 || len(value) > smpp.MaxPasswordBytes || !utf8.Valid(value) {
		return false
	}
	for _, character := range value {
		if character == 0 || character == '\r' || character == '\n' {
			return false
		}
	}
	return true
}

func validRemoteIP(value net.IP) bool {
	return value != nil && value.To16() != nil && !value.IsUnspecified()
}

func validSource(value string) bool {
	if len(value) < 3 || len(value) > 11 {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}

func allowedClass(principal smpp.Principal, value string) bool {
	for _, class := range principal.AllowedClasses {
		if class == value {
			return true
		}
	}
	return false
}

func safeOpaque(value string) bool {
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character)) {
			return false
		}
	}
	return true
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

var _ smpp.Repository = (*Repository)(nil)
