package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	gateDeployment = "10000000-0000-4000-8000-000000000001"
	gateTenant     = "20000000-0000-4000-8000-000000000001"
	gateActor      = "30000000-0000-4000-8000-000000000001"
	gateRequestID  = "40000000-0000-4000-8000-000000000001"
	gateBrand      = "50000000-0000-4000-8000-000000000001"
	gateHeader     = "60000000-0000-4000-8000-000000000001"
)

type gateRow struct {
	decision string
	err      error
}

func (row gateRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 1 {
		return errors.New("unexpected send-gate scan shape")
	}
	destination, ok := destinations[0].(*string)
	if !ok {
		return errors.New("unexpected send-gate destination")
	}
	*destination = row.decision
	return nil
}

type gateDB struct {
	query string
	args  []any
	row   gateRow
}

func (*gateDB) Query(context.Context, string, ...any) (Rows, error) {
	return nil, errors.New("send gate must use one bounded row query")
}

func (database *gateDB) QueryRow(_ context.Context, query string, arguments ...any) Row {
	database.query = query
	database.args = append([]any(nil), arguments...)
	return database.row
}

type gateTransactor struct {
	database *gateDB
	scope    platformpostgres.Scope
	calls    int
	err      error
}

func (transactions *gateTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transactions.calls++
	transactions.scope = scope
	if transactions.err != nil {
		return transactions.err
	}
	return callback(transactions.database)
}

type gateBrandAuthority struct {
	authorized bool
	err        error
	calls      int
	identity   worker.Identity
	brandID    string
}

func (authority *gateBrandAuthority) AuthorizeBrand(
	_ context.Context,
	identity worker.Identity,
	brandID string,
) (bool, error) {
	authority.calls++
	authority.identity = identity
	authority.brandID = brandID
	return authority.authorized, authority.err
}

func allowedBrandAuthority() *gateBrandAuthority {
	return &gateBrandAuthority{authorized: true}
}

func TestSendGateConfigAndRequestValidationFailClosedBeforePostgres(t *testing.T) {
	t.Parallel()
	authority := allowedBrandAuthority()
	config := SendGateConfig{DeploymentID: gateDeployment, Brands: authority}
	if _, err := NewSendGate(nil, config); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil pool config error = %v", err)
	}
	if _, err := NewSendGateWithTransactor(nil, config); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil transactor config error = %v", err)
	}
	transactions := &gateTransactor{database: &gateDB{row: gateRow{decision: "allowed"}}}
	invalidDeployment := config
	invalidDeployment.DeploymentID = "not-a-uuid"
	if _, err := NewSendGateWithTransactor(transactions, invalidDeployment); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid deployment config error = %v", err)
	}
	if _, err := NewSendGateWithTransactor(transactions, SendGateConfig{DeploymentID: gateDeployment}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing brand authority config error = %v", err)
	}
	gate, err := NewSendGateWithTransactor(transactions, config)
	if err != nil {
		t.Fatal(err)
	}

	invalid := validSendGateRequest()
	invalid.Identity.DeploymentID = "10000000-0000-4000-8000-000000000002"
	if err := gate.Authorize(context.Background(), invalid); !errors.Is(err, worker.ErrSendGateUnavailable) {
		t.Fatalf("cross-deployment request error = %v", err)
	}
	invalid = validSendGateRequest()
	invalid.BrandID = "50000000-0000-4000-8000-000000000001\r\n"
	if err := gate.Authorize(context.Background(), invalid); !errors.Is(err, worker.ErrSendGateUnavailable) {
		t.Fatalf("malformed brand request error = %v", err)
	}
	invalid = validSendGateRequest()
	invalid.Class = messaging.ServerMessageClass("forged")
	if err := gate.Authorize(context.Background(), invalid); !errors.Is(err, worker.ErrSendGateUnavailable) {
		t.Fatalf("forged class request error = %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := gate.Authorize(cancelled, validSendGateRequest()); !errors.Is(err, worker.ErrSendGateUnavailable) {
		t.Fatalf("cancelled context error = %v", err)
	}
	if transactions.calls != 0 {
		t.Fatalf("invalid request reached PostgreSQL %d times", transactions.calls)
	}
	if authority.calls != 0 {
		t.Fatalf("invalid request reached brand authority %d times", authority.calls)
	}
}

func TestSendGateUsesOneScopedAuthoritativeQuery(t *testing.T) {
	t.Parallel()
	database := &gateDB{row: gateRow{decision: "allowed"}}
	transactions := &gateTransactor{database: database}
	authority := allowedBrandAuthority()
	gate, err := NewSendGateWithTransactor(transactions, SendGateConfig{
		DeploymentID: gateDeployment, Brands: authority,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := gate.Authorize(context.Background(), validSendGateRequest()); err != nil {
		t.Fatal(err)
	}
	if authority.calls != 1 || authority.identity != validSendGateRequest().Identity || authority.brandID != gateBrand {
		t.Fatalf("brand authority call = calls %d identity %#v brand %q", authority.calls, authority.identity, authority.brandID)
	}
	expectedScope := platformpostgres.Scope{
		DeploymentID: gateDeployment, TenantID: gateTenant,
		ActorID: gateActor, RequestID: gateRequestID,
	}
	if transactions.calls != 1 || transactions.scope != expectedScope {
		t.Fatalf("tenant transaction = calls %d scope %#v", transactions.calls, transactions.scope)
	}
	for _, required := range []string{
		"onboarding.applications", "onboarding.contracts", "compliance.sender_headers",
		"application.deployment_id = $1", "application.tenant_id = $2",
		"contract.deployment_id = $1", "contract.tenant_id = $2",
		"header.deployment_id = $1", "header.tenant_id = $2", "header.id = $3",
		"contract.valid_from <= statement_timestamp()",
		"contract.valid_until > statement_timestamp()",
	} {
		if !strings.Contains(database.query, required) {
			t.Fatalf("authoritative query is missing %q: %s", required, database.query)
		}
	}
	if len(database.args) != 3 || database.args[0] != gateDeployment ||
		database.args[1] != gateTenant || database.args[2] != gateHeader {
		t.Fatalf("query arguments are not exact and parameterized: %#v", database.args)
	}
}

func TestSendGateBrandAuthorityDenialAndFailureNeverReachPostgres(t *testing.T) {
	t.Parallel()
	sensitive := errors.New("sensitive brand authority failure")
	tests := []struct {
		name        string
		authority   *gateBrandAuthority
		brandID     string
		expected    error
		mustNotLeak error
	}{
		{
			name: "cross-brand denial", authority: &gateBrandAuthority{},
			brandID: "50000000-0000-4000-8000-000000000002", expected: worker.ErrHeaderNotApproved,
		},
		{
			name: "authority unavailable", authority: &gateBrandAuthority{authorized: true, err: sensitive},
			brandID: gateBrand, expected: worker.ErrSendGateUnavailable, mustNotLeak: sensitive,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			transactions := &gateTransactor{database: &gateDB{row: gateRow{decision: "allowed"}}}
			gate, err := NewSendGateWithTransactor(transactions, SendGateConfig{
				DeploymentID: gateDeployment, Brands: test.authority,
			})
			if err != nil {
				t.Fatal(err)
			}
			request := validSendGateRequest()
			request.BrandID = test.brandID
			err = gate.Authorize(context.Background(), request)
			if !errors.Is(err, test.expected) || (test.mustNotLeak != nil && errors.Is(err, test.mustNotLeak)) {
				t.Fatalf("brand authority error = %v, want %v without %v", err, test.expected, test.mustNotLeak)
			}
			if test.authority.calls != 1 || test.authority.brandID != test.brandID {
				t.Fatalf("brand authority call = calls %d brand %q", test.authority.calls, test.authority.brandID)
			}
			if transactions.calls != 0 {
				t.Fatalf("denied brand reached PostgreSQL %d times", transactions.calls)
			}
		})
	}
}

func TestSendGateMapsOnlyClosedDecisionsAndHidesStoreErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		decision string
		expected error
	}{
		{name: "allowed", decision: "allowed"},
		{name: "onboarding", decision: "onboarding_incomplete", expected: worker.ErrOnboardingIncomplete},
		{name: "contract", decision: "contract_inactive", expected: worker.ErrContractInactive},
		{name: "header", decision: "header_not_approved", expected: worker.ErrHeaderNotApproved},
		{name: "unknown", decision: "new_unreviewed_decision", expected: worker.ErrSendGateUnavailable},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			transactions := &gateTransactor{database: &gateDB{row: gateRow{decision: test.decision}}}
			gate, err := NewSendGateWithTransactor(transactions, SendGateConfig{DeploymentID: gateDeployment, Brands: allowedBrandAuthority()})
			if err != nil {
				t.Fatal(err)
			}
			err = gate.Authorize(context.Background(), validSendGateRequest())
			if test.expected == nil && err != nil {
				t.Fatalf("allowed decision error = %v", err)
			}
			if test.expected != nil && !errors.Is(err, test.expected) {
				t.Fatalf("decision %q error = %v, want %v", test.decision, err, test.expected)
			}
		})
	}

	storeFailure := errors.New("sensitive PostgreSQL failure")
	transactions := &gateTransactor{
		database: &gateDB{row: gateRow{decision: "allowed"}}, err: storeFailure,
	}
	gate, err := NewSendGateWithTransactor(transactions, SendGateConfig{DeploymentID: gateDeployment, Brands: allowedBrandAuthority()})
	if err != nil {
		t.Fatal(err)
	}
	if err = gate.Authorize(context.Background(), validSendGateRequest()); !errors.Is(err, worker.ErrSendGateUnavailable) || errors.Is(err, storeFailure) {
		t.Fatalf("store error leaked or was not normalized: %v", err)
	}
}

func validSendGateRequest() worker.SendGateRequest {
	return worker.SendGateRequest{
		Identity: worker.Identity{
			DeploymentID: gateDeployment, TenantID: gateTenant,
			PrincipalID: gateActor, RequestID: gateRequestID,
		},
		BrandID: gateBrand, HeaderID: gateHeader, Class: messaging.ServerClassCommercial,
	}
}
