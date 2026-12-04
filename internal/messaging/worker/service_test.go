package worker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

var serviceTestNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

const (
	serviceDeployment = "30000000-0000-4000-8000-000000000001"
	serviceTenant     = "40000000-0000-4000-8000-00000000000a"
	servicePrincipal  = "50000000-0000-4000-8000-00000000000a"
	serviceRequest    = "a0000000-0000-4000-8000-000000000001"
	serviceBrand      = "a0000000-0000-4000-8000-000000000002"
	serviceHeader     = "a0000000-0000-4000-8000-000000000003"
)

type fixedClock struct{ at time.Time }

func (clock fixedClock) Now() time.Time { return clock.at }

type sequenceIDs struct{ next atomic.Uint64 }

func (ids *sequenceIDs) NewID() (string, error) {
	value := ids.next.Add(1)
	return fmt.Sprintf("a1000000-0000-4000-8000-%012x", value), nil
}

type consentFake struct{}

type sendGateFake struct {
	err     error
	calls   atomic.Int32
	request SendGateRequest
}

func (gate *sendGateFake) Authorize(_ context.Context, request SendGateRequest) error {
	gate.calls.Add(1)
	gate.request = request
	return gate.err
}

func (consentFake) Check(_ context.Context, _ Identity, e164 string, _ messaging.ServerMessageClass) (ConsentDisposition, error) {
	if strings.HasSuffix(e164, "2222222") {
		return ConsentRET, nil
	}
	return ConsentAllowed, nil
}

type quoteFake struct{ class messaging.ServerMessageClass }

func (quote *quoteFake) Quote(_ context.Context, _ Identity, body string, variables map[string]string, class messaging.ServerMessageClass) (messaging.Quote, error) {
	quote.class = class
	return messaging.RenderAndQuote(body, variables, messaging.RouteQuotePolicy{
		RouteID: "route-primary", PriceVersion: "price-v1", UnitPriceMinor: 7,
		Currency: "TRY", Limits: smsencoding.DefaultLimits(),
	})
}

type balanceFake struct {
	authorized bool
	calls      atomic.Int32
	amount     int64
}

func (balance *balanceFake) Authorize(_ context.Context, _ Identity, amount int64, currency, quoteHash string) (bool, error) {
	balance.calls.Add(1)
	balance.amount = amount
	if currency != "TRY" || len(quoteHash) != 64 {
		return false, ErrUnavailable
	}
	return balance.authorized, nil
}

type protectionFake struct{ calls atomic.Int32 }

func (protector *protectionFake) Protect(_ context.Context, _ Identity, destination, body string) (ProtectedPayload, error) {
	protector.calls.Add(1)
	digest := sha256.Sum256([]byte(destination))
	if destination == "" || body == "" {
		return ProtectedPayload{}, ErrUnavailable
	}
	return ProtectedPayload{DestinationToken: digest,
		EncryptedDestinationRef: "enc://phase3/destination/ref",
		EncryptedBodyRef:        "enc://phase3/body/ref"}, nil
}

type repositoryFake struct {
	calls   atomic.Int32
	command PersistCommand
}

func (repository *repositoryFake) Accept(_ context.Context, command PersistCommand) (Response, bool, error) {
	repository.calls.Add(1)
	repository.command = command
	return command.Response, false, nil
}

func newServiceForTest(t *testing.T, authorized bool) (*Service, *quoteFake, *balanceFake, *protectionFake, *repositoryFake) {
	t.Helper()
	quotes := &quoteFake{}
	balance := &balanceFake{authorized: authorized}
	protector := &protectionFake{}
	repository := &repositoryFake{}
	service, err := NewService(&sendGateFake{}, consentFake{}, quotes, balance, protector, &sequenceIDs{}, fixedClock{serviceTestNow}, repository)
	if err != nil {
		t.Fatal(err)
	}
	return service, quotes, balance, protector, repository
}

func TestSendGateIsSharedByRESTAndSMPPAndRunsBeforeSideEffects(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		endpoint string
	}{{name: "rest"}, {name: "smpp", endpoint: "smpp"}} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			gate := &sendGateFake{err: ErrHeaderNotApproved}
			balance := &balanceFake{authorized: true}
			protector := &protectionFake{}
			repository := &repositoryFake{}
			service, err := NewService(gate, consentFake{}, &quoteFake{}, balance, protector,
				&sequenceIDs{}, fixedClock{serviceTestNow}, repository)
			if err != nil {
				t.Fatal(err)
			}
			command := submitCommand()
			command.Endpoint = test.endpoint
			_, _, err = service.Submit(context.Background(), command)
			if !errors.Is(err, ErrHeaderNotApproved) {
				t.Fatalf("endpoint=%q error=%v", test.endpoint, err)
			}
			if gate.calls.Load() != 1 || gate.request.Identity != command.Identity ||
				gate.request.BrandID != command.Submission.BrandID || gate.request.HeaderID != command.Submission.HeaderID ||
				gate.request.Class != messaging.ServerClassCommercial {
				t.Fatalf("endpoint=%q gate calls=%d request=%#v", test.endpoint, gate.calls.Load(), gate.request)
			}
			if balance.calls.Load() != 0 || protector.calls.Load() != 0 || repository.calls.Load() != 0 {
				t.Fatalf("endpoint=%q side effects balance=%d protect=%d repo=%d", test.endpoint,
					balance.calls.Load(), protector.calls.Load(), repository.calls.Load())
			}
		})
	}
}

func TestSendGateUnknownFailureIsTypedUnavailable(t *testing.T) {
	t.Parallel()
	gate := &sendGateFake{err: errors.New("repository detail")}
	service, err := NewService(gate, consentFake{}, &quoteFake{}, &balanceFake{authorized: true},
		&protectionFake{}, &sequenceIDs{}, fixedClock{serviceTestNow}, &repositoryFake{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = service.Submit(context.Background(), submitCommand()); !errors.Is(err, ErrSendGateUnavailable) {
		t.Fatalf("unknown gate failure leaked: %v", err)
	}
}

func TestServiceRequiresSendGate(t *testing.T) {
	t.Parallel()
	if _, err := NewService(nil, consentFake{}, &quoteFake{}, &balanceFake{authorized: true},
		&protectionFake{}, &sequenceIDs{}, fixedClock{serviceTestNow}, &repositoryFake{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil send gate error=%v", err)
	}
}

func submitCommand() SubmitCommand {
	return SubmitCommand{Identity: Identity{DeploymentID: serviceDeployment, TenantID: serviceTenant,
		PrincipalID: servicePrincipal, RequestID: serviceRequest}, IdempotencyKey: "idem-phase3-1",
		Submission: Submission{BrandID: serviceBrand, HeaderID: serviceHeader, MessageClass: "otp",
			Body: strings.Repeat("A", 161), Recipients: []RecipientInput{
				{MSISDN: "invalid"},
				{MSISDN: "+905552222222"},
				{MSISDN: "+905551111111"},
			}},
	}
}

func TestSubmissionRejectsInvalidAndRETButDurablyAcceptsValidSubset(t *testing.T) {
	t.Parallel()
	service, quotes, balance, protector, repository := newServiceForTest(t, true)
	response, replayed, err := service.Submit(context.Background(), submitCommand())
	if err != nil || replayed {
		t.Fatalf("submit: replay=%v err=%v", replayed, err)
	}
	if response.AcceptedCount != 1 || response.RejectedCount != 2 || response.Items[0].Status != "rejected" ||
		response.Items[1].Rejection == nil || response.Items[1].Rejection.Code != "RECIPIENT_OPTED_OUT" ||
		response.Items[2].Status != "accepted" {
		t.Fatalf("unexpected response: %#v", response)
	}
	if quotes.class != messaging.ServerClassCommercial {
		t.Fatalf("caller-controlled otp classification was trusted: %s", quotes.class)
	}
	if balance.calls.Load() != 1 || balance.amount != 14 || protector.calls.Load() != 1 || repository.calls.Load() != 1 {
		t.Fatalf("ports balance=%d amount=%d protect=%d repo=%d", balance.calls.Load(), balance.amount, protector.calls.Load(), repository.calls.Load())
	}
	command := repository.command
	if command.Response.AcceptedCount != 1 || len(command.Recipients) != 3 || command.MessageClass != "commercial" {
		t.Fatalf("unexpected persistence command: %#v", command)
	}
	for _, recipient := range command.Recipients {
		if strings.Contains(string(recipient.OutboxPayload), "+90555") || strings.Contains(recipient.EncryptedBodyRef, strings.Repeat("A", 10)) {
			t.Fatal("plaintext leaked into durable persistence command")
		}
	}
}

func TestInsufficientBalanceProtectsAndPersistsNothing(t *testing.T) {
	t.Parallel()
	service, _, balance, protector, repository := newServiceForTest(t, false)
	_, _, err := service.Submit(context.Background(), submitCommand())
	if err != ErrInsufficientBalance {
		t.Fatalf("expected insufficient balance, got %v", err)
	}
	if balance.calls.Load() != 1 || protector.calls.Load() != 0 || repository.calls.Load() != 0 {
		t.Fatalf("side effects occurred: balance=%d protect=%d repo=%d", balance.calls.Load(), protector.calls.Load(), repository.calls.Load())
	}
}

func TestSubmissionRejectsMoreThanOneThousandBeforePorts(t *testing.T) {
	t.Parallel()
	service, _, balance, protector, repository := newServiceForTest(t, true)
	command := submitCommand()
	command.Submission.Recipients = make([]RecipientInput, 1001)
	if _, _, err := service.Submit(context.Background(), command); err != ErrInvalidRequest {
		t.Fatalf("expected invalid request, got %v", err)
	}
	if balance.calls.Load()+protector.calls.Load()+repository.calls.Load() != 0 {
		t.Fatal("oversized request reached side-effect ports")
	}
}

func TestSubmitUsesClosedTransportSpecificIdempotencyNamespaces(t *testing.T) {
	t.Parallel()
	rest, _, _, _, restRepository := newServiceForTest(t, true)
	if _, _, err := rest.Submit(context.Background(), submitCommand()); err != nil {
		t.Fatalf("REST submit: %v", err)
	}
	if restRepository.command.Endpoint != "/v1/messages" {
		t.Fatalf("REST endpoint = %q", restRepository.command.Endpoint)
	}

	smpp, _, _, _, smppRepository := newServiceForTest(t, true)
	smppCommand := submitCommand()
	smppCommand.Endpoint = "smpp"
	if _, _, err := smpp.Submit(context.Background(), smppCommand); err != nil {
		t.Fatalf("SMPP submit: %v", err)
	}
	if smppRepository.command.Endpoint != "/smpp/submit_sm" ||
		smppRepository.command.RequestHash == restRepository.command.RequestHash {
		t.Fatalf("transport namespace was not separated: %#v", smppRepository.command)
	}

	rejected, _, _, _, rejectedRepository := newServiceForTest(t, true)
	rejectedCommand := submitCommand()
	rejectedCommand.Endpoint = "/caller/controlled"
	if _, _, err := rejected.Submit(context.Background(), rejectedCommand); err != ErrInvalidRequest {
		t.Fatalf("arbitrary endpoint error = %v", err)
	}
	if rejectedRepository.calls.Load() != 0 {
		t.Fatal("arbitrary endpoint reached persistence")
	}
}
