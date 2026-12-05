package genericsmpp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

const (
	testProviderID = "generic-smpp-primary"
	testMessageID  = "50000000-0000-4000-8000-000000000001"
	testAttemptID  = "60000000-0000-4000-8000-000000000001"
)

var testNow = time.Date(2026, 8, 24, 15, 0, 0, 0, time.UTC)

type adapterSecrets map[string][]byte

func (secrets adapterSecrets) ReadSecret(_ context.Context, reference string) ([]byte, error) {
	value, ok := secrets[reference]
	if !ok {
		return nil, errors.New("secret absent")
	}
	return append([]byte(nil), value...), nil
}

type noopInbound struct{}

func (noopInbound) HandleDelivery(context.Context, smppclient.InboundPDU) error { return nil }

type adapterPayloads struct {
	mu      sync.Mutex
	parts   int
	last    Payload
	failure error
}

func (payloads *adapterPayloads) Resolve(_ context.Context, _ provider.DispatchAttempt) (Payload, error) {
	payloads.mu.Lock()
	defer payloads.mu.Unlock()
	if payloads.failure != nil {
		return Payload{}, payloads.failure
	}
	parts := make([]Part, payloads.parts)
	for index := range parts {
		parts[index] = Part{Body: []byte("hello"), DataCoding: 0}
		if payloads.parts > 1 {
			parts[index].ESMClass = 0x40
		}
	}
	payloads.last = Payload{
		SourceAddress: []byte("SMSBRAND"), DestinationAddress: []byte("+905551112233"), Parts: parts,
	}
	return payloads.last, nil
}

func (payloads *adapterPayloads) zeroed() bool {
	payloads.mu.Lock()
	defer payloads.mu.Unlock()
	if !allZero(payloads.last.SourceAddress) || !allZero(payloads.last.DestinationAddress) {
		return false
	}
	for _, part := range payloads.last.Parts {
		if !allZero(part.Body) {
			return false
		}
	}
	return len(payloads.last.Parts) > 0
}

type partRecords struct {
	mu      sync.Mutex
	records []string
}

func (records *partRecords) RecordProviderPart(
	_ context.Context, _ provider.DispatchAttempt, index, total uint32, raw, normalized string,
) error {
	records.mu.Lock()
	defer records.mu.Unlock()
	records.records = append(records.records, strconv.FormatUint(uint64(index), 10)+"/"+
		strconv.FormatUint(uint64(total), 10)+":"+raw+":"+normalized)
	return nil
}

type adapterFixture struct {
	t        *testing.T
	listener net.Listener
	status   uint32
	drop     bool

	mu      sync.Mutex
	submits int
	closed  chan struct{}
}

func newAdapterFixture(t *testing.T, status uint32, drop bool) *adapterFixture {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fixture := &adapterFixture{t: t, listener: listener, status: status, drop: drop, closed: make(chan struct{})}
	go fixture.accept()
	t.Cleanup(fixture.close)
	return fixture
}

func (fixture *adapterFixture) accept() {
	defer close(fixture.closed)
	for {
		connection, err := fixture.listener.Accept()
		if err != nil {
			return
		}
		go fixture.serve(connection)
	}
}

func (fixture *adapterFixture) serve(connection net.Conn) {
	defer connection.Close()
	bind, err := smpp.ReadPDU(connection, smpp.DefaultMaxPDUBytes)
	if err != nil || bind.CommandID != smpp.CommandBindTransceiver {
		return
	}
	clearBytes(bind.Body)
	_ = smpp.WritePDU(connection, smpp.PDU{
		CommandID: smpp.CommandBindTransceiverResp, Sequence: bind.Sequence, Body: []byte("fixture\x00"),
	}, smpp.DefaultMaxPDUBytes)
	for {
		request, readErr := smpp.ReadPDU(connection, smpp.DefaultMaxPDUBytes)
		if readErr != nil {
			return
		}
		clearBytes(request.Body)
		switch request.CommandID {
		case smpp.CommandSubmitSM:
			fixture.mu.Lock()
			fixture.submits++
			number := fixture.submits
			fixture.mu.Unlock()
			if fixture.drop {
				return
			}
			body := []byte(nil)
			if fixture.status == smppclient.StatusOK {
				body = []byte("000" + strconv.Itoa(number) + "\x00")
			}
			_ = smpp.WritePDU(connection, smpp.PDU{
				CommandID: smpp.CommandSubmitSMResp, CommandStatus: fixture.status,
				Sequence: request.Sequence, Body: body,
			}, smpp.DefaultMaxPDUBytes)
		case smpp.CommandEnquireLink:
			_ = smpp.WritePDU(connection, smpp.PDU{CommandID: smpp.CommandEnquireLinkResp, Sequence: request.Sequence}, smpp.DefaultMaxPDUBytes)
		case smpp.CommandUnbind:
			_ = smpp.WritePDU(connection, smpp.PDU{CommandID: smpp.CommandUnbindResp, Sequence: request.Sequence}, smpp.DefaultMaxPDUBytes)
			return
		default:
			return
		}
	}
}

func (fixture *adapterFixture) endpoint() string { return fixture.listener.Addr().String() }

func (fixture *adapterFixture) submitCount() int {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.submits
}

func (fixture *adapterFixture) close() {
	_ = fixture.listener.Close()
	select {
	case <-fixture.closed:
	case <-time.After(time.Second):
	}
}

func testCapabilities(mode provider.ConcatMode) provider.Capabilities {
	return provider.Capabilities{
		SupportsAlphaSender: true, SupportsConcat: true, ConcatMode: mode,
		SupportsUCS2: true, SupportsDLR: true, SupportsMO: true, MaxTPS: 500,
		SupportedCountries: []string{"TR", "US"},
		SupportedMessageClasses: []provider.MessageClass{
			provider.ClassCommercial, provider.ClassTransactional, provider.ClassOTP,
		},
	}
}

func testAdapterConfig(fixture *adapterFixture, payloads *adapterPayloads) Config {
	endpoint := fixture.endpoint()
	return Config{
		ProviderID: testProviderID, Capabilities: testCapabilities(provider.ConcatProviderManaged),
		Payloads: payloads, Now: func() time.Time { return testNow },
		Transport: smppclient.Config{
			Endpoint: endpoint, AllowedEndpoints: []string{endpoint}, AllowLocalFixture: true,
			SystemIDRef: "system-id-ref", PasswordRef: "password-ref",
			Secrets: adapterSecrets{"system-id-ref": []byte("system01"), "password-ref": []byte("pass1234")},
			Inbound: noopInbound{}, InitialWindow: 2, MaxWindow: 8, MaxTPS: 10_000,
			DialTimeout: 200 * time.Millisecond, OperationTimeout: 300 * time.Millisecond,
			EnquireInterval: time.Second, EnquireTimeout: 100 * time.Millisecond,
			ReconnectMin: 10 * time.Millisecond, ReconnectMax: 20 * time.Millisecond,
			ThrottleDelay: 100 * time.Millisecond,
		},
	}
}

func validMeta(effect bool) core.RequestMeta {
	meta := core.RequestMeta{
		TenantID: "tenant_synthetic", AggregateID: testMessageID,
		RequestHash: core.HashCanonical("generic-smpp", testMessageID),
	}
	if effect {
		meta.IdempotencyKey = "fixture-fixture-00000001"
	}
	return meta
}

func validAttempt(units uint32) provider.DispatchAttempt {
	return provider.DispatchAttempt{
		Meta: validMeta(true), DeploymentID: "deployment-primary", DeploymentEpoch: 7,
		MessageID: testMessageID, AttemptID: testAttemptID, RouteID: "route-generic-smpp",
		ProviderID: testProviderID, DuplicatePolicy: provider.PreferNoDuplicate,
		Message: provider.NormalizedMessage{
			MessageID: testMessageID, Class: provider.ClassTransactional,
			DestinationToken: "destination_token", EncryptedDestinationRef: "cipher_destination_ref",
			EncryptedBodyRef: "cipher_body_ref", Encoding: provider.EncodingGSM7, EncodedUnits: units,
		},
	}
}

func TestPADQuoteSubmitHealthDLRAndMO(t *testing.T) {
	fixture := newAdapterFixture(t, smppclient.StatusOK, false)
	payloads := &adapterPayloads{parts: 1}
	adapter, err := New(testAdapterConfig(fixture, payloads))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adapter.Close() })

	quote, err := adapter.Quote(context.Background(), provider.QuoteRequest{
		Meta: validMeta(false), DeploymentID: "deployment-primary",
		Message: provider.NormalizedMessage{
			MessageID: testMessageID, DestinationToken: "destination_token",
			EncryptedDestinationRef: "cipher_destination_ref", EncryptedBodyRef: "cipher_body_ref",
			Encoding: provider.EncodingGSM7, EncodedUnits: 161,
		},
		Route: provider.Route{RouteID: "route-generic-smpp", ProviderID: testProviderID,
			UnitPrice: core.Money{Amount: "0.012345", Currency: "USD"}},
	})
	if err != nil || quote.Segments != 2 || quote.Amount.Amount != "0.02469" || quote.CapabilitySnapshot == "" {
		t.Fatalf("quote=%#v err=%v", quote, err)
	}
	submit, err := adapter.Submit(context.Background(), validAttempt(5))
	if err != nil || submit.Outcome != provider.SubmitAccepted ||
		submit.ProviderMessageIDRaw != "0001" || submit.ProviderMessageIDNormalized != "1" || submit.EvidenceRef == "" {
		t.Fatalf("submit=%#v err=%v", submit, err)
	}
	if !payloads.zeroed() {
		t.Fatal("resolved plaintext buffers were not zeroed")
	}
	health, err := adapter.Health(context.Background(), provider.HealthRequest{Meta: validMeta(false)})
	if err != nil || health.Status != provider.HealthHealthy || health.CircuitState != provider.CircuitClosed || health.AvailableTPS == 0 {
		t.Fatalf("health=%#v err=%v", health, err)
	}

	delivery, err := adapter.ParseDeliveryReport(context.Background(), provider.RawDelivery{
		Meta: validMeta(false), EventID: "event-1", ProviderID: testProviderID,
		ProviderMessageIDRaw: "0x0001", RawStatus: "DELIVRD",
		ProviderOccurredAt: testNow.Add(time.Minute), ReceivedAt: testNow.Add(2 * time.Minute),
		EvidenceRef: "evidence://fixture/dlr/1",
	})
	if err != nil || delivery.Status != provider.DeliveryDelivered || delivery.ProviderMessageIDNormalized != "1" {
		t.Fatalf("delivery=%#v err=%v", delivery, err)
	}
	inbound, err := adapter.ParseInbound(context.Background(), provider.RawInbound{
		Meta: validMeta(false), ProviderID: testProviderID, InboundID: "inbound-1", ShortCode: "4609",
		SourceToken: "source_token", EncryptedSourceRef: "cipher_source", EncryptedBodyRef: "cipher_body",
		RawAction: "İPTAL", ReceivedAt: testNow,
	})
	if err != nil || inbound.Action != provider.InboundRET {
		t.Fatalf("inbound=%#v err=%v", inbound, err)
	}
	first, err := adapter.Capabilities(context.Background(), provider.CapabilitiesRequest{Meta: validMeta(false)})
	if err != nil {
		t.Fatal(err)
	}
	first.SupportedCountries[0] = "XX"
	second, _ := adapter.Capabilities(context.Background(), provider.CapabilitiesRequest{Meta: validMeta(false)})
	if second.SupportedCountries[0] != "TR" {
		t.Fatal("capabilities leaked mutable backing storage")
	}
}

func TestCanonicalStatusMappingsAndAmbiguity(t *testing.T) {
	tests := []struct {
		name      string
		status    uint32
		drop      bool
		outcome   provider.SubmitOutcome
		code      string
		ambiguous bool
		retryable bool
	}{
		{"invalid destination", smppclient.StatusInvalidDest, false, provider.SubmitRejected, provider.ErrorPermanentInvalidDestination, false, false},
		{"sender rejected", smppclient.StatusInvalidSource, false, provider.SubmitRejected, provider.ErrorPermanentSenderRejected, false, false},
		{"queue full", smppclient.StatusQueueFull, false, provider.SubmitRetryableFailure, provider.ErrorTemporaryQueueFull, false, true},
		{"throttled", smppclient.StatusThrottled, false, provider.SubmitRetryableFailure, provider.ErrorTemporaryThrottled, false, true},
		{"mapping gap", 0xfeed, false, provider.SubmitRejected, provider.ErrorUnknownProvider, false, false},
		{"drop after write", 0, true, provider.SubmitUnknown, provider.ErrorTemporaryConnectionLost, true, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdapterFixture(t, test.status, test.drop)
			adapter, err := New(testAdapterConfig(fixture, &adapterPayloads{parts: 1}))
			if err != nil {
				t.Fatal(err)
			}
			defer adapter.Close()
			result, submitErr := adapter.Submit(context.Background(), validAttempt(5))
			var adapterErr *core.AdapterError
			if !errors.As(submitErr, &adapterErr) || result.Outcome != test.outcome ||
				adapterErr.Code != test.code || adapterErr.Ambiguous != test.ambiguous || adapterErr.Retryable != test.retryable {
				t.Fatalf("result=%#v error=%#v", result, submitErr)
			}
			if test.drop && (result.ReconciliationAfter.IsZero() || fixture.submitCount() != 1) {
				t.Fatalf("ambiguous outcome authorised retry: result=%#v submits=%d", result, fixture.submitCount())
			}
		})
	}
}

func TestMultipartRequiresDurablePartRecording(t *testing.T) {
	fixture := newAdapterFixture(t, smppclient.StatusOK, false)
	payloads := &adapterPayloads{parts: 2}
	records := &partRecords{}
	config := testAdapterConfig(fixture, payloads)
	config.Capabilities = testCapabilities(provider.ConcatUDH)
	config.Parts = records
	adapter, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	result, err := adapter.Submit(context.Background(), validAttempt(161))
	if err != nil || result.Outcome != provider.SubmitAccepted || result.ProviderMessageIDNormalized != "1" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	records.mu.Lock()
	defer records.mu.Unlock()
	if len(records.records) != 2 || records.records[0] != "1/2:0001:1" || records.records[1] != "2/2:0002:2" {
		t.Fatalf("part records=%#v", records.records)
	}
	if fixture.submitCount() != 2 || !payloads.zeroed() {
		t.Fatalf("multipart effects=%d zeroed=%v", fixture.submitCount(), payloads.zeroed())
	}
}

func TestCredentialFailureOccursBeforeSubmitAndDoesNotExposeSecret(t *testing.T) {
	fixture := newAdapterFixture(t, smppclient.StatusOK, false)
	config := testAdapterConfig(fixture, &adapterPayloads{parts: 1})
	config.Transport.Secrets = adapterSecrets{}
	adapter, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	result, submitErr := adapter.Submit(context.Background(), validAttempt(5))
	var adapterErr *core.AdapterError
	if !errors.As(submitErr, &adapterErr) || adapterErr.Code != provider.ErrorAuthenticationFailed ||
		result.Outcome != provider.SubmitRejected || fixture.submitCount() != 0 ||
		submitErr.Error() != "integration adapter: AUTHENTICATION_FAILED" {
		t.Fatalf("result=%#v error=%#v submits=%d", result, submitErr, fixture.submitCount())
	}
}

func TestAllowedTenantIDEnforcesSingleTenantOutbound(t *testing.T) {
	const (
		tenantA = "a0000000-0000-4000-8000-00000000000a"
		tenantB = "a0000000-0000-4000-8000-00000000000b"
	)
	fixture := newAdapterFixture(t, smppclient.StatusOK, false)
	config := testAdapterConfig(fixture, &adapterPayloads{parts: 1})
	config.AllowedTenantID = tenantA
	adapter, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()

	// Cross-tenant attempt must fail closed before any payload resolution or wire I/O
	otherAttempt := validAttempt(5)
	otherAttempt.Meta.TenantID = tenantB
	resOther, errOther := adapter.Submit(context.Background(), otherAttempt)
	var adapterErr *core.AdapterError
	if !errors.As(errOther, &adapterErr) || adapterErr.Code != provider.ErrorNoRoute ||
		resOther.Outcome != provider.SubmitRejected || fixture.submitCount() != 0 {
		t.Fatalf("cross-tenant SMPP submit must fail closed: res=%#v err=%#v submits=%d", resOther, errOther, fixture.submitCount())
	}

	// Bound tenant submits normally
	ownAttempt := validAttempt(5)
	ownAttempt.Meta.TenantID = tenantA
	resOwn, errOwn := adapter.Submit(context.Background(), ownAttempt)
	if errOwn != nil || resOwn.Outcome != provider.SubmitAccepted || fixture.submitCount() != 1 {
		t.Fatalf("bound tenant SMPP submit failed: res=%#v err=%#v submits=%d", resOwn, errOwn, fixture.submitCount())
	}
}

func allZero(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, item := range value {
		if item != 0 {
			return false
		}
	}
	return true
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
