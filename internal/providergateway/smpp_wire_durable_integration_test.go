package providergateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp/localfixture"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

const (
	smppWireProviderMessageID = "0001"
	smppWireSourceAddress     = "BRAND"
	smppWireDestination       = "+905551112233"
	smppWirePayload           = "hello"
)

type smppWireSecrets map[string][]byte

func (secrets smppWireSecrets) ReadSecret(ctx context.Context, reference string) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, context.Canceled
	}
	value, exists := secrets[reference]
	if !exists {
		return nil, errors.New("missing SMPP test secret")
	}
	return append([]byte(nil), value...), nil
}

type smppWirePayloadResolver struct{}

func (smppWirePayloadResolver) Resolve(
	ctx context.Context,
	attempt provider.DispatchAttempt,
) (genericsmpp.Payload, error) {
	if ctx == nil || ctx.Err() != nil || attempt.AttemptID != testAttempt {
		return genericsmpp.Payload{}, errors.New("invalid SMPP test payload request")
	}
	return genericsmpp.Payload{
		SourceAddress:      []byte(smppWireSourceAddress),
		DestinationAddress: []byte(smppWireDestination),
		Parts: []genericsmpp.Part{{
			Body:       []byte(smppWirePayload),
			DataCoding: 0,
		}},
	}, nil
}

// smppWireDurableStore models the transaction boundary between submit result
// persistence and DLR application. It is memory-only and exists solely for the
// LOCAL-GENERIC-SMPP-WIRE-DLR-DURABLE-PARTIAL claim in the test below.
type smppWireDurableStore struct {
	*smppInboundTestStore

	firstBindingCheck     chan struct{}
	bindingReleased       chan struct{}
	firstBindingCheckOnce sync.Once
	bindingReleaseOnce    sync.Once
	bindingAvailable      bool
	bindingTenantID       string
	bindingProviderID     string
	bindingNormalizedID   string
	applyBeforeBinding    bool
	applyOutcomes         []string
}

func newSMPPWireDurableStore(observedAt time.Time) *smppWireDurableStore {
	return &smppWireDurableStore{
		smppInboundTestStore: &smppInboundTestStore{observedAt: observedAt},
		firstBindingCheck:    make(chan struct{}),
		bindingReleased:      make(chan struct{}),
	}
}

func (store *smppWireDurableStore) ProviderMessageBindingExists(
	ctx context.Context,
	tenantID, providerID, normalizedID string,
) (bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return false, context.Canceled
	}
	store.mu.Lock()
	store.bindingCalls = append(store.bindingCalls, tenantID+"|"+providerID+"|"+normalizedID)
	exists := store.bindingAvailable && tenantID == store.bindingTenantID &&
		providerID == store.bindingProviderID && normalizedID == store.bindingNormalizedID
	store.mu.Unlock()
	if !exists {
		store.firstBindingCheckOnce.Do(func() { close(store.firstBindingCheck) })
	}
	return exists, nil
}

func (store *smppWireDurableStore) exposeBinding(tenantID, providerID, normalizedID string) {
	store.mu.Lock()
	store.bindingTenantID = tenantID
	store.bindingProviderID = providerID
	store.bindingNormalizedID = normalizedID
	store.bindingAvailable = true
	store.mu.Unlock()
	store.bindingReleaseOnce.Do(func() { close(store.bindingReleased) })
}

func (store *smppWireDurableStore) ApplyDelivery(
	ctx context.Context,
	command provideringest.DeliveryCommand,
) (provideringest.ApplyResult, error) {
	if ctx == nil || ctx.Err() != nil {
		return provideringest.ApplyResult{}, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	bound := store.bindingAvailable && command.TenantID == store.bindingTenantID &&
		command.ProviderID == store.bindingProviderID &&
		command.ProviderMessageIDNormalized == store.bindingNormalizedID
	if !bound {
		store.applyBeforeBinding = true
		return provideringest.ApplyResult{}, provideringest.ErrUnavailable
	}
	outcome := provideringest.OutcomeApplied
	if len(store.deliveries) > 0 {
		outcome = provideringest.OutcomeReplay
	}
	store.deliveries = append(store.deliveries, command)
	store.applyOutcomes = append(store.applyOutcomes, outcome)
	return provideringest.ApplyResult{Outcome: outcome, ResourceID: command.EventID}, nil
}

type smppWireDurableSnapshot struct {
	durableBlobCount  int
	storeCallCount    int
	lookupCalls       []provideringest.SecureBlobIdentity
	bindingCalls      []string
	deliveries        []provideringest.DeliveryCommand
	inboundCount      int
	applyOutcomes     []string
	applyBeforeBind   bool
	bindingAvailable  bool
	bindingTenantID   string
	bindingProviderID string
	bindingNormalized string
	observedAt        time.Time
	storedInput       provideringest.SecureBlobInput
}

func (store *smppWireDurableStore) wireSnapshot() smppWireDurableSnapshot {
	store.mu.Lock()
	defer store.mu.Unlock()
	snapshot := smppWireDurableSnapshot{
		durableBlobCount:  len(store.stored),
		storeCallCount:    len(store.blobCalls),
		lookupCalls:       append([]provideringest.SecureBlobIdentity(nil), store.lookupCalls...),
		bindingCalls:      append([]string(nil), store.bindingCalls...),
		deliveries:        append([]provideringest.DeliveryCommand(nil), store.deliveries...),
		inboundCount:      len(store.inbounds),
		applyOutcomes:     append([]string(nil), store.applyOutcomes...),
		applyBeforeBind:   store.applyBeforeBinding,
		bindingAvailable:  store.bindingAvailable,
		bindingTenantID:   store.bindingTenantID,
		bindingProviderID: store.bindingProviderID,
		bindingNormalized: store.bindingNormalizedID,
	}
	for _, stored := range store.stored {
		snapshot.observedAt = stored.observedAt
		snapshot.storedInput = cloneSMPPInboundBlob(stored.input)
	}
	return snapshot
}

type smppWireSubmitResult struct {
	result provider.SubmitResult
	err    error
}

// TestLocalGenericSMPPWireDLRDurablePartial proves only
// LOCAL-GENERIC-SMPP-WIRE-DLR-DURABLE-PARTIAL: real loopback TCP bind/submit/
// duplicate-DLR wire behavior connected to a memory fake of the durable bridge.
// It does not prove PostgreSQL, Redpanda, process-restart replay, TLS, CDR,
// live Dialogic interoperability, or production readiness.
func TestLocalGenericSMPPWireDLRDurablePartial(t *testing.T) {
	firstObservedAt := handlerNow.Add(-5 * time.Minute)
	store := newSMPPWireDurableStore(firstObservedAt)
	credentials := &smppInboundTestCredentials{}
	runtime := smppInboundTestRuntime(true, false)
	bridge, err := newSMPPInboundBridge(
		testDeployment,
		runtime,
		credentials,
		store,
		smppInboundTestClock{now: handlerNow},
	)
	if err != nil {
		t.Fatal(err)
	}
	bridge.bindingWait = smppBindingWaitPolicy{
		timeout:  3 * time.Second,
		interval: 100 * time.Millisecond,
		wait: func(ctx context.Context, _ time.Duration) error {
			select {
			case <-store.bindingReleased:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	fixture, err := localfixture.New(smppWireFixtureConfig(localfixture.DeliveryDuplicate))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.Close() })
	adapter, err := genericsmpp.New(smppWireAdapterConfig(fixture.Endpoint(), bridge))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adapter.Close() })
	if err = bridge.Bind(adapter); err != nil {
		t.Fatal(err)
	}

	submitContext, cancelSubmit := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSubmit()
	submitDone := make(chan smppWireSubmitResult, 1)
	go func() {
		result, submitErr := adapter.Submit(submitContext, smppWireAttempt())
		submitDone <- smppWireSubmitResult{result: result, err: submitErr}
	}()

	waitSMPPWireSignal(t, store.firstBindingCheck, "first early-DLR binding check")
	submit := waitSMPPWireSubmit(t, submitDone)
	if submit.err != nil || submit.result.Outcome != provider.SubmitAccepted ||
		submit.result.ProviderMessageIDRaw != smppWireProviderMessageID ||
		submit.result.ProviderMessageIDNormalized != "1" {
		t.Fatalf("submit outcome=%q raw=%q normalized=%q error=%v",
			submit.result.Outcome, submit.result.ProviderMessageIDRaw,
			submit.result.ProviderMessageIDNormalized, submit.err)
	}

	beforeBinding := store.wireSnapshot()
	if beforeBinding.applyBeforeBind || len(beforeBinding.deliveries) != 0 ||
		beforeBinding.storeCallCount != 1 || beforeBinding.durableBlobCount != 1 ||
		len(beforeBinding.lookupCalls) != 1 || len(beforeBinding.bindingCalls) != 1 {
		t.Fatalf(
			"pre-binding blob/store/lookup/binding/delivery=%d/%d/%d/%d/%d early_apply=%t",
			beforeBinding.durableBlobCount, beforeBinding.storeCallCount,
			len(beforeBinding.lookupCalls), len(beforeBinding.bindingCalls),
			len(beforeBinding.deliveries), beforeBinding.applyBeforeBind,
		)
	}
	store.exposeBinding(testTenant, runtime.ProviderID, submit.result.ProviderMessageIDNormalized)

	wire := waitSMPPWireFixtureSnapshot(t, fixture, func(snapshot localfixture.Snapshot) bool {
		return snapshot.ExpectedScenarioObserved && snapshot.DuplicateWireObserved &&
			snapshot.DeliveryResponseCount == 2
	})
	assertSMPPWireSubmitContract(t, wire)
	if wire.BindCount != 1 || wire.SubmitCount != 1 || wire.DeliveryCount != 2 ||
		wire.DeliveryResponseCount != 2 || !wire.DeliverSMRespOKObserved ||
		!wire.SubmitDeliveryIDBound || wire.ProviderIDNormalized != "1" ||
		wire.DeliveryIDNormalized != "1" {
		t.Fatalf(
			"wire bind/submit/delivery/ack=%d/%d/%d/%d normalized=%q/%q bound=%t",
			wire.BindCount, wire.SubmitCount, wire.DeliveryCount, wire.DeliveryResponseCount,
			wire.ProviderIDNormalized, wire.DeliveryIDNormalized, wire.SubmitDeliveryIDBound,
		)
	}

	after := store.wireSnapshot()
	if after.applyBeforeBind || !after.bindingAvailable ||
		after.bindingTenantID != testTenant || after.bindingProviderID != runtime.ProviderID ||
		after.bindingNormalized != submit.result.ProviderMessageIDNormalized {
		t.Fatalf(
			"binding available=%t tenant/provider/id=%q/%q/%q early_apply=%t",
			after.bindingAvailable, after.bindingTenantID, after.bindingProviderID,
			after.bindingNormalized, after.applyBeforeBind,
		)
	}
	if after.durableBlobCount != 1 || after.storeCallCount != 1 ||
		len(after.lookupCalls) != 2 || after.lookupCalls[0] != after.lookupCalls[1] ||
		credentials.callCount() != 1 {
		t.Fatalf(
			"durable blobs=%d stores=%d lookups=%d credential_reads=%d",
			after.durableBlobCount, after.storeCallCount, len(after.lookupCalls), credentials.callCount(),
		)
	}
	if len(after.deliveries) != 2 || after.deliveries[0] != after.deliveries[1] ||
		len(after.applyOutcomes) != 2 ||
		after.applyOutcomes[0] != provideringest.OutcomeApplied ||
		after.applyOutcomes[1] != provideringest.OutcomeReplay || after.inboundCount != 0 {
		t.Fatalf(
			"deliveries=%d equal=%t outcomes=%v inbound=%d",
			len(after.deliveries), len(after.deliveries) == 2 && after.deliveries[0] == after.deliveries[1],
			after.applyOutcomes, after.inboundCount,
		)
	}
	delivery := after.deliveries[0]
	if delivery.TenantID != testTenant || delivery.ProviderID != runtime.ProviderID ||
		delivery.ProviderMessageIDRaw != smppWireProviderMessageID ||
		delivery.ProviderMessageIDNormalized != submit.result.ProviderMessageIDNormalized ||
		delivery.CanonicalStatus != "DELIVERED" ||
		!delivery.ProviderOccurredAt.Equal(firstObservedAt) ||
		!delivery.ReceivedAt.Equal(firstObservedAt) ||
		after.observedAt != firstObservedAt ||
		after.storedInput.ProviderEventKey != delivery.ProviderEventID ||
		after.lookupCalls[0].ProviderEventKey != delivery.ProviderEventID {
		t.Fatalf(
			"canonical delivery provider/raw/normalized/status=%q/%q/%q/%q observation_reused=%t",
			delivery.ProviderID, delivery.ProviderMessageIDRaw,
			delivery.ProviderMessageIDNormalized, delivery.CanonicalStatus,
			delivery.ProviderOccurredAt.Equal(firstObservedAt) && delivery.ReceivedAt.Equal(firstObservedAt),
		)
	}
	expectedBinding := testTenant + "|" + runtime.ProviderID + "|" + submit.result.ProviderMessageIDNormalized
	if len(after.bindingCalls) != 3 {
		t.Fatalf("binding checks=%d want=3", len(after.bindingCalls))
	}
	for _, binding := range after.bindingCalls {
		if binding != expectedBinding {
			t.Fatalf("unexpected provider binding identity=%q", binding)
		}
	}
}

func smppWireFixtureConfig(fault localfixture.DeliveryFault) localfixture.Config {
	return localfixture.Config{
		Environment:       core.EnvironmentLocal,
		AllowLocalFixture: true,
		SystemID:          []byte("system01"),
		Password:          []byte("pass1234"),
		ProviderMessageID: smppWireProviderMessageID,
		ExpectedSubmit: localfixture.ExpectedSubmitContract{
			SourceAddressSHA256:      sha256.Sum256([]byte(smppWireSourceAddress)),
			DestinationAddressSHA256: sha256.Sum256([]byte(smppWireDestination)),
			PayloadSHA256:            sha256.Sum256([]byte(smppWirePayload)),
			RegisteredDelivery:       1,
			DataCoding:               0,
			UserMessageReference:     independentSMPPWireReference(testAttempt),
		},
		MaxPDUBytes:   4096,
		Timeout:       5 * time.Second,
		DeliveryFault: fault,
	}
}

func smppWireAdapterConfig(endpoint string, inbound smppclient.InboundHandler) genericsmpp.Config {
	return genericsmpp.Config{
		ProviderID: smppInboundTestProvider,
		Capabilities: provider.Capabilities{
			SupportsAlphaSender:     true,
			SupportsUCS2:            true,
			SupportsDLR:             true,
			SupportsMO:              false,
			MaxTPS:                  100,
			SupportedCountries:      []string{"TR"},
			SupportedMessageClasses: []provider.MessageClass{provider.ClassTransactional},
		},
		Transport: smppclient.Config{
			Endpoint:          endpoint,
			AllowedEndpoints:  []string{endpoint},
			AllowLocalFixture: true,
			SystemIDRef:       "system",
			PasswordRef:       "password",
			Secrets: smppWireSecrets{
				"system":   []byte("system01"),
				"password": []byte("pass1234"),
			},
			Inbound:          inbound,
			MaxPDUBytes:      4096,
			MaxPayloadBytes:  512,
			InitialWindow:    1,
			MaxWindow:        2,
			MaxTPS:           1000,
			DialTimeout:      time.Second,
			OperationTimeout: 4 * time.Second,
			EnquireInterval:  10 * time.Second,
			EnquireTimeout:   time.Second,
			ReconnectMin:     20 * time.Millisecond,
			ReconnectMax:     40 * time.Millisecond,
			ThrottleDelay:    100 * time.Millisecond,
			Now:              func() time.Time { return handlerNow },
		},
		Payloads:         smppWirePayloadResolver{},
		ReconciliationIn: time.Minute,
		FinalizeTimeout:  time.Second,
		Now:              func() time.Time { return handlerNow },
	}
}

func smppWireAttempt() provider.DispatchAttempt {
	return provider.DispatchAttempt{
		Meta: core.RequestMeta{
			TenantID:       testTenant,
			AggregateID:    testMessage,
			RequestHash:    core.HashCanonical("smpp-wire-durable", testMessage, testAttempt),
			IdempotencyKey: "smpp-wire-durable-00000001",
		},
		DeploymentID:    testDeployment,
		DeploymentEpoch: 1,
		MessageID:       testMessage,
		AttemptID:       testAttempt,
		RouteID:         "route-generic-smpp-local",
		ProviderID:      smppInboundTestProvider,
		DuplicatePolicy: provider.PreferNoDuplicate,
		Message: provider.NormalizedMessage{
			MessageID:               testMessage,
			Class:                   provider.ClassTransactional,
			DestinationToken:        "destination-token",
			EncryptedDestinationRef: "enc://test/destination",
			EncryptedBodyRef:        "enc://test/body",
			Encoding:                provider.EncodingGSM7,
			EncodedUnits:            uint32(len(smppWirePayload)),
		},
	}
}

func independentSMPPWireReference(attemptID string) uint16 {
	digest := sha256.Sum256([]byte(attemptID))
	reference := binary.BigEndian.Uint16(digest[:2])
	if reference == 0 {
		return 1
	}
	return reference
}

func waitSMPPWireSignal(t *testing.T, signal <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s deadline exceeded", name)
	}
}

func waitSMPPWireSubmit(t *testing.T, result <-chan smppWireSubmitResult) smppWireSubmitResult {
	t.Helper()
	select {
	case submit := <-result:
		return submit
	case <-time.After(3 * time.Second):
		t.Fatal("submit result deadline exceeded")
		return smppWireSubmitResult{}
	}
}

func waitSMPPWireFixtureSnapshot(
	t *testing.T,
	fixture *localfixture.Fixture,
	predicate func(localfixture.Snapshot) bool,
) localfixture.Snapshot {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snapshot := fixture.Snapshot()
		if predicate(snapshot) {
			return snapshot
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("SMPP wire fixture observation deadline exceeded")
	return localfixture.Snapshot{}
}

func assertSMPPWireSubmitContract(t *testing.T, snapshot localfixture.Snapshot) {
	t.Helper()
	if !snapshot.SubmitServiceTypeVerified || !snapshot.SubmitSourceAddressVerified ||
		!snapshot.SubmitDestinationAddressVerified || !snapshot.SubmitSourceTONNPIVerified ||
		!snapshot.SubmitDestinationTONNPIVerified || !snapshot.SubmitESMClassVerified ||
		!snapshot.SubmitProtocolPriorityVerified || !snapshot.SubmitScheduleValidityVerified ||
		!snapshot.SubmitDeliveryFlagsVerified || !snapshot.SubmitDataCodingVerified ||
		!snapshot.SubmitPayloadSHA256Verified || !snapshot.SubmitUserMessageReferenceVerified ||
		!snapshot.SubmitContractVerified {
		t.Fatal("exact submit_sm wire contract was not fully verified")
	}
}

var _ smppInboundStore = (*smppWireDurableStore)(nil)
