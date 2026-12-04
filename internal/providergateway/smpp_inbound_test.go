package providergateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

const (
	smppInboundTestProvider = "generic-smpp"
	smppInboundTestKeyRef   = "vault://secret/providers/generic-smpp"
)

type smppInboundTestClock struct{ now time.Time }

func (clock smppInboundTestClock) Now() time.Time { return clock.now }

type smppInboundDeliveryErrorAdapter struct {
	provider.ProviderAdapter
	err error
}

func (adapter smppInboundDeliveryErrorAdapter) ParseDeliveryReport(
	context.Context,
	provider.RawDelivery,
) (provider.NormalizedDelivery, error) {
	return provider.NormalizedDelivery{}, adapter.err
}

type smppInboundTestCredentials struct {
	mu        sync.Mutex
	err       error
	reference string
	keyByte   byte
	calls     int
}

func (credentials *smppInboundTestCredentials) ReadCredential(
	ctx context.Context,
	reference string,
	field CredentialField,
) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, context.Canceled
	}
	credentials.mu.Lock()
	defer credentials.mu.Unlock()
	credentials.calls++
	if credentials.err != nil {
		return nil, credentials.err
	}
	expectedReference := credentials.reference
	if expectedReference == "" {
		expectedReference = smppInboundTestKeyRef
	}
	if reference != expectedReference || field != CredentialPayloadAEADKey {
		return nil, errors.New("unexpected credential request")
	}
	keyByte := credentials.keyByte
	if keyByte == 0 {
		keyByte = 0x5a
	}
	key := bytes.Repeat([]byte{keyByte}, 32)
	encoded := []byte(base64.StdEncoding.EncodeToString(key))
	zero(key)
	return encoded, nil
}

func (credentials *smppInboundTestCredentials) callCount() int {
	credentials.mu.Lock()
	defer credentials.mu.Unlock()
	return credentials.calls
}

type smppInboundBindingResult struct {
	exists bool
	err    error
}

type smppInboundStoredBlob struct {
	input      provideringest.SecureBlobInput
	observedAt time.Time
}

type smppInboundStoredQuarantine struct {
	input         provideringest.QuarantineInput
	quarantinedAt time.Time
}

type smppInboundTestStore struct {
	mu sync.Mutex

	observedAt  time.Time
	storeErr    error
	commitErr   error
	stored      map[string]smppInboundStoredBlob
	blobCalls   []provideringest.SecureBlobInput
	lookupErrs  []error
	lookupCalls []provideringest.SecureBlobIdentity

	quarantineErr   error
	quarantines     map[string]smppInboundStoredQuarantine
	quarantineCalls []provideringest.QuarantineInput

	bindingResults []smppInboundBindingResult
	bindingDefault bool
	bindingCalls   []string

	deliveryOutcomes []string
	deliveryErrs     []error
	deliveries       []provideringest.DeliveryCommand

	inboundOutcomes []string
	inboundErrs     []error
	inbounds        []provideringest.InboundCommand
}

func (store *smppInboundTestStore) StoreSecureBlobObserved(
	ctx context.Context,
	input provideringest.SecureBlobInput,
) (provideringest.SecureBlobObservation, error) {
	if ctx == nil || ctx.Err() != nil {
		return provideringest.SecureBlobObservation{}, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	copyInput := cloneSMPPInboundBlob(input)
	store.blobCalls = append(store.blobCalls, copyInput)
	if store.storeErr != nil {
		return provideringest.SecureBlobObservation{}, store.storeErr
	}
	if store.stored == nil {
		store.stored = make(map[string]smppInboundStoredBlob)
	}
	if previous, exists := store.stored[input.ProviderEventKey]; exists {
		if !equalSMPPInboundBlob(previous.input, input) {
			return provideringest.SecureBlobObservation{}, provideringest.ErrConflict
		}
		return provideringest.SecureBlobObservation{
			Decision: "replay", ObservedAt: previous.observedAt,
		}, nil
	}
	observedAt := store.observedAt
	if observedAt.IsZero() {
		observedAt = handlerNow
	}
	store.stored[input.ProviderEventKey] = smppInboundStoredBlob{input: copyInput, observedAt: observedAt}
	if store.commitErr != nil {
		return provideringest.SecureBlobObservation{}, store.commitErr
	}
	return provideringest.SecureBlobObservation{Decision: "stored", ObservedAt: observedAt}, nil
}

func (store *smppInboundTestStore) LookupSecureBlobObservation(
	ctx context.Context,
	identity provideringest.SecureBlobIdentity,
) (provideringest.SecureBlobObservation, bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return provideringest.SecureBlobObservation{}, false, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	index := len(store.lookupCalls)
	store.lookupCalls = append(store.lookupCalls, identity)
	if index < len(store.lookupErrs) && store.lookupErrs[index] != nil {
		return provideringest.SecureBlobObservation{}, false, store.lookupErrs[index]
	}
	previous, exists := store.stored[identity.ProviderEventKey]
	if !exists {
		return provideringest.SecureBlobObservation{}, false, nil
	}
	if previous.input.TenantID != identity.TenantID || previous.input.ID != identity.ID ||
		previous.input.ProviderID != identity.ProviderID ||
		previous.input.ProviderEventKey != identity.ProviderEventKey {
		return provideringest.SecureBlobObservation{}, false, nil
	}
	return provideringest.SecureBlobObservation{
		Decision: "replay", ObservedAt: previous.observedAt,
	}, true, nil
}

func (store *smppInboundTestStore) StoreQuarantine(
	ctx context.Context,
	input provideringest.QuarantineInput,
) (provideringest.QuarantineObservation, error) {
	if ctx == nil || ctx.Err() != nil {
		return provideringest.QuarantineObservation{}, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.quarantineCalls = append(store.quarantineCalls, input)
	if store.quarantineErr != nil {
		return provideringest.QuarantineObservation{}, store.quarantineErr
	}
	if store.quarantines == nil {
		store.quarantines = make(map[string]smppInboundStoredQuarantine)
	}
	if previous, exists := store.quarantines[input.ID]; exists {
		if previous.input != input {
			return provideringest.QuarantineObservation{}, provideringest.ErrConflict
		}
		return provideringest.QuarantineObservation{
			Decision:      "replay",
			ResourceID:    input.ID,
			ObservedAt:    previous.input.ObservedAt,
			QuarantinedAt: previous.quarantinedAt,
		}, nil
	}
	quarantinedAt := input.ObservedAt.UTC().Add(time.Second)
	store.quarantines[input.ID] = smppInboundStoredQuarantine{
		input: input, quarantinedAt: quarantinedAt,
	}
	return provideringest.QuarantineObservation{
		Decision:      "stored",
		ResourceID:    input.ID,
		ObservedAt:    input.ObservedAt.UTC(),
		QuarantinedAt: quarantinedAt,
	}, nil
}

func (store *smppInboundTestStore) ProviderMessageBindingExists(
	ctx context.Context,
	tenantID, providerID, normalizedID string,
) (bool, error) {
	if ctx == nil || ctx.Err() != nil {
		return false, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.bindingCalls = append(store.bindingCalls, tenantID+"|"+providerID+"|"+normalizedID)
	index := len(store.bindingCalls) - 1
	if index < len(store.bindingResults) {
		return store.bindingResults[index].exists, store.bindingResults[index].err
	}
	return store.bindingDefault, nil
}

func (store *smppInboundTestStore) ApplyDelivery(
	ctx context.Context,
	command provideringest.DeliveryCommand,
) (provideringest.ApplyResult, error) {
	if ctx == nil || ctx.Err() != nil {
		return provideringest.ApplyResult{}, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	index := len(store.deliveries)
	store.deliveries = append(store.deliveries, command)
	if index < len(store.deliveryErrs) && store.deliveryErrs[index] != nil {
		return provideringest.ApplyResult{}, store.deliveryErrs[index]
	}
	outcome := ""
	if index < len(store.deliveryOutcomes) {
		outcome = store.deliveryOutcomes[index]
	}
	if outcome == "" {
		if index == 0 {
			outcome = provideringest.OutcomeApplied
		} else {
			outcome = provideringest.OutcomeReplay
		}
	}
	return provideringest.ApplyResult{Outcome: outcome, ResourceID: command.EventID}, nil
}

func (store *smppInboundTestStore) ApplyInbound(
	ctx context.Context,
	command provideringest.InboundCommand,
) (provideringest.ApplyResult, error) {
	if ctx == nil || ctx.Err() != nil {
		return provideringest.ApplyResult{}, context.Canceled
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	index := len(store.inbounds)
	store.inbounds = append(store.inbounds, command)
	if index < len(store.inboundErrs) && store.inboundErrs[index] != nil {
		return provideringest.ApplyResult{}, store.inboundErrs[index]
	}
	outcome := ""
	if index < len(store.inboundOutcomes) {
		outcome = store.inboundOutcomes[index]
	}
	if outcome == "" {
		if index == 0 {
			outcome = provideringest.OutcomeApplied
		} else {
			outcome = provideringest.OutcomeReplay
		}
	}
	return provideringest.ApplyResult{Outcome: outcome, ResourceID: command.ID}, nil
}

func (store *smppInboundTestStore) snapshot() (
	[]provideringest.SecureBlobInput,
	[]string,
	[]provideringest.DeliveryCommand,
	[]provideringest.InboundCommand,
) {
	store.mu.Lock()
	defer store.mu.Unlock()
	blobs := make([]provideringest.SecureBlobInput, len(store.blobCalls))
	for index := range store.blobCalls {
		blobs[index] = cloneSMPPInboundBlob(store.blobCalls[index])
	}
	return blobs,
		append([]string(nil), store.bindingCalls...),
		append([]provideringest.DeliveryCommand(nil), store.deliveries...),
		append([]provideringest.InboundCommand(nil), store.inbounds...)
}
func (store *smppInboundTestStore) lookupSnapshot() []provideringest.SecureBlobIdentity {
	store.mu.Lock()
	defer store.mu.Unlock()
	return append([]provideringest.SecureBlobIdentity(nil), store.lookupCalls...)
}

func (store *smppInboundTestStore) quarantineSnapshot() (
	[]provideringest.QuarantineInput,
	map[string]smppInboundStoredQuarantine,
) {
	store.mu.Lock()
	defer store.mu.Unlock()
	quarantines := make(map[string]smppInboundStoredQuarantine, len(store.quarantines))
	for key, value := range store.quarantines {
		quarantines[key] = value
	}
	return append([]provideringest.QuarantineInput(nil), store.quarantineCalls...), quarantines
}

func cloneSMPPInboundBlob(input provideringest.SecureBlobInput) provideringest.SecureBlobInput {
	copyInput := input
	copyInput.Nonce = append([]byte(nil), input.Nonce...)
	copyInput.Ciphertext = append([]byte(nil), input.Ciphertext...)
	return copyInput
}

func equalSMPPInboundBlob(left, right provideringest.SecureBlobInput) bool {
	return left.TenantID == right.TenantID && left.ID == right.ID &&
		left.ProviderID == right.ProviderID && left.ProviderEventKey == right.ProviderEventKey &&
		left.KeyRef == right.KeyRef && left.CiphertextHash == right.CiphertextHash &&
		bytes.Equal(left.Nonce, right.Nonce) && bytes.Equal(left.Ciphertext, right.Ciphertext)
}

func TestSMPPInboundDeliveryWaitsForDurableBindingAndUsesStableObservation(t *testing.T) {
	observedAt := handlerNow.Add(-time.Minute)
	store := &smppInboundTestStore{
		observedAt: observedAt,
		bindingResults: []smppInboundBindingResult{
			{exists: false},
			{exists: true},
		},
	}
	bridge := newSMPPInboundTestBridge(t, store, handlerNow)
	waitCalls := 0
	bridge.bindingWait = smppBindingWaitPolicy{
		timeout: time.Second, interval: 100 * time.Millisecond,
		wait: func(ctx context.Context, interval time.Duration) error {
			if ctx.Err() != nil || interval != 100*time.Millisecond {
				t.Fatalf("wait context=%v interval=%s", ctx.Err(), interval)
			}
			waitCalls++
			return nil
		},
	}

	err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 1, Body: smppInboundDeliveryBody("0x1a", "DELIVRD"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, bindingCalls, deliveries, inbounds := store.snapshot()
	if waitCalls != 1 || len(bindingCalls) != 2 ||
		bindingCalls[0] != testTenant+"|"+smppInboundTestProvider+"|26" {
		t.Fatalf("waits=%d binding calls=%v", waitCalls, bindingCalls)
	}
	if len(deliveries) != 1 || len(inbounds) != 0 {
		t.Fatalf("deliveries=%#v inbounds=%#v", deliveries, inbounds)
	}
	command := deliveries[0]
	if command.ProviderMessageIDRaw != "0x1a" || command.ProviderMessageIDNormalized != "26" ||
		!command.ProviderOccurredAt.Equal(observedAt) || !command.ReceivedAt.Equal(observedAt) {
		t.Fatalf("delivery command=%+v", command)
	}
}

func TestSMPPInboundBindingTimeoutIsBoundedAndNeverApplies(t *testing.T) {
	store := &smppInboundTestStore{observedAt: handlerNow, bindingDefault: false}
	bridge := newSMPPInboundTestBridge(t, store, handlerNow)
	waitCalls := 0
	bridge.bindingWait = smppBindingWaitPolicy{
		timeout: 300 * time.Millisecond, interval: 100 * time.Millisecond,
		wait: func(context.Context, time.Duration) error {
			waitCalls++
			return nil
		},
	}

	err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 2, Body: smppInboundDeliveryBody("42", "DELIVRD"),
	})
	if !errors.Is(err, ErrSMPPInbound) {
		t.Fatalf("error=%v", err)
	}
	_, bindingCalls, deliveries, _ := store.snapshot()
	if len(bindingCalls) != 4 || waitCalls != 3 || len(deliveries) != 0 {
		t.Fatalf("binding calls=%d waits=%d deliveries=%d", len(bindingCalls), waitCalls, len(deliveries))
	}
}

func TestSMPPInboundRestartReplayUsesFirstDurableObservation(t *testing.T) {
	observedAt := handlerNow.Add(-time.Hour)
	store := &smppInboundTestStore{observedAt: observedAt, bindingDefault: true}
	body := smppInboundDeliveryBody("42", "DELIVRD")

	first := newSMPPInboundTestBridge(t, store, handlerNow)
	if err := first.HandleDelivery(context.Background(), smppclient.InboundPDU{Sequence: 3, Body: body}); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	second := newSMPPInboundTestBridge(t, store, handlerNow.Add(12*time.Hour))
	if err := second.HandleDelivery(context.Background(), smppclient.InboundPDU{Sequence: 4, Body: body}); err != nil {
		t.Fatalf("replayed delivery: %v", err)
	}

	blobs, bindingCalls, deliveries, _ := store.snapshot()
	lookups := store.lookupSnapshot()
	if len(blobs) != 1 || len(lookups) != 2 || lookups[0] != lookups[1] {
		t.Fatalf("blobs=%#v lookups=%#v", blobs, lookups)
	}
	if len(bindingCalls) != 2 || len(deliveries) != 2 || deliveries[0] != deliveries[1] {
		t.Fatalf("bindings=%v deliveries=%#v", bindingCalls, deliveries)
	}
	if !deliveries[0].ReceivedAt.Equal(observedAt) ||
		!deliveries[0].ProviderOccurredAt.Equal(observedAt) {
		t.Fatalf("observation time changed: %+v", deliveries[0])
	}
}

func TestSMPPInboundMOIdentityIsSessionAndSequenceScopedAtLeastOnce(t *testing.T) {
	observedAt := handlerNow.Add(-2 * time.Hour)
	store := &smppInboundTestStore{observedAt: observedAt}
	body := smppInboundMOBody("905551234567", "1234", "RET")
	sessionA := smppclient.InboundSessionID{1}
	sessionB := smppclient.InboundSessionID{2}

	first := newSMPPInboundTestBridge(t, store, handlerNow)
	if err := first.HandleDelivery(context.Background(), smppclient.InboundPDU{
		SessionID: sessionA, Sequence: 5, Body: body,
	}); err != nil {
		t.Fatalf("first MO: %v", err)
	}
	second := newSMPPInboundTestBridge(t, store, handlerNow.Add(24*time.Hour))
	if err := second.HandleDelivery(context.Background(), smppclient.InboundPDU{
		SessionID: sessionA, Sequence: 5, Body: body,
	}); err != nil {
		t.Fatalf("same-session replay: %v", err)
	}
	if err := second.HandleDelivery(context.Background(), smppclient.InboundPDU{
		SessionID: sessionA, Sequence: 6, Body: body,
	}); err != nil {
		t.Fatalf("different-sequence MO: %v", err)
	}
	if err := second.HandleDelivery(context.Background(), smppclient.InboundPDU{
		SessionID: sessionB, Sequence: 5, Body: body,
	}); err != nil {
		t.Fatalf("different-session MO: %v", err)
	}

	blobs, bindingCalls, deliveries, inbounds := store.snapshot()
	lookups := store.lookupSnapshot()
	if len(blobs) != 3 || len(lookups) != 4 || len(bindingCalls) != 0 ||
		len(deliveries) != 0 || len(inbounds) != 4 {
		t.Fatalf(
			"blobs=%d lookups=%d bindings=%v deliveries=%#v inbounds=%#v",
			len(blobs), len(lookups), bindingCalls, deliveries, inbounds,
		)
	}
	if inbounds[0] != inbounds[1] || inbounds[0].ProviderInboundID == inbounds[2].ProviderInboundID ||
		inbounds[0].ProviderInboundID == inbounds[3].ProviderInboundID ||
		inbounds[2].ProviderInboundID == inbounds[3].ProviderInboundID {
		t.Fatalf("MO identities=%q %q %q %q", inbounds[0].ProviderInboundID,
			inbounds[1].ProviderInboundID, inbounds[2].ProviderInboundID, inbounds[3].ProviderInboundID)
	}
	for _, command := range inbounds {
		if !command.ReceivedAt.Equal(observedAt) {
			t.Fatalf("observation time changed: %+v", command)
		}
	}
}

func TestSMPPInboundCapabilitiesRejectUnsupportedTypeBeforePersistence(t *testing.T) {
	if _, err := newSMPPInboundBridge(
		testDeployment,
		smppInboundTestRuntime(false, false),
		&smppInboundTestCredentials{},
		&smppInboundTestStore{},
		smppInboundTestClock{now: handlerNow},
	); !errors.Is(err, ErrSMPPInbound) {
		t.Fatalf("constructor error=%v", err)
	}

	for _, test := range []struct {
		name                string
		supportsDLR         bool
		supportsMO          bool
		wantDeliveryApplied bool
		wantInboundApplied  bool
	}{
		{name: "DLR only", supportsDLR: true, wantDeliveryApplied: true},
		{name: "MO only", supportsMO: true, wantInboundApplied: true},
		{name: "both", supportsDLR: true, supportsMO: true, wantDeliveryApplied: true, wantInboundApplied: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &smppInboundTestStore{observedAt: handlerNow, bindingDefault: true}
			bridge := newSMPPInboundTestBridgeWith(
				t,
				store,
				handlerNow,
				smppInboundTestRuntime(test.supportsDLR, test.supportsMO),
				&smppInboundTestCredentials{},
			)
			deliveryErr := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
				Sequence: 21, Body: smppInboundDeliveryBody("42", "DELIVRD"),
			})
			inboundErr := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
				SessionID: smppclient.InboundSessionID{1},
				Sequence:  22,
				Body:      smppInboundMOBody("905551234567", "1234", "RET"),
			})
			if (deliveryErr == nil) != test.wantDeliveryApplied ||
				(inboundErr == nil) != test.wantInboundApplied {
				t.Fatalf("delivery error=%v inbound error=%v", deliveryErr, inboundErr)
			}
			blobs, _, deliveries, inbounds := store.snapshot()
			lookups := store.lookupSnapshot()
			wantCount := 0
			if test.wantDeliveryApplied {
				wantCount++
			}
			if test.wantInboundApplied {
				wantCount++
			}
			if len(blobs) != wantCount || len(lookups) != wantCount ||
				len(deliveries) != boolCount(test.wantDeliveryApplied) ||
				len(inbounds) != boolCount(test.wantInboundApplied) {
				t.Fatalf(
					"blobs=%d lookups=%d deliveries=%d inbounds=%d",
					len(blobs), len(lookups), len(deliveries), len(inbounds),
				)
			}
		})
	}
}

func TestSMPPInboundMORequiresBoundSessionIdentityBeforePersistence(t *testing.T) {
	store := &smppInboundTestStore{observedAt: handlerNow}
	bridge := newSMPPInboundTestBridge(t, store, handlerNow)
	err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 23, Body: smppInboundMOBody("905551234567", "1234", "RET"),
	})
	blobs, _, _, inbounds := store.snapshot()
	if !errors.Is(err, ErrSMPPInbound) || len(blobs) != 0 ||
		len(store.lookupSnapshot()) != 0 || len(inbounds) != 0 {
		t.Fatalf("error=%v blobs=%d inbounds=%d", err, len(blobs), len(inbounds))
	}
}

func TestSMPPInboundDLRKeyRotationReplaySkipsCredentialAndReseal(t *testing.T) {
	observedAt := handlerNow.Add(-3 * time.Hour)
	store := &smppInboundTestStore{observedAt: observedAt, bindingDefault: true}
	body := smppInboundDeliveryBody("42", "DELIVRD")
	firstCredentials := &smppInboundTestCredentials{keyByte: 0x11}
	first := newSMPPInboundTestBridgeWith(
		t, store, handlerNow, smppInboundTestRuntime(true, false), firstCredentials,
	)
	if err := first.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 24, Body: body,
	}); err != nil {
		t.Fatalf("first DLR: %v", err)
	}

	rotatedRuntime := smppInboundTestRuntime(true, false)
	rotatedRuntime.ProviderCredentialRef = "vault://secret/providers/generic-smpp-v2"
	rotatedCredentials := &smppInboundTestCredentials{
		err: errors.New("rotated credential must not be read"), reference: rotatedRuntime.ProviderCredentialRef,
	}
	second := newSMPPInboundTestBridgeWith(
		t, store, handlerNow.Add(24*time.Hour), rotatedRuntime, rotatedCredentials,
	)
	if err := second.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 25, Body: body,
	}); err != nil {
		t.Fatalf("rotated replay: %v", err)
	}

	blobs, _, deliveries, _ := store.snapshot()
	lookups := store.lookupSnapshot()
	if len(blobs) != 1 || len(lookups) != 2 || lookups[0] != lookups[1] ||
		len(deliveries) != 2 || deliveries[0] != deliveries[1] ||
		firstCredentials.callCount() != 1 || rotatedCredentials.callCount() != 0 ||
		!deliveries[0].ReceivedAt.Equal(observedAt) {
		t.Fatalf(
			"blobs=%d lookups=%d deliveries=%#v first reads=%d rotated reads=%d",
			len(blobs), len(lookups), deliveries,
			firstCredentials.callCount(), rotatedCredentials.callCount(),
		)
	}
}

func TestSMPPInboundAmbiguousStoreCommitRecoversByExactLookup(t *testing.T) {
	store := &smppInboundTestStore{
		observedAt:     handlerNow.Add(-time.Minute),
		commitErr:      errors.New("ambiguous commit"),
		bindingDefault: true,
	}
	bridge := newSMPPInboundTestBridge(t, store, handlerNow)
	if err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 26, Body: smppInboundDeliveryBody("42", "DELIVRD"),
	}); err != nil {
		t.Fatalf("ambiguous commit recovery: %v", err)
	}
	blobs, _, deliveries, _ := store.snapshot()
	if len(blobs) != 1 || len(store.lookupSnapshot()) != 2 || len(deliveries) != 1 {
		t.Fatalf("blobs=%d lookups=%d deliveries=%d",
			len(blobs), len(store.lookupSnapshot()), len(deliveries))
	}
}

func TestSMPPInboundSemanticQuarantineCommitsBeforeAckAndReplaysExactly(t *testing.T) {
	observedAt := handlerNow.Add(-4 * time.Minute)
	store := &smppInboundTestStore{observedAt: observedAt, bindingDefault: true}
	credentials := &smppInboundTestCredentials{}
	bridge := newSMPPInboundTestBridgeWith(
		t, store, handlerNow, smppInboundTestRuntime(true, false), credentials,
	)
	body := smppInboundDeliveryBody("42", "UNKNOWN")
	first := smppclient.InboundPDU{Sequence: 30, Body: body}
	second := smppclient.InboundPDU{Sequence: 31, Body: body}
	if err := bridge.HandleDelivery(context.Background(), first); err != nil {
		t.Fatalf("first quarantine: %v", err)
	}
	if err := bridge.HandleDelivery(context.Background(), second); err != nil {
		t.Fatalf("quarantine replay: %v", err)
	}

	blobs, bindings, deliveries, inbounds := store.snapshot()
	lookups := store.lookupSnapshot()
	quarantineCalls, quarantines := store.quarantineSnapshot()
	if len(blobs) != 1 || len(lookups) != 2 || len(bindings) != 2 ||
		len(deliveries) != 0 || len(inbounds) != 0 ||
		len(quarantineCalls) != 2 || len(quarantines) != 1 ||
		credentials.callCount() != 1 {
		t.Fatalf(
			"blobs/lookups/bindings/deliveries/inbounds/quarantine calls/stored/credentials=%d/%d/%d/%d/%d/%d/%d/%d",
			len(blobs), len(lookups), len(bindings), len(deliveries), len(inbounds),
			len(quarantineCalls), len(quarantines), credentials.callCount(),
		)
	}
	if quarantineCalls[0] != quarantineCalls[1] {
		t.Fatalf("quarantine replay changed material: %#v %#v", quarantineCalls[0], quarantineCalls[1])
	}
	eventKey, err := smppInboundEventKey(first, true)
	if err != nil {
		t.Fatal(err)
	}
	expectedBlobID := provideringest.StableUUID(
		testDeployment, testTenant, smppInboundTestProvider, "smpp-blob", eventKey,
	)
	expectedQuarantineID := provideringest.StableUUID(
		testDeployment, testTenant, smppInboundTestProvider,
		"smpp-quarantine", "delivery", eventKey,
	)
	expectedOutboxID := provideringest.StableUUID(
		expectedQuarantineID, "provider-ingest-quarantine-outbox",
	)
	expectedHash := sha256.Sum256(body)
	input := quarantineCalls[0]
	if input.TenantID != testTenant || input.ProviderID != smppInboundTestProvider ||
		input.CallbackKind != "delivery" || input.ProviderEventKey != eventKey ||
		input.BlobID != expectedBlobID || input.ID != expectedQuarantineID ||
		input.OutboxID != expectedOutboxID ||
		input.ReasonCode != provideringest.QuarantineReasonUnknownDLRStatus ||
		input.RequestHash != expectedHash || !input.ObservedAt.Equal(observedAt) {
		t.Fatalf("quarantine input=%+v", input)
	}
	stored, exists := quarantines[expectedQuarantineID]
	if !exists || stored.input != input ||
		!stored.quarantinedAt.Equal(observedAt.Add(time.Second)) {
		t.Fatalf("stored quarantine=%+v exists=%t", stored, exists)
	}
}

func TestSMPPInboundUnsupportedMODataCodingIsDurablyQuarantined(t *testing.T) {
	observedAt := handlerNow.Add(-3 * time.Minute)
	store := &smppInboundTestStore{observedAt: observedAt}
	credentials := &smppInboundTestCredentials{}
	bridge := newSMPPInboundTestBridgeWith(
		t, store, handlerNow, smppInboundTestRuntime(false, true), credentials,
	)
	body := smppInboundDeliverSMBody("905551234567", "1234", 0, 3, "RET")
	input := smppclient.InboundPDU{
		SessionID: smppclient.InboundSessionID{9}, Sequence: 32, Body: body,
	}
	if err := bridge.HandleDelivery(context.Background(), input); err != nil {
		t.Fatalf("unsupported MO data coding quarantine: %v", err)
	}
	blobs, bindings, deliveries, inbounds := store.snapshot()
	quarantineCalls, quarantines := store.quarantineSnapshot()
	if len(blobs) != 1 || len(bindings) != 0 || len(deliveries) != 0 ||
		len(inbounds) != 0 || len(quarantineCalls) != 1 ||
		len(quarantines) != 1 || credentials.callCount() != 1 {
		t.Fatalf(
			"blobs/bindings/deliveries/inbounds/quarantine/stored/credentials=%d/%d/%d/%d/%d/%d/%d",
			len(blobs), len(bindings), len(deliveries), len(inbounds),
			len(quarantineCalls), len(quarantines), credentials.callCount(),
		)
	}
	quarantine := quarantineCalls[0]
	if quarantine.CallbackKind != "inbound" ||
		quarantine.ReasonCode != provideringest.QuarantineReasonUnsupportedMODataCoding ||
		quarantine.RequestHash != sha256.Sum256(body) ||
		!quarantine.ObservedAt.Equal(observedAt) {
		t.Fatalf("MO quarantine=%+v", quarantine)
	}
}

func TestSMPPInboundInvalidProviderSemanticsIsDurablyQuarantined(t *testing.T) {
	store := &smppInboundTestStore{observedAt: handlerNow, bindingDefault: true}
	bridge := newSMPPInboundTestBridge(t, store, handlerNow)
	body := smppInboundDeliveryBody("42", "MAYBE")
	if err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
		Sequence: 33, Body: body,
	}); err != nil {
		t.Fatalf("invalid provider semantics quarantine: %v", err)
	}
	_, bindings, deliveries, _ := store.snapshot()
	quarantineCalls, quarantines := store.quarantineSnapshot()
	if len(bindings) != 1 || len(deliveries) != 0 ||
		len(quarantineCalls) != 1 || len(quarantines) != 1 ||
		quarantineCalls[0].CallbackKind != "delivery" ||
		quarantineCalls[0].ReasonCode != provideringest.QuarantineReasonInvalidProviderSemantics {
		t.Fatalf(
			"bindings=%v deliveries=%#v quarantine=%#v stored=%#v",
			bindings, deliveries, quarantineCalls, quarantines,
		)
	}
}

func TestSMPPInboundQuarantineFailureAndTransientParserRemainNACK(t *testing.T) {
	t.Run("quarantine store failure", func(t *testing.T) {
		store := &smppInboundTestStore{
			observedAt: handlerNow, bindingDefault: true,
			quarantineErr: errors.New("sentinel-secret-quarantine-error"),
		}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 34, Body: smppInboundDeliveryBody("42", "UNKNOWN"),
		})
		quarantineCalls, quarantines := store.quarantineSnapshot()
		if !errors.Is(err, ErrSMPPInbound) || strings.Contains(err.Error(), "sentinel") ||
			len(quarantineCalls) != 1 || len(quarantines) != 0 {
			t.Fatalf("error=%v quarantine calls=%d stored=%d",
				err, len(quarantineCalls), len(quarantines))
		}
	})

	t.Run("transient parser failure", func(t *testing.T) {
		store := &smppInboundTestStore{observedAt: handlerNow, bindingDefault: true}
		runtime := smppInboundTestRuntime(true, false)
		credentials := &smppInboundTestCredentials{}
		bridge, err := newSMPPInboundBridge(
			testDeployment, runtime, credentials, store,
			smppInboundTestClock{now: handlerNow},
		)
		if err != nil {
			t.Fatal(err)
		}
		base, err := provider.NewMockProvider(provider.MockConfig{
			ProviderID: runtime.ProviderID,
			Scenario: core.ScenarioConfig{
				Environment: core.EnvironmentLocal,
				ScenarioID:  provider.ScenarioImmediateDelivered,
				Clock:       core.NewManualClock(handlerNow),
				IDs:         core.NewCounterIDSource("smpp-transient-parser-test"),
			},
			CurrentDeploymentEpoch: 1,
			Capabilities:           provider.Capabilities{SupportsDLR: true},
			CredentialState:        provider.CredentialValid,
		})
		if err != nil {
			t.Fatal(err)
		}
		parseErr := core.NewAdapterError(
			core.CodeTemporaryUnavailable, core.ErrorTransient,
		)
		parseErr.Retryable = true
		if err := bridge.Bind(smppInboundDeliveryErrorAdapter{
			ProviderAdapter: base, err: parseErr,
		}); err != nil {
			t.Fatal(err)
		}
		handleErr := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 35, Body: smppInboundDeliveryBody("42", "DELIVRD"),
		})
		blobs, bindings, deliveries, _ := store.snapshot()
		quarantineCalls, quarantines := store.quarantineSnapshot()
		if !errors.Is(handleErr, ErrSMPPInbound) || len(blobs) != 1 ||
			len(bindings) != 1 || len(deliveries) != 0 ||
			len(quarantineCalls) != 0 || len(quarantines) != 0 {
			t.Fatalf(
				"error=%v blobs=%d bindings=%d deliveries=%d quarantine=%d/%d",
				handleErr, len(blobs), len(bindings), len(deliveries),
				len(quarantineCalls), len(quarantines),
			)
		}
	})
}

func TestSMPPInboundActionDecodingWithoutWholeMessageString(t *testing.T) {
	for _, test := range []struct {
		name    string
		coding  byte
		body    []byte
		want    string
		wantErr bool
	}{
		{name: "ASCII", coding: 0, body: []byte("  ret "), want: "RET"},
		{name: "Turkish UTF8", coding: 1, body: []byte("çıkış"), want: "ÇIKIŞ"},
		{name: "UCS2", coding: 8, body: []byte{0, 'R', 0, 'E', 0, 'T'}, want: "RET"},
		{name: "message", coding: 0, body: []byte("hello"), want: "MESSAGE"},
		{name: "odd UCS2", coding: 8, body: []byte{0}, wantErr: true},
		{name: "unsupported", coding: 3, body: []byte("RET"), wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			actual, err := inboundAction(test.coding, test.body)
			if errors.Is(err, ErrSMPPInbound) != test.wantErr || actual != test.want {
				t.Fatalf("action=%q error=%v", actual, err)
			}
		})
	}
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}

func TestSMPPInboundAcknowledgesOnlyAppliedReplayOrStale(t *testing.T) {
	for _, test := range []struct {
		outcome string
		wantErr bool
	}{
		{outcome: provideringest.OutcomeApplied},
		{outcome: provideringest.OutcomeReplay},
		{outcome: provideringest.OutcomeStale},
		{outcome: provideringest.OutcomeUnmatched, wantErr: true},
	} {
		t.Run(test.outcome, func(t *testing.T) {
			store := &smppInboundTestStore{
				observedAt: handlerNow, bindingDefault: true,
				deliveryOutcomes: []string{test.outcome},
			}
			bridge := newSMPPInboundTestBridge(t, store, handlerNow)
			err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
				Sequence: 7, Body: smppInboundDeliveryBody("42", "DELIVRD"),
			})
			quarantineCalls, quarantines := store.quarantineSnapshot()
			if errors.Is(err, ErrSMPPInbound) != test.wantErr ||
				len(quarantineCalls) != 0 || len(quarantines) != 0 {
				t.Fatalf(
					"error=%v wantErr=%t quarantine=%d/%d",
					err, test.wantErr, len(quarantineCalls), len(quarantines),
				)
			}
		})
	}
}

func TestSMPPInboundFailsClosedOnErrorsAndCancellationWithoutLeakage(t *testing.T) {
	t.Run("malformed before persistence", func(t *testing.T) {
		store := &smppInboundTestStore{observedAt: handlerNow}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 8, Body: bytes.Repeat([]byte{0x41}, 16),
		})
		blobs, bindingCalls, deliveries, inbounds := store.snapshot()
		if !errors.Is(err, ErrSMPPInbound) || len(blobs) != 0 || len(bindingCalls) != 0 ||
			len(deliveries) != 0 || len(inbounds) != 0 {
			t.Fatalf(
				"error=%v blobs=%d bindings=%v deliveries=%#v inbounds=%#v",
				err, len(blobs), bindingCalls, deliveries, inbounds,
			)
		}
	})

	t.Run("unknown delivery outcome", func(t *testing.T) {
		store := &smppInboundTestStore{observedAt: handlerNow, bindingDefault: true}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 8, Body: smppInboundDeliveryBody("42", "UNKNOWN"),
		})
		blobs, bindings, deliveries, _ := store.snapshot()
		quarantineCalls, quarantines := store.quarantineSnapshot()
		if err != nil || len(blobs) != 1 || len(bindings) != 1 || len(deliveries) != 0 ||
			len(quarantineCalls) != 1 || len(quarantines) != 1 {
			t.Fatalf(
				"error=%v blobs=%d bindings=%d deliveries=%d quarantine=%d/%d",
				err, len(blobs), len(bindings), len(deliveries),
				len(quarantineCalls), len(quarantines),
			)
		}
	})

	t.Run("store", func(t *testing.T) {
		store := &smppInboundTestStore{
			observedAt: handlerNow, storeErr: errors.New("sentinel-secret-store-error"),
		}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 8, Body: smppInboundDeliveryBody("42", "DELIVRD"),
		})
		if !errors.Is(err, ErrSMPPInbound) || strings.Contains(err.Error(), "sentinel") {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("binding", func(t *testing.T) {
		store := &smppInboundTestStore{
			observedAt:     handlerNow,
			bindingResults: []smppInboundBindingResult{{err: errors.New("sentinel-secret-binding-error")}},
		}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 9, Body: smppInboundDeliveryBody("42", "DELIVRD"),
		})
		_, _, deliveries, _ := store.snapshot()
		if !errors.Is(err, ErrSMPPInbound) || strings.Contains(err.Error(), "sentinel") || len(deliveries) != 0 {
			t.Fatalf("error=%v deliveries=%#v", err, deliveries)
		}
	})

	t.Run("apply", func(t *testing.T) {
		store := &smppInboundTestStore{
			observedAt: handlerNow, bindingDefault: true,
			deliveryErrs: []error{errors.New("sentinel-secret-apply-error")},
		}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		err := bridge.HandleDelivery(context.Background(), smppclient.InboundPDU{
			Sequence: 10, Body: smppInboundDeliveryBody("42", "DELIVRD"),
		})
		if !errors.Is(err, ErrSMPPInbound) || strings.Contains(err.Error(), "sentinel") {
			t.Fatalf("error=%v", err)
		}
	})

	t.Run("canceled while waiting", func(t *testing.T) {
		store := &smppInboundTestStore{observedAt: handlerNow}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		ctx, cancel := context.WithCancel(context.Background())
		bridge.bindingWait = smppBindingWaitPolicy{
			timeout: time.Second, interval: 100 * time.Millisecond,
			wait: func(waitContext context.Context, _ time.Duration) error {
				cancel()
				<-waitContext.Done()
				return waitContext.Err()
			},
		}
		err := bridge.HandleDelivery(ctx, smppclient.InboundPDU{
			Sequence: 11, Body: smppInboundDeliveryBody("42", "DELIVRD"),
		})
		_, bindingCalls, deliveries, _ := store.snapshot()
		if !errors.Is(err, ErrSMPPInbound) || len(bindingCalls) != 1 || len(deliveries) != 0 {
			t.Fatalf("error=%v binding calls=%v deliveries=%#v", err, bindingCalls, deliveries)
		}
	})

	t.Run("already canceled", func(t *testing.T) {
		store := &smppInboundTestStore{observedAt: handlerNow}
		bridge := newSMPPInboundTestBridge(t, store, handlerNow)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := bridge.HandleDelivery(ctx, smppclient.InboundPDU{
			Sequence: 12, Body: smppInboundDeliveryBody("42", "DELIVRD"),
		})
		blobs, _, deliveries, _ := store.snapshot()
		if !errors.Is(err, ErrSMPPInbound) || len(blobs) != 0 || len(deliveries) != 0 {
			t.Fatalf("error=%v blobs=%d deliveries=%#v", err, len(blobs), deliveries)
		}
	})
}

func newSMPPInboundTestBridge(
	t *testing.T,
	store *smppInboundTestStore,
	now time.Time,
) *smppInboundBridge {
	t.Helper()
	return newSMPPInboundTestBridgeWith(
		t, store, now, smppInboundTestRuntime(true, true), &smppInboundTestCredentials{},
	)
}

func smppInboundTestRuntime(supportsDLR, supportsMO bool) RuntimeConfig {
	return RuntimeConfig{
		CallbackTenantID:      testTenant,
		ActorID:               testActor,
		ProviderID:            smppInboundTestProvider,
		ProviderCredentialRef: smppInboundTestKeyRef,
		SupportsDLR:           supportsDLR,
		SupportsMO:            supportsMO,
	}
}

func newSMPPInboundTestBridgeWith(
	t *testing.T,
	store *smppInboundTestStore,
	now time.Time,
	runtime RuntimeConfig,
	credentials CredentialBackend,
) *smppInboundBridge {
	t.Helper()
	bridge, err := newSMPPInboundBridge(
		testDeployment, runtime, credentials, store, smppInboundTestClock{now: now},
	)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := provider.NewMockProvider(provider.MockConfig{
		ProviderID: runtime.ProviderID,
		Scenario: core.ScenarioConfig{
			Environment: core.EnvironmentLocal,
			ScenarioID:  provider.ScenarioImmediateDelivered,
			Clock:       core.NewManualClock(now),
			IDs:         core.NewCounterIDSource("smpp-inbound-bridge-test"),
		},
		CurrentDeploymentEpoch: 1,
		Capabilities: provider.Capabilities{
			SupportsDLR: runtime.SupportsDLR, SupportsMO: runtime.SupportsMO,
		},
		CredentialState: provider.CredentialValid,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Bind(adapter); err != nil {
		t.Fatal(err)
	}
	return bridge
}

func smppInboundDeliveryBody(messageID, status string) []byte {
	return smppInboundDeliverSMBody("1000", "2000", 0x04, 0, "id:"+messageID+" stat:"+status)
}

func smppInboundMOBody(source, destination, message string) []byte {
	return smppInboundDeliverSMBody(source, destination, 0, 0, message)
}

func smppInboundDeliverSMBody(source, destination string, esmClass, coding byte, message string) []byte {
	body := []byte{0, 1, 1}
	body = append(body, []byte(source)...)
	body = append(body, 0, 1, 1)
	body = append(body, []byte(destination)...)
	body = append(body, 0, esmClass, 0, 0)
	body = append(body, 0, 0)
	body = append(body, 0, 0, coding, 0, byte(len(message)))
	body = append(body, []byte(message)...)
	return body
}

var _ smppInboundStore = (*smppInboundTestStore)(nil)
