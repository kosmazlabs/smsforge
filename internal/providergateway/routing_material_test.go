package providergateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const (
	routingTestDeployment = "a1000000-0000-4000-8000-000000000001"
	routingTestTenant     = "a1000000-0000-4000-8000-000000000002"
	routingTestActor      = "a1000000-0000-4000-8000-000000000003"
	routingTestRequest    = "a1000000-0000-4000-8000-000000000004"
	routingTestMessage    = "a1000000-0000-4000-8000-000000000005"
	routingTestAttempt    = "a1000000-0000-4000-8000-000000000006"
	routingTestDest       = "+905551112233"
)

type versionedPayloadCredentials struct {
	mu   sync.RWMutex
	keys map[string][]byte
	seen []string
}

func (credentials *versionedPayloadCredentials) ReadCredential(ctx context.Context, reference string, field CredentialField) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || field != CredentialPayloadAEADKey {
		return nil, errors.New("credential unavailable")
	}
	credentials.mu.Lock()
	defer credentials.mu.Unlock()
	key, found := credentials.keys[reference]
	if !found || len(key) != 32 {
		return nil, errors.New("credential unavailable")
	}
	credentials.seen = append(credentials.seen, reference)
	return []byte(base64.StdEncoding.EncodeToString(key)), nil
}

func (credentials *versionedPayloadCredentials) saw(reference string) bool {
	credentials.mu.RLock()
	defer credentials.mu.RUnlock()
	for _, candidate := range credentials.seen {
		if candidate == reference {
			return true
		}
	}
	return false
}

type protectedPayloadMemoryStore struct {
	mu       sync.Mutex
	material messagingpostgres.ProtectedPayloadSource
	query    messagingpostgres.ProtectedPayloadQuery
	err      error
}

func (store *protectedPayloadMemoryStore) ResolveProtectedPayload(_ context.Context, query messagingpostgres.ProtectedPayloadQuery) (messagingpostgres.ProtectedPayloadSource, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.query = query
	if store.err != nil {
		return messagingpostgres.ProtectedPayloadSource{}, store.err
	}
	result := store.material
	result.Nonce = append([]byte(nil), store.material.Nonce...)
	result.Ciphertext = append([]byte(nil), store.material.Ciphertext...)
	return result, nil
}

func TestRoutingPayloadRESTEndToEndRotatesKeyAndIsDeterministic(t *testing.T) {
	const (
		sourceKeyRef = "vault://providers/telnyx/payload/v1"
		finalKeyRef  = "vault://providers/telnyx/payload/v2"
		providerID   = "telnyx"
		body         = "fixture body"
	)
	credentials := &versionedPayloadCredentials{keys: map[string][]byte{
		sourceKeyRef: bytes.Repeat([]byte{0x31}, 32),
		finalKeyRef:  bytes.Repeat([]byte{0x72}, 32),
	}}
	protected := protectRoutingFixture(t, credentials, sourceKeyRef, body)
	sourceStore := &protectedPayloadMemoryStore{material: protectedSourceFixture(protected, "LOCALSMS", "gsm7", uint32(len(body)), 1)}
	writer, err := NewRoutingPayloadWriter(context.Background(), RoutingPayloadWriterConfig{
		Mode: ModeTelnyxREST, DeploymentID: routingTestDeployment,
		ProviderID: providerID, KeyRef: finalKeyRef,
	}, sourceStore, credentials)
	if err != nil {
		t.Fatal(err)
	}
	request := routingPayloadRequest(providerID, routingTestTenant, protected)
	first, err := writer.Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	second, err := writer.Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if first.KeyRef != finalKeyRef || first.Format != "telnyx_rest_v1" ||
		!bytes.Equal(first.Nonce, second.Nonce) || !bytes.Equal(first.Ciphertext, second.Ciphertext) ||
		first.CiphertextHash != second.CiphertextHash {
		t.Fatalf("non-deterministic or unversioned material: first=%+v second=%+v", first, second)
	}
	if !credentials.saw(sourceKeyRef) || !credentials.saw(finalKeyRef) {
		t.Fatal("source and current provider key versions were not both resolved")
	}

	providerStore := &providerPayloadMemoryStore{material: messagingpostgres.ProviderPayloadMaterial{
		Format: first.Format, KeyRef: first.KeyRef,
		Nonce: append([]byte(nil), first.Nonce...), Ciphertext: append([]byte(nil), first.Ciphertext...),
	}}
	resolver, err := newPostgresPayloadResolver(ModeTelnyxREST, routingTestDeployment, providerStore, credentials)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := resolver.Resolve(context.Background(), routingAttempt(providerID, protected))
	if err != nil || payload.To != routingTestDest || payload.From != "LOCALSMS" || payload.Text != body {
		t.Fatalf("payload=%+v err=%v", payload, err)
	}
	sourceStore.mu.Lock()
	query := sourceStore.query
	sourceStore.mu.Unlock()
	if query.Scope.TenantID != routingTestTenant || query.Scope.ActorID != routingTestActor ||
		query.Scope.RequestID != routingTestRequest || query.MessageID != routingTestMessage ||
		query.ProviderID != providerID || query.EncryptedDestinationRef != protected.EncryptedDestinationRef ||
		query.EncryptedBodyRef != protected.EncryptedBodyRef {
		t.Fatalf("source query was not exactly bound: %+v", query)
	}

	const workers = 32
	start := make(chan struct{})
	results := make(chan pipeline.ProviderPayloadMaterial, workers)
	errorsChannel := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			material, prepareErr := writer.Prepare(context.Background(), request)
			if prepareErr != nil {
				errorsChannel <- prepareErr
				return
			}
			results <- material
		}()
	}
	close(start)
	group.Wait()
	close(results)
	close(errorsChannel)
	for prepareErr := range errorsChannel {
		t.Fatal(prepareErr)
	}
	for material := range results {
		if material.KeyRef != first.KeyRef || material.Format != first.Format ||
			!bytes.Equal(material.Nonce, first.Nonce) || !bytes.Equal(material.Ciphertext, first.Ciphertext) ||
			material.CiphertextHash != first.CiphertextHash {
			t.Fatal("concurrent replay produced different provider material")
		}
	}
	const (
		finalAlias  = "vault://providers/telnyx/payload/v2-alias"
		sourceAlias = "vault://providers/telnyx/payload/v1-alias"
	)
	credentials.mu.Lock()
	credentials.keys[finalAlias] = append([]byte(nil), credentials.keys[finalKeyRef]...)
	credentials.keys[sourceAlias] = append([]byte(nil), credentials.keys[sourceKeyRef]...)
	credentials.mu.Unlock()
	providerStore.mu.Lock()
	providerStore.material.KeyRef = finalAlias
	providerStore.mu.Unlock()
	if _, err := resolver.Resolve(context.Background(), routingAttempt(providerID, protected)); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("same-key final key_ref substitution opened: %v", err)
	}
	sourceStore.mu.Lock()
	sourceStore.material.KeyRef = sourceAlias
	sourceStore.mu.Unlock()
	if _, err := writer.Prepare(context.Background(), request); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("same-key source key_ref substitution opened: %v", err)
	}
}

func TestRoutingPayloadWriterRejectsTamperAndTenantConfusion(t *testing.T) {
	const (
		keyRef     = "kms://providers/carrier-a/payload/v1"
		providerID = "carrier-a"
	)
	credentials := &versionedPayloadCredentials{keys: map[string][]byte{keyRef: bytes.Repeat([]byte{0x49}, 32)}}
	protected := protectRoutingFixture(t, credentials, keyRef, "tamper fixture")
	store := &protectedPayloadMemoryStore{material: protectedSourceFixture(protected, "LOCALSMS", "gsm7", 14, 1)}
	writer, err := NewRoutingPayloadWriter(context.Background(), RoutingPayloadWriterConfig{
		Mode: ModeGenericSMPP, DeploymentID: routingTestDeployment, ProviderID: providerID,
		KeyRef: keyRef, ConcatMode: provider.ConcatUDH,
	}, store, credentials)
	if err != nil {
		t.Fatal(err)
	}
	wrongTenant := routingPayloadRequest(providerID, "a1000000-0000-4000-8000-000000000099", protected)
	if _, err := writer.Prepare(context.Background(), wrongTenant); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("cross-tenant source opened: %v", err)
	}
	store.mu.Lock()
	store.material.Ciphertext[len(store.material.Ciphertext)-1] ^= 1
	store.mu.Unlock()
	if _, err := writer.Prepare(context.Background(), routingPayloadRequest(providerID, routingTestTenant, protected)); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("tampered source opened: %v", err)
	}
	store.mu.Lock()
	store.material.Ciphertext[len(store.material.Ciphertext)-1] ^= 1
	store.mu.Unlock()
	credentials.mu.Lock()
	delete(credentials.keys, keyRef)
	credentials.mu.Unlock()
	if _, err := writer.Prepare(context.Background(), routingPayloadRequest(providerID, routingTestTenant, protected)); !errors.Is(err, ErrProviderPayloadMaterial) {
		t.Fatalf("missing source key did not fail closed: %v", err)
	}
}

func TestRoutingPayloadSMPPUDHMultipartRoundTrip(t *testing.T) {
	const (
		keyRef     = "vault://providers/carrier-a/payload/v1"
		providerID = "carrier-a"
	)
	body := strings.Repeat("A", 161)
	credentials := &versionedPayloadCredentials{keys: map[string][]byte{keyRef: bytes.Repeat([]byte{0x5a}, 32)}}
	protected := protectRoutingFixture(t, credentials, keyRef, body)
	sourceStore := &protectedPayloadMemoryStore{material: protectedSourceFixture(protected, "LOCALSMS", "gsm7", 161, 2)}
	writer, err := NewRoutingPayloadWriter(context.Background(), RoutingPayloadWriterConfig{
		Mode: ModeGenericSMPP, DeploymentID: routingTestDeployment, ProviderID: providerID,
		KeyRef: keyRef, ConcatMode: provider.ConcatUDH,
	}, sourceStore, credentials)
	if err != nil {
		t.Fatal(err)
	}
	material, err := writer.Prepare(context.Background(), routingPayloadRequest(providerID, routingTestTenant, protected))
	if err != nil {
		t.Fatal(err)
	}
	providerStore := &providerPayloadMemoryStore{material: messagingpostgres.ProviderPayloadMaterial{
		Format: material.Format, KeyRef: material.KeyRef,
		Nonce: append([]byte(nil), material.Nonce...), Ciphertext: append([]byte(nil), material.Ciphertext...),
	}}
	resolver, err := newPostgresPayloadResolver(ModeGenericSMPP, routingTestDeployment, providerStore, credentials)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := resolver.ResolveSMPP(context.Background(), routingAttempt(providerID, protected))
	if err != nil {
		t.Fatal(err)
	}
	defer zeroSMPPPayload(&payload)
	if string(payload.SourceAddress) != "LOCALSMS" || string(payload.DestinationAddress) != routingTestDest || len(payload.Parts) != 2 {
		t.Fatalf("payload=%+v", payload)
	}
	first, second := payload.Parts[0], payload.Parts[1]
	if first.DataCoding != 0 || second.DataCoding != 0 || first.ESMClass != 0x40 || second.ESMClass != 0x40 ||
		len(first.Body) != 159 || len(second.Body) != 14 ||
		!bytes.Equal(first.Body[:3], []byte{5, 0, 3}) || !bytes.Equal(second.Body[:3], []byte{5, 0, 3}) ||
		first.Body[3] == 0 || first.Body[3] != second.Body[3] || first.Body[4] != 2 || second.Body[4] != 2 ||
		first.Body[5] != 1 || second.Body[5] != 2 ||
		!bytes.Equal(first.Body[6:], bytes.Repeat([]byte{'A'}, 153)) ||
		!bytes.Equal(second.Body[6:], bytes.Repeat([]byte{'A'}, 8)) {
		t.Fatalf("invalid UDH multipart payload: first=%+v second=%+v", first, second)
	}
}

func protectRoutingFixture(t *testing.T, credentials CredentialBackend, keyRef, body string) worker.ProtectedPayload {
	t.Helper()
	protection, err := NewRoutingPayloadProtection(context.Background(), routingTestDeployment, keyRef, credentials)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := protection.ProtectMessage(context.Background(), worker.Identity{
		DeploymentID: routingTestDeployment, TenantID: routingTestTenant,
		PrincipalID: routingTestActor, RequestID: routingTestRequest,
	}, routingTestMessage, routingTestDest, body)
	if err != nil || protected.Material == nil {
		t.Fatalf("protected=%+v err=%v", protected, err)
	}
	return protected
}

func protectedSourceFixture(protected worker.ProtectedPayload, source, encoding string, units, segments uint32) messagingpostgres.ProtectedPayloadSource {
	return messagingpostgres.ProtectedPayloadSource{
		Format: protected.Material.Format, KeyRef: protected.Material.KeyRef,
		Nonce:         append([]byte(nil), protected.Material.Nonce...),
		Ciphertext:    append([]byte(nil), protected.Material.Ciphertext...),
		SourceAddress: source, Encoding: encoding, EncodedUnits: units, Segments: segments,
	}
}

func routingPayloadRequest(providerID, tenantID string, protected worker.ProtectedPayload) pipeline.ProviderPayloadRequest {
	return pipeline.ProviderPayloadRequest{
		Scope:     pipeline.Scope{TenantID: tenantID, ActorID: routingTestActor, RequestID: routingTestRequest},
		MessageID: routingTestMessage, ProviderID: providerID,
		EncryptedDestinationRef: protected.EncryptedDestinationRef,
		EncryptedBodyRef:        protected.EncryptedBodyRef,
	}
}

func routingAttempt(providerID string, protected worker.ProtectedPayload) provider.DispatchAttempt {
	return provider.DispatchAttempt{
		Meta: core.RequestMeta{TenantID: routingTestTenant}, DeploymentID: routingTestDeployment,
		MessageID: routingTestMessage, AttemptID: routingTestAttempt, ProviderID: providerID,
		Message: provider.NormalizedMessage{
			MessageID: routingTestMessage, EncryptedDestinationRef: protected.EncryptedDestinationRef,
			EncryptedBodyRef: protected.EncryptedBodyRef,
		},
	}
}

var _ protectedPayloadSourceStore = (*protectedPayloadMemoryStore)(nil)
