package postgres

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/messaging/pipeline"
)

func TestProtectedPayloadRepositoryUsesExactScopedRPC(t *testing.T) {
	t.Parallel()
	const (
		messageID  = "a2000000-0000-4000-8000-000000000001"
		providerID = "carrier-a"
		destRef    = "enc://routing/source-destination"
		bodyRef    = "enc://routing/source-body"
		keyRef     = "vault://providers/carrier-a/payload/v1"
	)
	nonce := bytes.Repeat([]byte{0x11}, 12)
	ciphertext := bytes.Repeat([]byte{0x22}, 64)
	runner := &recordingRunner{rowFunc: func(query string, arguments []any) Row {
		if !strings.Contains(query, "messaging.resolve_protected_payload_v1($1,$2,$3,$4,$5,$6)") || len(arguments) != 6 ||
			arguments[0] != postgresTenant || arguments[1] != messageID || arguments[2] != providerID ||
			arguments[3] != destRef || arguments[4] != bodyRef || arguments[5] != postgresActor {
			t.Fatalf("unsafe protected payload query=%s args=%#v", query, arguments)
		}
		return valueRow{values: []any{
			"message_source_v1", keyRef, append([]byte(nil), nonce...), append([]byte(nil), ciphertext...),
			"LOCALSMS", "gsm7", uint32(12), uint32(1),
		}}
	}}
	repository := &ProtectedPayloadRepository{runner: runner, deploymentID: postgresDeployment}
	scope := pipeline.Scope{TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest}
	source, err := repository.ResolveProtectedPayload(context.Background(), ProtectedPayloadQuery{
		Scope: scope, MessageID: messageID, ProviderID: providerID,
		EncryptedDestinationRef: destRef, EncryptedBodyRef: bodyRef,
	})
	if err != nil || source.Format != "message_source_v1" || source.KeyRef != keyRef ||
		source.SourceAddress != "LOCALSMS" || source.Encoding != "gsm7" || source.EncodedUnits != 12 ||
		source.Segments != 1 || !bytes.Equal(source.Nonce, nonce) || !bytes.Equal(source.Ciphertext, ciphertext) {
		t.Fatalf("source=%+v err=%v", source, err)
	}
	runner.mu.Lock()
	if len(runner.scopes) != 1 || runner.scopes[0].DeploymentID != postgresDeployment ||
		runner.scopes[0].TenantID != postgresTenant || runner.scopes[0].ActorID != postgresActor ||
		runner.scopes[0].RequestID != postgresRequest || len(runner.queries) != 1 {
		runner.mu.Unlock()
		t.Fatalf("scopes=%#v queries=%#v", runner.scopes, runner.queries)
	}
	runner.mu.Unlock()

	invalid := ProtectedPayloadQuery{
		Scope: scope, MessageID: messageID, ProviderID: providerID,
		EncryptedDestinationRef: destRef, EncryptedBodyRef: "plaintext-body",
	}
	if _, err := repository.ResolveProtectedPayload(context.Background(), invalid); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("invalid ref error=%v", err)
	}
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if len(runner.queries) != 1 {
		t.Fatal("invalid scope reached PostgreSQL")
	}
}

func TestProtectedPayloadRepositoryZerosCorruptMaterial(t *testing.T) {
	t.Parallel()
	nonce := bytes.Repeat([]byte{0x31}, 12)
	ciphertext := bytes.Repeat([]byte{0x41}, 64)
	runner := &recordingRunner{rowFunc: func(string, []any) Row {
		return valueRow{values: []any{
			"message_source_v1", "vault://providers/carrier-a/payload/v1", nonce, ciphertext,
			"mixedCase", "gsm7", uint32(1), uint32(1),
		}}
	}}
	repository := &ProtectedPayloadRepository{runner: runner, deploymentID: postgresDeployment}
	_, err := repository.ResolveProtectedPayload(context.Background(), ProtectedPayloadQuery{
		Scope:     pipeline.Scope{TenantID: postgresTenant, ActorID: postgresActor, RequestID: postgresRequest},
		MessageID: "a2000000-0000-4000-8000-000000000002", ProviderID: "carrier-a",
		EncryptedDestinationRef: "enc://routing/source-destination", EncryptedBodyRef: "enc://routing/source-body",
	})
	if !errors.Is(err, ErrCorruptRecord) {
		t.Fatalf("corrupt material error=%v", err)
	}
	if !bytes.Equal(nonce, make([]byte, len(nonce))) || !bytes.Equal(ciphertext, make([]byte, len(ciphertext))) {
		t.Fatal("corrupt source material was not zeroed")
	}
}
