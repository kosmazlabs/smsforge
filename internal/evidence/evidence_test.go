package evidence

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
)

var evidenceNow = time.Date(2026, 8, 23, 12, 0, 0, 0, time.UTC)

func TestT20_ThreeYearOldEvidenceGeneratedUnderSLAAndChainVerifies(t *testing.T) {
	t.Parallel()
	clock := core.NewManualClock(evidenceNow)
	store, err := NewMemoryWORM(core.EnvironmentTest, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	chain := NewChain()
	generator := Generator{Chain: chain, Store: store, Now: clock.Now}
	request := GenerateRequest{TenantID: "tenant_a", EvidenceID: "evidence_three_years", EventType: "message.delivered",
		AggregateID: "message_a", PolicyVersion: "tr-2026-08", EventOccurredAt: evidenceNow.Add(-3 * 365 * 24 * time.Hour),
		RequestedAt: evidenceNow.Add(-2 * time.Minute), Artifacts: []Artifact{
			{Kind: "provider_receipt", ObjectRef: "objects/provider-receipt", SHA256: core.HashCanonical("provider receipt")},
			{Kind: "message_manifest", ObjectRef: "objects/message-manifest", SHA256: core.HashCanonical("message manifest")},
		}}
	manifest, err := generator.Generate(context.Background(), request)
	if err != nil || manifest.GeneratedAt.Sub(request.RequestedAt) >= GenerationSLA || manifest.ObjectVersionID == "" {
		t.Fatalf("evidence generation failed SLA: %#v %v", manifest, err)
	}
	if err := chain.Verify("tenant_a"); err != nil {
		t.Fatalf("hash chain did not verify: %v", err)
	}
	stored, err := store.Get(context.Background(), "tenant_a", manifest.ObjectKey)
	if err != nil || stored.ContentHash != manifest.PayloadHash || stored.ChainHash != manifest.ChainHash {
		t.Fatalf("WORM object does not bind manifest: %#v %v", stored, err)
	}
}

func TestT34_WORMUpdateDeleteAreRejectedAndAudited(t *testing.T) {
	t.Parallel()
	store, err := NewMemoryWORM(core.EnvironmentTest, func() time.Time { return evidenceNow })
	if err != nil {
		t.Fatal(err)
	}
	object := WORMObject{TenantID: "tenant_a", Key: "tenant_a/evidence/e1.json", ContentHash: core.HashCanonical("content"),
		ChainHash: core.HashCanonical("chain"), RetentionUntil: evidenceNow.Add(DefaultRetention)}
	if _, err := store.PutImmutable(context.Background(), object); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(store.AttemptUpdate(object.TenantID, object.Key, "platform_admin", "operator_request"), ErrImmutable) ||
		!errors.Is(store.AttemptDelete(object.TenantID, object.Key, "platform_admin", "operator_request"), ErrImmutable) {
		t.Fatal("WORM mutation was not rejected")
	}
	attempts := store.Attempts()
	if len(attempts) != 2 || attempts[0].ActorID != "platform_admin" || attempts[1].Operation != "delete" {
		t.Fatalf("mutation attempts were not audited: %#v", attempts)
	}
	object.ContentHash = core.HashCanonical("replacement")
	if _, err := store.PutImmutable(context.Background(), object); !errors.Is(err, ErrImmutable) {
		t.Fatalf("overwrite was accepted: %v", err)
	}
}

func TestProductionCannotSelectMemoryWORM(t *testing.T) {
	t.Parallel()
	if _, err := NewMemoryWORM(core.EnvironmentProductionPrimary, func() time.Time { return evidenceNow }); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("production selected fake WORM: %v", err)
	}
}

func TestKEPEvidencePortUsesExistingAdapterContract(t *testing.T) {
	t.Parallel()
	fake, err := kep.NewFakeKEP(core.ScenarioConfig{Environment: core.EnvironmentTest, ScenarioID: kep.ScenarioSuccess,
		Clock: core.NewManualClock(evidenceNow), IDs: core.NewCounterIDSource("phase4-kep")})
	if err != nil {
		t.Fatal(err)
	}
	request := kep.SendRequest{Meta: core.RequestMeta{TenantID: "tenant_a", AggregateID: "campaign_a", IdempotencyKey: "kep_evidence_1",
		RequestHash: core.HashCanonical("kep evidence request")}, KepAddressToken: "kep_address_token", Purpose: kep.PurposeNotification,
		SubjectToken: "subject_token", BodyObjectRef: "objects/body", BodySHA256: core.HashCanonical("body")}
	receipt, err := ArchiveKEP(context.Background(), fake, request)
	if err != nil || receipt.EvidenceRef == "" || receipt.TenantID != "tenant_a" {
		t.Fatalf("KEP receipt was not evidence-bound: %#v %v", receipt, err)
	}
}
