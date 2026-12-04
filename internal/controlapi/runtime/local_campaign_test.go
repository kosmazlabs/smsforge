package runtime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	campaignpostgres "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase4"
	"github.com/kosmazlabs/smsforge/internal/messaging/localfixture"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const (
	localCampaignDeployment = localfixture.LocalDeploymentID
	localCampaignTenant     = localfixture.LocalTenantID
	localCampaignActor      = "30000000-0000-4000-8000-000000000001"
	localCampaignRequest    = "40000000-0000-4000-8000-000000000001"
	localCampaignID         = "50000000-0000-4000-8000-000000000001"
	localSegmentVersion     = "60000000-0000-4000-8000-000000000001"
	localTemplateVersion    = "70000000-0000-4000-8000-000000000001"
	localVariantID          = "80000000-0000-4000-8000-000000000001"
	localContactID          = "90000000-0000-4000-8000-000000000001"
	localBrandID            = localfixture.LocalBrandID
	localHeaderID           = localfixture.LocalApprovedHeaderID
)

var localCampaignNow = time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)

type localCampaignClock struct{}

func (localCampaignClock) Now() time.Time { return localCampaignNow }

type localCampaignIDs struct {
	mu   sync.Mutex
	next uint64
}

func (ids *localCampaignIDs) NewID() (string, error) {
	ids.mu.Lock()
	defer ids.mu.Unlock()
	ids.next++
	return fmt.Sprintf("c0000000-0000-4000-8000-%012x", ids.next), nil
}

type localCampaignRepositoryFake struct {
	mu            sync.Mutex
	material      campaignpostgres.SnapshotMaterial
	testMaterial  campaignpostgres.TestSendMaterial
	finalizeCalls int
	finalizeInput campaignpostgres.FinalizeSnapshot
	finalizeScope platformpostgres.Scope
	materialCalls int
	testSendCalls int
}

func (repository *localCampaignRepositoryFake) GetSnapshotMaterial(
	_ context.Context,
	_ platformpostgres.Scope,
	_ string,
	_ string,
) (campaignpostgres.SnapshotMaterial, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.materialCalls++
	return repository.material, nil
}

func (repository *localCampaignRepositoryFake) FinalizeSnapshot(
	_ context.Context,
	scope platformpostgres.Scope,
	input campaignpostgres.FinalizeSnapshot,
) (campaignpostgres.Snapshot, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.finalizeCalls++
	repository.finalizeInput = input
	repository.finalizeScope = scope
	return campaignpostgres.Snapshot{
		ID: input.ID, CampaignID: input.CampaignID,
		SegmentVersionID: input.SegmentVersionID, TemplateVersionID: input.TemplateVersionID,
		PolicyVersion: input.PolicyVersion, PriceVersion: input.PriceVersion,
		TotalCount: input.TotalCount, EligibleCount: input.EligibleCount,
		SuppressedCount: input.SuppressedCount, InvalidCount: input.InvalidCount,
		FinalizedAt: localCampaignNow, CreatedAt: localCampaignNow,
	}, nil
}

func (repository *localCampaignRepositoryFake) GetTestSendMaterial(
	_ context.Context,
	_ platformpostgres.Scope,
	_ string,
) (campaignpostgres.TestSendMaterial, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.testSendCalls++
	return repository.testMaterial, nil
}

type localMessageRepositoryFake struct {
	mu      sync.Mutex
	calls   int
	command worker.PersistCommand
}

func (repository *localMessageRepositoryFake) Accept(
	_ context.Context,
	command worker.PersistCommand,
) (worker.Response, bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.calls++
	repository.command = command
	return command.Response, false, nil
}

func localCampaignScope() platformpostgres.Scope {
	return platformpostgres.Scope{
		DeploymentID: localCampaignDeployment, TenantID: localCampaignTenant,
		ActorID: localCampaignActor, RequestID: localCampaignRequest,
	}
}

func TestLocalProtectorDecryptAuthenticatesTenantFieldAndCiphertext(t *testing.T) {
	t.Parallel()
	protector, err := newLocalProtector(strings.Repeat("local-secret-", 4), false)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := protector.encrypt(localCampaignTenant, "template_body", []byte("Merhaba"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := protector.decrypt(localCampaignTenant, "template_body", ciphertext)
	if err != nil || string(plaintext) != "Merhaba" {
		t.Fatalf("round trip plaintext=%q err=%v", plaintext, err)
	}
	if _, err := protector.decrypt(
		"20000000-0000-4000-8000-000000000002", "template_body", ciphertext,
	); err == nil {
		t.Fatal("cross-tenant ciphertext was accepted")
	}
	if _, err := protector.decrypt(localCampaignTenant, "attributes", ciphertext); err == nil {
		t.Fatal("cross-field ciphertext was accepted")
	}
	var envelope map[string]any
	if json.Unmarshal(ciphertext, &envelope) != nil {
		t.Fatal("ciphertext envelope is not JSON")
	}
	envelope["ciphertext"] = envelope["ciphertext"].(string) + "A"
	tampered, _ := json.Marshal(envelope)
	if _, err := protector.decrypt(localCampaignTenant, "template_body", tampered); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}

func TestLocalSnapshotFinalizerPersistsOnlyMatchedEncryptedEvidence(t *testing.T) {
	t.Parallel()
	protector, err := newLocalProtector(strings.Repeat("snapshot-secret-", 3), false)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := protector.ProtectTemplate(
		context.Background(), localCampaignTenant, "Merhaba {{first_name}}",
	)
	if err != nil {
		t.Fatal(err)
	}
	msisdn, _ := protector.encrypt(localCampaignTenant, "msisdn", []byte("+905551112233"))
	firstName, _ := protector.encrypt(localCampaignTenant, "first_name", []byte("Ayse"))
	attributes, _ := protector.encrypt(
		localCampaignTenant, "attributes", []byte(`{"city":"Ankara","unused":"secret"}`),
	)
	token := protector.token(localCampaignTenant, "msisdn", "+905551112233")
	repository := &localCampaignRepositoryFake{material: campaignpostgres.SnapshotMaterial{
		CampaignID: localCampaignID, CampaignVersion: 3,
		SegmentVersionID: localSegmentVersion, TemplateVersionID: localTemplateVersion,
		PolicyVersion: "tr-v1", BrandID: localBrandID, SenderHeaderID: localHeaderID,
		MessageClass: "transactional",
		RuleAST:      json.RawMessage(`{"op":"eq","field":"tag","value":"vip"}`),
		Variants: []campaignpostgres.SnapshotVariantMaterial{{
			ID: localVariantID, TemplateVersionID: localTemplateVersion,
			Weight: 100, BodyCiphertext: body,
		}},
		Contacts: []campaignpostgres.SnapshotContactMaterial{{
			ID: localContactID, MSISDNCiphertext: msisdn,
			MSISDNToken: hex.EncodeToString(token[:]), FirstNameCiphertext: firstName,
			AttributesCiphertext: attributes, Tags: []string{"vip"}, CreatedAt: localCampaignNow.Add(-time.Hour),
		}},
	}}
	ports, err := localfixture.New(localCampaignDeployment, strings.Repeat("fixture-secret-", 4))
	if err != nil {
		t.Fatal(err)
	}
	finalizer := &localSnapshotFinalizer{
		repository: repository, protector: protector, quotes: ports.Quotes, clock: localCampaignClock{},
	}
	result, err := finalizer.Finalize(context.Background(), localCampaignScope(), phase4.SnapshotFinalizeCommand{
		SnapshotID: "d0000000-0000-4000-8000-000000000001",
		CampaignID: localCampaignID, SegmentVersionID: localSegmentVersion, ExpectedVersion: 3,
	})
	if err != nil || result.EligibleCount != 1 {
		t.Fatalf("finalize result=%#v err=%v", result, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	input := repository.finalizeInput
	if repository.finalizeCalls != 1 || repository.finalizeScope.TenantID != localCampaignTenant ||
		input.TotalCount != 1 || input.EligibleCount != 1 || input.SuppressedCount != 0 ||
		input.InvalidCount != 0 || len(input.Items) != 1 || input.PriceVersion != "local-try-v1" ||
		input.ManifestHash == ([32]byte{}) {
		t.Fatalf("snapshot evidence mismatch: calls=%d scope=%#v input=%#v",
			repository.finalizeCalls, repository.finalizeScope, input)
	}
	serialized, _ := json.Marshal(input.Items)
	if strings.Contains(string(serialized), "+905551112233") || strings.Contains(string(serialized), "Ayse") {
		t.Fatalf("plaintext entered snapshot persistence: %s", serialized)
	}
	variables, err := protector.decrypt(
		localCampaignTenant, "campaign_snapshot_variables", input.Items[0].VariablesCiphertext,
	)
	if err != nil || string(variables) != `{"first_name":"Ayse"}` {
		t.Fatalf("minimal encrypted variables=%s err=%v", variables, err)
	}
}

func TestLocalSnapshotFinalizerRejectsOversizedMaterialBeforeDecrypt(t *testing.T) {
	t.Parallel()
	protector, err := newLocalProtector(strings.Repeat("snapshot-limit-", 3), false)
	if err != nil {
		t.Fatal(err)
	}
	repository := &localCampaignRepositoryFake{material: campaignpostgres.SnapshotMaterial{
		CampaignID: localCampaignID, CampaignVersion: 3,
		SegmentVersionID: localSegmentVersion, TemplateVersionID: localTemplateVersion,
		Variants: []campaignpostgres.SnapshotVariantMaterial{{ID: localVariantID, Weight: 100}},
		Contacts: make([]campaignpostgres.SnapshotContactMaterial, localSnapshotContactLimit+1),
	}}
	finalizer := &localSnapshotFinalizer{
		repository: repository, protector: protector, quotes: nil, clock: localCampaignClock{},
	}
	ports, _ := localfixture.New(localCampaignDeployment, strings.Repeat("fixture-secret-", 4))
	finalizer.quotes = ports.Quotes
	_, err = finalizer.Finalize(context.Background(), localCampaignScope(), phase4.SnapshotFinalizeCommand{
		SnapshotID: "d0000000-0000-4000-8000-000000000001",
		CampaignID: localCampaignID, SegmentVersionID: localSegmentVersion, ExpectedVersion: 3,
	})
	if err == nil {
		t.Fatal("oversized contact projection was accepted")
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.finalizeCalls != 0 {
		t.Fatal("oversized contact projection reached finalize RPC")
	}
}

func TestLocalCampaignTestSendUsesNormalDurableMessageService(t *testing.T) {
	t.Parallel()
	protector, err := newLocalProtector(strings.Repeat("test-send-secret-", 3), false)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := protector.ProtectTemplate(
		context.Background(), localCampaignTenant, "Test {{code}}",
	)
	if err != nil {
		t.Fatal(err)
	}
	campaignRepository := &localCampaignRepositoryFake{testMaterial: campaignpostgres.TestSendMaterial{
		CampaignID: localCampaignID, TemplateVersionID: localTemplateVersion,
		BrandID: localBrandID, SenderHeaderID: localHeaderID,
		MessageClass: "transactional", BodyCiphertext: body,
	}}
	ports, err := localfixture.New(localCampaignDeployment, strings.Repeat("fixture-secret-", 4))
	if err != nil {
		t.Fatal(err)
	}
	messageRepository := &localMessageRepositoryFake{}
	service, err := worker.NewService(
		ports.SendGate, ports.Consent, ports.Quotes, ports.Balance, ports.Protection,
		&localCampaignIDs{}, localCampaignClock{}, messageRepository,
	)
	if err != nil {
		t.Fatal(err)
	}
	recipient := "+905551112233"
	token := protector.token(localCampaignTenant, "msisdn", recipient)
	command, err := domain.PrepareTestSend(domain.Aggregate{
		TenantID: localCampaignTenant, CampaignID: localCampaignID, State: domain.StateDraft, Version: 3,
	}, domain.TestSendRequest{
		TenantID: localCampaignTenant, CampaignID: localCampaignID,
		TemplateVersionID: localTemplateVersion, RecipientToken: hex.EncodeToString(token[:]),
		MessageClass:    "transactional",
		AuthorizationID: "e0000000-0000-4000-8000-000000000001",
		PolicyVersion:   "tr-v1", RequestedAt: localCampaignNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	sender := &localCampaignTestSender{
		repository: campaignRepository, protector: protector,
		submitter: service, clock: localCampaignClock{},
	}
	result, err := sender.Submit(context.Background(), localCampaignScope(), phase4.TestSendSubmission{
		Command: command, Recipient: recipient,
	})
	if err != nil || result.Status != "accepted" || result.ID == "" {
		t.Fatalf("test send result=%#v err=%v", result, err)
	}
	messageRepository.mu.Lock()
	if messageRepository.calls != 1 || messageRepository.command.BatchID != result.ID ||
		messageRepository.command.Identity.TenantID != localCampaignTenant ||
		messageRepository.command.Identity.PrincipalID != localCampaignActor ||
		messageRepository.command.Response.AcceptedCount != 1 {
		t.Fatalf("normal durable service was bypassed: calls=%d command=%#v",
			messageRepository.calls, messageRepository.command)
	}
	serialized, _ := json.Marshal(messageRepository.command)
	messageRepository.mu.Unlock()
	if strings.Contains(string(serialized), recipient) || strings.Contains(string(serialized), "Test TEST") {
		t.Fatalf("durable command leaked plaintext: %s", serialized)
	}
	command.RecipientToken = strings.Repeat("0", 64)
	if _, err := sender.Submit(context.Background(), localCampaignScope(), phase4.TestSendSubmission{
		Command: command, Recipient: recipient,
	}); err == nil {
		t.Fatal("mismatched trusted recipient token was accepted")
	}
	messageRepository.mu.Lock()
	defer messageRepository.mu.Unlock()
	if messageRepository.calls != 1 {
		t.Fatal("mismatched token reached durable message service")
	}
}
