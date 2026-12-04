package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	campaignpostgres "github.com/kosmazlabs/smsforge/internal/campaign/postgres"
	"github.com/kosmazlabs/smsforge/internal/contacts"
	"github.com/kosmazlabs/smsforge/internal/controlapi/phase4"
	"github.com/kosmazlabs/smsforge/internal/messaging"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const localSnapshotContactLimit = 1000

var templateVariablePattern = regexp.MustCompile(`\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}`)

type localCampaignRepository interface {
	GetSnapshotMaterial(context.Context, platformpostgres.Scope, string, string) (campaignpostgres.SnapshotMaterial, error)
	FinalizeSnapshot(context.Context, platformpostgres.Scope, campaignpostgres.FinalizeSnapshot) (campaignpostgres.Snapshot, error)
	GetTestSendMaterial(context.Context, platformpostgres.Scope, string) (campaignpostgres.TestSendMaterial, error)
}

type localSnapshotFinalizer struct {
	repository localCampaignRepository
	protector  *localProtector
	quotes     worker.QuotePort
	clock      worker.Clock
}

func (finalizer *localSnapshotFinalizer) Finalize(
	ctx context.Context,
	scope platformpostgres.Scope,
	command phase4.SnapshotFinalizeCommand,
) (campaignpostgres.Snapshot, error) {
	if finalizer == nil || finalizer.repository == nil || finalizer.protector == nil ||
		finalizer.quotes == nil || finalizer.clock == nil || ctx == nil || ctx.Err() != nil {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	material, err := finalizer.repository.GetSnapshotMaterial(ctx, scope, command.CampaignID, command.SegmentVersionID)
	if err != nil {
		return campaignpostgres.Snapshot{}, err
	}
	if material.CampaignID != command.CampaignID || material.SegmentVersionID != command.SegmentVersionID ||
		material.CampaignVersion != command.ExpectedVersion || material.TemplateVersionID == "" ||
		len(material.Contacts) > localSnapshotContactLimit || len(material.Variants) == 0 {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	rule, err := domain.ParseRule(material.RuleAST)
	if err != nil {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	variants, bodies, err := finalizer.variantMaterial(scope.TenantID, material.Variants)
	if err != nil {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	now := finalizer.clock.Now().UTC()
	if now.IsZero() {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	identity := worker.Identity{
		DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
		PrincipalID: scope.ActorID, RequestID: scope.RequestID,
	}
	recipients := make([]domain.RecipientSnapshot, 0, len(material.Contacts))
	items := make([]campaignpostgres.FinalizeSnapshotItem, 0, len(material.Contacts))
	var total, suppressed, invalid int64
	priceVersion := ""
	for _, current := range material.Contacts {
		view, variables, recipientToken, materialErr := finalizer.contactMaterial(scope.TenantID, current)
		if materialErr != nil {
			return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
		}
		matched, matchErr := domain.Match(rule, view)
		if matchErr != nil {
			return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
		}
		if !matched {
			continue
		}
		total++
		if current.Suppressed {
			suppressed++
			continue
		}
		variantID, assignmentErr := chooseVariant(scope.TenantID, material.CampaignID, current.MSISDNToken, variants)
		if assignmentErr != nil {
			return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
		}
		selectedVariables, variablesErr := selectTemplateVariables(bodies[variantID], variables)
		if variablesErr != nil {
			invalid++
			continue
		}
		quote, quoteErr := finalizer.quotes.Quote(
			ctx, identity, bodies[variantID], selectedVariables,
			messaging.ClassifyMessage(messaging.ClassificationInput{
				RequestedClass: material.MessageClass, Workflow: messaging.WorkflowGeneral,
			}),
		)
		if quoteErr != nil || quote.PriceVersion == "" {
			invalid++
			continue
		}
		if priceVersion == "" {
			priceVersion = quote.PriceVersion
		} else if priceVersion != quote.PriceVersion {
			return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
		}
		protectedVariables, protectErr := json.Marshal(selectedVariables)
		if protectErr != nil {
			return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
		}
		variablesCiphertext, protectErr := finalizer.protector.encrypt(
			scope.TenantID, "campaign_snapshot_variables", protectedVariables,
		)
		if protectErr != nil {
			return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
		}
		recipients = append(recipients, domain.RecipientSnapshot{
			ContactID: current.ID, RecipientToken: current.MSISDNToken,
			Variables: selectedVariables, VariantID: variantID,
			RenderedBodyHash: quote.RenderedBodyHash, QuoteHash: quote.SnapshotHash,
		})
		items = append(items, campaignpostgres.FinalizeSnapshotItem{
			ContactID: current.ID, VariantID: variantID, RecipientToken: hex.EncodeToString(recipientToken[:]),
			VariablesCiphertext: variablesCiphertext,
			RenderedBodyHash:    quote.RenderedBodyHash, QuoteHash: quote.SnapshotHash,
		})
	}
	if len(recipients) == 0 || priceVersion == "" {
		return campaignpostgres.Snapshot{}, campaignpostgres.ErrInvalidState
	}
	snapshot, err := domain.NewSnapshot(domain.SnapshotInput{
		TenantID: scope.TenantID, CampaignID: material.CampaignID,
		SegmentVersionID: material.SegmentVersionID, TemplateVersionID: material.TemplateVersionID,
		PolicyVersion: material.PolicyVersion, PriceVersion: priceVersion,
		CreatedAt: now, Recipients: recipients,
	})
	if err != nil || snapshot.Verify() != nil {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	manifest, decodeErr := hex.DecodeString(snapshot.ManifestHash)
	if decodeErr != nil || len(manifest) != sha256.Size {
		return campaignpostgres.Snapshot{}, phase4.ErrSnapshotUnavailable
	}
	var manifestHash [sha256.Size]byte
	copy(manifestHash[:], manifest)
	return finalizer.repository.FinalizeSnapshot(ctx, scope, campaignpostgres.FinalizeSnapshot{
		ID: command.SnapshotID, CampaignID: material.CampaignID,
		SegmentVersionID: material.SegmentVersionID, TemplateVersionID: material.TemplateVersionID,
		PolicyVersion: material.PolicyVersion, PriceVersion: priceVersion, ManifestHash: manifestHash,
		ExpectedVersion: command.ExpectedVersion, TotalCount: total,
		EligibleCount: int64(len(items)), SuppressedCount: suppressed, InvalidCount: invalid,
		Items: items,
	})
}

func (finalizer *localSnapshotFinalizer) variantMaterial(
	tenantID string,
	input []campaignpostgres.SnapshotVariantMaterial,
) ([]domain.VariantWeight, map[string]string, error) {
	weights := make([]domain.VariantWeight, 0, len(input))
	bodies := make(map[string]string, len(input))
	for _, variant := range input {
		body, err := finalizer.protector.decrypt(tenantID, "template_body", variant.BodyCiphertext)
		if err != nil || len(body) == 0 {
			return nil, nil, phase4.ErrSnapshotUnavailable
		}
		weights = append(weights, domain.VariantWeight{VariantID: variant.ID, Weight: variant.Weight})
		bodies[variant.ID] = string(body)
	}
	return weights, bodies, nil
}

func (finalizer *localSnapshotFinalizer) contactMaterial(
	tenantID string,
	input campaignpostgres.SnapshotContactMaterial,
) (domain.ContactView, map[string]string, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	msisdn, err := finalizer.protector.decrypt(tenantID, "msisdn", input.MSISDNCiphertext)
	if err != nil {
		return domain.ContactView{}, nil, zero, err
	}
	normalized, err := contacts.NormalizeTRMSISDN(string(msisdn))
	if err != nil {
		return domain.ContactView{}, nil, zero, err
	}
	attributesRaw, err := finalizer.protector.decrypt(tenantID, "attributes", input.AttributesCiphertext)
	if err != nil {
		return domain.ContactView{}, nil, zero, err
	}
	attributes := make(map[string]string)
	if json.Unmarshal(attributesRaw, &attributes) != nil {
		return domain.ContactView{}, nil, zero, phase4.ErrSnapshotUnavailable
	}
	variables := cloneStrings(attributes)
	for field, encoded := range map[string]json.RawMessage{
		"first_name": input.FirstNameCiphertext, "last_name": input.LastNameCiphertext,
	} {
		if len(encoded) == 0 || string(encoded) == "null" {
			continue
		}
		value, decryptErr := finalizer.protector.decrypt(tenantID, field, encoded)
		if decryptErr != nil {
			return domain.ContactView{}, nil, zero, decryptErr
		}
		variables[field] = string(value)
	}
	token := finalizer.protector.token(tenantID, "msisdn", normalized)
	if hex.EncodeToString(token[:]) != input.MSISDNToken {
		return domain.ContactView{}, nil, zero, phase4.ErrSnapshotUnavailable
	}
	return domain.ContactView{
		ContactID: input.ID, ListIDs: append([]string(nil), input.ListIDs...),
		Tags: append([]string(nil), input.Tags...), Attributes: attributes, CreatedAt: input.CreatedAt,
	}, variables, token, nil
}

func chooseVariant(tenantID, campaignID, token string, variants []domain.VariantWeight) (string, error) {
	if len(variants) == 1 && variants[0].VariantID != "" && variants[0].Weight > 0 {
		return variants[0].VariantID, nil
	}
	return domain.AssignVariant(tenantID, campaignID, token, variants)
}

func selectTemplateVariables(body string, available map[string]string) (map[string]string, error) {
	matches := templateVariablePattern.FindAllStringSubmatch(body, -1)
	selected := make(map[string]string, len(matches))
	for _, match := range matches {
		value, ok := available[match[1]]
		if !ok {
			return nil, errors.New("missing template variable")
		}
		selected[match[1]] = value
	}
	return selected, nil
}

func cloneStrings(input map[string]string) map[string]string {
	output := make(map[string]string, len(input))
	for key, value := range input {
		output[key] = value
	}
	return output
}

type localCampaignTestSender struct {
	repository localCampaignRepository
	protector  *localProtector
	submitter  *worker.Service
	clock      worker.Clock
}

func (sender *localCampaignTestSender) Submit(
	ctx context.Context,
	scope platformpostgres.Scope,
	input phase4.TestSendSubmission,
) (phase4.TestSendResult, error) {
	if sender == nil || sender.repository == nil || sender.protector == nil || sender.submitter == nil ||
		sender.clock == nil || ctx == nil || ctx.Err() != nil || input.Recipient == "" ||
		input.Command.TenantID != scope.TenantID || input.Command.CampaignID == "" {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	normalized, err := contacts.NormalizeTRMSISDN(input.Recipient)
	if err != nil {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	token := sender.protector.token(scope.TenantID, "msisdn", normalized)
	if input.Command.RecipientToken != hex.EncodeToString(token[:]) {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	material, err := sender.repository.GetTestSendMaterial(ctx, scope, input.Command.CampaignID)
	if err != nil {
		return phase4.TestSendResult{}, err
	}
	if material.CampaignID != input.Command.CampaignID || material.TemplateVersionID != input.Command.TemplateVersionID {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	body, err := sender.protector.decrypt(scope.TenantID, "template_body", material.BodyCiphertext)
	if err != nil || len(body) == 0 {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	variables := make(map[string]any)
	for _, match := range templateVariablePattern.FindAllStringSubmatch(string(body), -1) {
		variables[match[1]] = "TEST"
	}
	scoped, err := messagingpostgres.WithRequestScope(ctx, messagingpostgres.RequestScope{
		TenantID: scope.TenantID, ActorID: scope.ActorID, RequestID: scope.RequestID,
	})
	if err != nil {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	response, _, err := sender.submitter.Submit(scoped, worker.SubmitCommand{
		Identity: worker.Identity{
			DeploymentID: scope.DeploymentID, TenantID: scope.TenantID,
			PrincipalID: scope.ActorID, RequestID: scope.RequestID,
		},
		Endpoint: "/v1/messages", IdempotencyKey: input.Command.TestSendID,
		Submission: worker.Submission{
			BrandID: material.BrandID, HeaderID: material.SenderHeaderID,
			MessageClass: material.MessageClass, Body: string(body),
			Recipients: []worker.RecipientInput{{MSISDN: normalized, Variables: variables}},
		},
	})
	if err != nil || response.AcceptedCount != 1 || response.BatchID == "" {
		return phase4.TestSendResult{}, phase4.ErrTestSenderUnavailable
	}
	createdAt := sender.clock.Now().UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	return phase4.TestSendResult{ID: response.BatchID, Status: "accepted", CreatedAt: createdAt}, nil
}
