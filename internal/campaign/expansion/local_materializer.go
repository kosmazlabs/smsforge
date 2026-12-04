package expansion

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	"github.com/kosmazlabs/smsforge/internal/contacts"
	"github.com/kosmazlabs/smsforge/internal/messaging"
	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

var templateVariablePattern = regexp.MustCompile(`\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}`)

// LocalMaterializer is deliberately constructible only by a composition root
// that has already authorized local/CI fixtures. It is wire-compatible with
// the control-api local PII protector, so contacts/templates created through
// the real HTTP surface can be expanded locally without plaintext persistence.
type LocalMaterializer struct {
	master [sha256.Size]byte
	random io.Reader
	quotes worker.QuotePort
}

func NewLocalMaterializer(secret string, quotes worker.QuotePort) (*LocalMaterializer, error) {
	if len(secret) < 16 || len(secret) > 4096 || strings.ContainsAny(secret, "\x00\r\n") || quotes == nil {
		return nil, ErrInvalidConfig
	}
	return &LocalMaterializer{
		master: sha256.Sum256([]byte("sms/control/pii/v1\x00" + secret)),
		random: rand.Reader, quotes: quotes,
	}, nil
}

func (materializer *LocalMaterializer) Materialize(
	ctx context.Context,
	job Job,
	contact Contact,
	rule domain.Rule,
) (Materialized, error) {
	if materializer == nil || materializer.quotes == nil || ctx == nil || ctx.Err() != nil ||
		job.TenantID == "" || contact.ID == "" || len(job.Variants) == 0 {
		return Materialized{}, ErrUnavailable
	}
	msisdn, err := materializer.decrypt(job.TenantID, "msisdn", contact.MSISDNCiphertext)
	if err != nil {
		return Materialized{}, err
	}
	normalized, err := contacts.NormalizeTRMSISDN(string(msisdn))
	if err != nil {
		return Materialized{Disposition: DispositionInvalid}, nil
	}
	token := materializer.token(job.TenantID, "msisdn", normalized)
	if hex.EncodeToString(token[:]) != contact.MSISDNToken {
		return Materialized{}, ErrUnavailable
	}
	attributesRaw, err := materializer.decrypt(job.TenantID, "attributes", contact.AttributesCiphertext)
	if err != nil {
		return Materialized{}, err
	}
	attributes := make(map[string]string)
	if json.Unmarshal(attributesRaw, &attributes) != nil {
		return Materialized{Disposition: DispositionInvalid}, nil
	}
	matched, err := domain.Match(rule, domain.ContactView{
		ContactID: contact.ID, ListIDs: contact.ListIDs, Tags: contact.Tags,
		Attributes: attributes, CreatedAt: contact.CreatedAt,
	})
	if err != nil {
		return Materialized{}, err
	}
	if !matched {
		// Unmatched contacts are not part of snapshot counts. The worker treats
		// this as a zero-count invalid only if returned; use the private sentinel.
		return Materialized{Disposition: DispositionUnmatched}, nil
	}
	if contact.Suppressed {
		return Materialized{Disposition: DispositionSuppressed}, nil
	}
	variables := cloneStrings(attributes)
	for field, encoded := range map[string]json.RawMessage{
		"first_name": contact.FirstNameCiphertext, "last_name": contact.LastNameCiphertext,
	} {
		if len(encoded) == 0 || string(encoded) == "null" {
			continue
		}
		value, decryptErr := materializer.decrypt(job.TenantID, field, encoded)
		if decryptErr != nil {
			return Materialized{}, decryptErr
		}
		variables[field] = string(value)
	}
	variantID, body, err := materializer.selectVariant(job, contact.MSISDNToken)
	if err != nil {
		return Materialized{}, err
	}
	selected, err := selectVariables(body, variables)
	if err != nil {
		return Materialized{Disposition: DispositionInvalid}, nil
	}
	quote, err := materializer.quotes.Quote(ctx, worker.Identity{
		DeploymentID: job.DeploymentID, TenantID: job.TenantID,
	}, body, selected, messaging.ClassifyMessage(messaging.ClassificationInput{
		RequestedClass: job.MessageClass, Workflow: messaging.WorkflowGeneral,
	}))
	if err != nil || quote.PriceVersion == "" || len(quote.RenderedBodyHash) != sha256.Size*2 ||
		len(quote.SnapshotHash) != sha256.Size*2 {
		return Materialized{Disposition: DispositionInvalid}, nil
	}
	plainVariables, err := json.Marshal(selected)
	if err != nil {
		return Materialized{}, ErrUnavailable
	}
	ciphertext, err := materializer.encrypt(job.TenantID, "campaign_snapshot_variables", plainVariables)
	if err != nil {
		return Materialized{}, err
	}
	variablesHash := CanonicalVariablesHash(selected)
	item := Item{
		ID: DeterministicItemID(job.ID, contact.ID), ContactID: contact.ID,
		VariantID: variantID, RecipientToken: contact.MSISDNToken,
		VariablesCiphertext: ciphertext, VariablesHash: variablesHash,
		RenderedBodyHash: quote.RenderedBodyHash, QuoteHash: quote.SnapshotHash,
		SourceHash: contact.SourceHash,
	}
	item.ItemHash = ItemEvidenceHash(item.ContactID, item.RecipientToken, item.VariantID, item.SourceHash,
		item.VariablesHash, item.RenderedBodyHash, item.QuoteHash)
	return Materialized{Disposition: DispositionEligible, Item: item, PriceVersion: quote.PriceVersion}, nil
}

func (materializer *LocalMaterializer) selectVariant(job Job, recipientToken string) (string, string, error) {
	weights := make([]domain.VariantWeight, 0, len(job.Variants))
	bodies := make(map[string]string, len(job.Variants))
	for _, variant := range job.Variants {
		body, err := materializer.decrypt(job.TenantID, "template_body", variant.BodyCiphertext)
		if err != nil || len(body) == 0 {
			return "", "", ErrUnavailable
		}
		weights = append(weights, domain.VariantWeight{VariantID: variant.ID, Weight: variant.Weight})
		bodies[variant.ID] = string(body)
	}
	if len(weights) == 1 && weights[0].VariantID != "" && weights[0].Weight > 0 {
		return weights[0].VariantID, bodies[weights[0].VariantID], nil
	}
	selected, err := domain.AssignVariant(job.TenantID, job.CampaignID, recipientToken, weights)
	return selected, bodies[selected], err
}

func selectVariables(body string, available map[string]string) (map[string]string, error) {
	selected := make(map[string]string)
	for _, match := range templateVariablePattern.FindAllStringSubmatch(body, -1) {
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

func (materializer *LocalMaterializer) token(tenantID, field, value string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, materializer.master[:])
	_, _ = mac.Write([]byte(tenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(field))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func (materializer *LocalMaterializer) encrypt(tenantID, field string, plaintext []byte) (json.RawMessage, error) {
	key := materializer.token(tenantID, "encryption", field)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrUnavailable
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(materializer.random, nonce); err != nil {
		return nil, ErrUnavailable
	}
	sealed := aead.Seal(nil, nonce, plaintext, []byte(tenantID+"\x00"+field+"\x00v1"))
	return json.Marshal(struct {
		Version    int    `json:"v"`
		Algorithm  string `json:"alg"`
		Nonce      string `json:"nonce"`
		Ciphertext string `json:"ciphertext"`
	}{1, "A256GCM", base64.RawStdEncoding.EncodeToString(nonce), base64.RawStdEncoding.EncodeToString(sealed)})
}

func (materializer *LocalMaterializer) decrypt(tenantID, field string, encoded json.RawMessage) ([]byte, error) {
	if len(encoded) < 2 || len(encoded) > 64<<10 {
		return nil, ErrUnavailable
	}
	var envelope struct {
		Version    int    `json:"v"`
		Algorithm  string `json:"alg"`
		Nonce      string `json:"nonce"`
		Ciphertext string `json:"ciphertext"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil || envelope.Version != 1 || envelope.Algorithm != "A256GCM" {
		return nil, ErrUnavailable
	}
	key := materializer.token(tenantID, "encryption", field)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrUnavailable
	}
	nonce, nonceErr := base64.RawStdEncoding.DecodeString(envelope.Nonce)
	sealed, sealedErr := base64.RawStdEncoding.DecodeString(envelope.Ciphertext)
	if nonceErr != nil || sealedErr != nil || len(nonce) != aead.NonceSize() || len(sealed) < aead.Overhead() {
		return nil, ErrUnavailable
	}
	plain, err := aead.Open(nil, nonce, sealed, []byte(tenantID+"\x00"+field+"\x00v1"))
	if err != nil {
		return nil, ErrUnavailable
	}
	return plain, nil
}
