package campaign

import (
	"encoding/json"
	"errors"
	"sort"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var ErrInvalidSnapshot = errors.New("campaign: invalid recipient snapshot")

type RecipientSnapshot struct {
	ContactID        string            `json:"contact_id"`
	RecipientToken   string            `json:"recipient_token"`
	Variables        map[string]string `json:"variables"`
	VariantID        string            `json:"variant_id"`
	RenderedBodyHash string            `json:"rendered_body_hash"`
	QuoteHash        string            `json:"quote_hash"`
}

type SnapshotInput struct {
	TenantID          string
	CampaignID        string
	SegmentVersionID  string
	TemplateVersionID string
	PolicyVersion     string
	PriceVersion      string
	CreatedAt         time.Time
	Recipients        []RecipientSnapshot
}

type Snapshot struct {
	SnapshotInput
	ManifestHash string
}

func NewSnapshot(input SnapshotInput) (Snapshot, error) {
	input.CreatedAt = input.CreatedAt.UTC()
	canonical, err := canonicalSnapshot(input)
	if err != nil {
		return Snapshot{}, err
	}
	input.Recipients = canonical
	payload, err := json.Marshal(input)
	if err != nil {
		return Snapshot{}, ErrInvalidSnapshot
	}
	return Snapshot{SnapshotInput: input, ManifestHash: core.HashCanonical(string(payload))}, nil
}

func (snapshot Snapshot) Verify() error {
	rebuilt, err := NewSnapshot(snapshot.SnapshotInput)
	if err != nil || rebuilt.ManifestHash != snapshot.ManifestHash {
		return ErrInvalidSnapshot
	}
	return nil
}

func (snapshot Snapshot) RecipientsCopy() []RecipientSnapshot {
	result := make([]RecipientSnapshot, len(snapshot.Recipients))
	for index, recipient := range snapshot.Recipients {
		result[index] = recipient
		result[index].Variables = cloneVariables(recipient.Variables)
	}
	return result
}

func canonicalSnapshot(input SnapshotInput) ([]RecipientSnapshot, error) {
	if input.TenantID == "" || input.CampaignID == "" || input.SegmentVersionID == "" || input.TemplateVersionID == "" ||
		input.PolicyVersion == "" || input.PriceVersion == "" || input.CreatedAt.IsZero() || len(input.Recipients) == 0 {
		return nil, ErrInvalidSnapshot
	}
	recipients := make([]RecipientSnapshot, len(input.Recipients))
	seen := make(map[string]struct{}, len(input.Recipients))
	for index, recipient := range input.Recipients {
		if recipient.ContactID == "" || recipient.RecipientToken == "" || recipient.VariantID == "" ||
			!core.IsSHA256(recipient.RenderedBodyHash) || !core.IsSHA256(recipient.QuoteHash) {
			return nil, ErrInvalidSnapshot
		}
		key := recipient.ContactID + "\x00" + recipient.RecipientToken
		if _, duplicate := seen[key]; duplicate {
			return nil, ErrInvalidSnapshot
		}
		seen[key] = struct{}{}
		recipients[index] = recipient
		recipients[index].Variables = cloneVariables(recipient.Variables)
	}
	sort.Slice(recipients, func(left, right int) bool {
		if recipients[left].RecipientToken == recipients[right].RecipientToken {
			return recipients[left].ContactID < recipients[right].ContactID
		}
		return recipients[left].RecipientToken < recipients[right].RecipientToken
	})
	return recipients, nil
}

func cloneVariables(source map[string]string) map[string]string {
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}
