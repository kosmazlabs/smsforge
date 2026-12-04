package evidence

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const (
	GenerationSLA    = 30 * time.Minute
	DefaultRetention = 3 * 366 * 24 * time.Hour
)

type Artifact struct {
	Kind      string `json:"kind"`
	ObjectRef string `json:"object_ref"`
	SHA256    string `json:"sha256"`
}

type GenerateRequest struct {
	TenantID        string
	EvidenceID      string
	EventType       string
	AggregateID     string
	PolicyVersion   string
	EventOccurredAt time.Time
	RequestedAt     time.Time
	Artifacts       []Artifact
}

type Manifest struct {
	TenantID        string     `json:"tenant_id"`
	EvidenceID      string     `json:"evidence_id"`
	EventType       string     `json:"event_type"`
	AggregateID     string     `json:"aggregate_id"`
	PolicyVersion   string     `json:"policy_version"`
	EventOccurredAt time.Time  `json:"event_occurred_at"`
	GeneratedAt     time.Time  `json:"generated_at"`
	Artifacts       []Artifact `json:"artifacts"`
	PayloadHash     string     `json:"payload_hash"`
	ChainHash       string     `json:"chain_hash"`
	PreviousHash    string     `json:"previous_hash,omitempty"`
	ObjectKey       string     `json:"object_key"`
	ObjectVersionID string     `json:"object_version_id"`
}

type Generator struct {
	Chain *Chain
	Store WORMStore
	Now   func() time.Time
}

func (generator Generator) Generate(ctx context.Context, request GenerateRequest) (Manifest, error) {
	if generator.Chain == nil || generator.Store == nil || generator.Now == nil || request.TenantID == "" || request.EvidenceID == "" ||
		request.EventType == "" || request.AggregateID == "" || request.PolicyVersion == "" || request.EventOccurredAt.IsZero() ||
		request.RequestedAt.IsZero() || len(request.Artifacts) == 0 {
		return Manifest{}, ErrInvalidEvidence
	}
	generatedAt := generator.Now().UTC()
	if generatedAt.Before(request.RequestedAt.UTC()) || generatedAt.Sub(request.RequestedAt.UTC()) >= GenerationSLA {
		return Manifest{}, ErrSLAViolation
	}
	artifacts := append([]Artifact(nil), request.Artifacts...)
	sort.Slice(artifacts, func(left, right int) bool {
		if artifacts[left].Kind == artifacts[right].Kind {
			return artifacts[left].ObjectRef < artifacts[right].ObjectRef
		}
		return artifacts[left].Kind < artifacts[right].Kind
	})
	for index, artifact := range artifacts {
		if artifact.Kind == "" || artifact.ObjectRef == "" || !core.IsSHA256(artifact.SHA256) ||
			(index > 0 && artifacts[index-1].Kind == artifact.Kind && artifacts[index-1].ObjectRef == artifact.ObjectRef) {
			return Manifest{}, ErrInvalidEvidence
		}
	}
	payload, err := json.Marshal(struct {
		TenantID        string     `json:"tenant_id"`
		EvidenceID      string     `json:"evidence_id"`
		EventType       string     `json:"event_type"`
		AggregateID     string     `json:"aggregate_id"`
		PolicyVersion   string     `json:"policy_version"`
		EventOccurredAt time.Time  `json:"event_occurred_at"`
		Artifacts       []Artifact `json:"artifacts"`
	}{request.TenantID, request.EvidenceID, request.EventType, request.AggregateID,
		request.PolicyVersion, request.EventOccurredAt.UTC(), artifacts})
	if err != nil {
		return Manifest{}, ErrInvalidEvidence
	}
	payloadHash := core.HashCanonical(string(payload))
	objectKey := request.TenantID + "/evidence/" + request.EvidenceID + ".json"
	var object WORMObject
	link, err := generator.Chain.Commit(request.TenantID, request.EvidenceID, payloadHash, request.EventOccurredAt, generatedAt,
		func(candidate Link) error {
			stored, storeErr := generator.Store.PutImmutable(ctx, WORMObject{TenantID: request.TenantID, Key: objectKey,
				ContentHash: payloadHash, ChainHash: candidate.ChainHash, RetentionUntil: candidate.RecordedAt.AddDate(3, 0, 0)})
			object = stored
			return storeErr
		})
	if err != nil {
		return Manifest{}, err
	}
	return Manifest{TenantID: request.TenantID, EvidenceID: request.EvidenceID, EventType: request.EventType,
		AggregateID: request.AggregateID, PolicyVersion: request.PolicyVersion, EventOccurredAt: request.EventOccurredAt.UTC(),
		GeneratedAt: link.RecordedAt, Artifacts: artifacts, PayloadHash: payloadHash, ChainHash: link.ChainHash,
		PreviousHash: link.PreviousHash, ObjectKey: objectKey, ObjectVersionID: object.ObjectVersionID}, nil
}
