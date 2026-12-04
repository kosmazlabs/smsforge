package evidence

import (
	"errors"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

var (
	ErrInvalidEvidence = errors.New("evidence: invalid manifest")
	ErrChainBroken     = errors.New("evidence: hash chain verification failed")
	ErrImmutable       = errors.New("evidence: WORM object is immutable")
	ErrSLAViolation    = errors.New("evidence: generation exceeded SLA")
)

type Link struct {
	TenantID        string
	Sequence        uint64
	EvidenceID      string
	PayloadHash     string
	PreviousHash    string
	ChainHash       string
	EventOccurredAt time.Time
	RecordedAt      time.Time
}

type Chain struct {
	mu    sync.RWMutex
	links map[string][]Link
}

func NewChain() *Chain { return &Chain{links: make(map[string][]Link)} }

func (chain *Chain) Append(tenantID, evidenceID, payloadHash string, eventAt, recordedAt time.Time) (Link, error) {
	return chain.Commit(tenantID, evidenceID, payloadHash, eventAt, recordedAt, nil)
}

// Commit serializes a tenant chain append with its durable side effect. The link
// becomes visible only after commit succeeds, so a failed WORM write cannot leave
// an unverifiable in-memory tail.
func (chain *Chain) Commit(tenantID, evidenceID, payloadHash string, eventAt, recordedAt time.Time, commit func(Link) error) (Link, error) {
	if chain == nil || tenantID == "" || evidenceID == "" || !core.IsSHA256(payloadHash) || eventAt.IsZero() || recordedAt.IsZero() {
		return Link{}, ErrInvalidEvidence
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	links := chain.links[tenantID]
	for _, existing := range links {
		if existing.EvidenceID != evidenceID {
			continue
		}
		if existing.PayloadHash != payloadHash || !existing.EventOccurredAt.Equal(eventAt.UTC()) {
			return Link{}, ErrInvalidEvidence
		}
		if commit != nil {
			if err := commit(existing); err != nil {
				return Link{}, err
			}
		}
		return existing, nil
	}
	previous := ""
	if len(links) > 0 {
		previous = links[len(links)-1].ChainHash
	}
	sequence := uint64(len(links) + 1)
	link := Link{TenantID: tenantID, Sequence: sequence, EvidenceID: evidenceID, PayloadHash: payloadHash,
		PreviousHash: previous, EventOccurredAt: eventAt.UTC(), RecordedAt: recordedAt.UTC()}
	link.ChainHash = core.HashCanonical(link.TenantID, link.EvidenceID, link.PayloadHash, link.PreviousHash,
		link.EventOccurredAt.Format(time.RFC3339Nano), link.RecordedAt.Format(time.RFC3339Nano))
	if commit != nil {
		if err := commit(link); err != nil {
			return Link{}, err
		}
	}
	chain.links[tenantID] = append(links, link)
	return link, nil
}

func (chain *Chain) Verify(tenantID string) error {
	chain.mu.RLock()
	defer chain.mu.RUnlock()
	links := chain.links[tenantID]
	previous := ""
	for index, link := range links {
		expected := core.HashCanonical(link.TenantID, link.EvidenceID, link.PayloadHash, previous,
			link.EventOccurredAt.Format(time.RFC3339Nano), link.RecordedAt.Format(time.RFC3339Nano))
		if link.TenantID != tenantID || link.Sequence != uint64(index+1) || link.PreviousHash != previous || link.ChainHash != expected {
			return ErrChainBroken
		}
		previous = link.ChainHash
	}
	return nil
}

func (chain *Chain) Links(tenantID string) []Link {
	chain.mu.RLock()
	defer chain.mu.RUnlock()
	return append([]Link(nil), chain.links[tenantID]...)
}
