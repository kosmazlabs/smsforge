package compliance

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

type OptOutSource string

const (
	OptOutMO         OptOutSource = "mo"
	OptOutIYSPull    OptOutSource = "iys_pull"
	OptOutConsentAPI OptOutSource = "consent_api"
	OptOutOperator   OptOutSource = "operator"
)

type OptOutCommand struct {
	TenantID        string
	BrandToken      string
	RecipientToken  string
	Source          OptOutSource
	SourceEventID   string
	NonterminalJobs []string
	OccurredAt      time.Time
}

type OptOutResult struct {
	SuppressionCreated bool
	CancelledJobs      []string
	IYSWriteEnqueued   bool
	WebhookEnqueued    bool
	EvidenceEnqueued   bool
	CommittedAt        time.Time
}

type OptOutRepository interface {
	ApplyOptOut(context.Context, OptOutCommand) (OptOutResult, error)
	IsSuppressed(context.Context, string, string, string) (bool, error)
}

type OptOutService struct {
	Repository OptOutRepository
	Now        func() time.Time
}

func (service OptOutService) HandleMO(ctx context.Context, command OptOutCommand, body string) (OptOutResult, bool, error) {
	if !IsOptOutKeyword(body) {
		return OptOutResult{}, false, nil
	}
	if command.Source == "" {
		command.Source = OptOutMO
	}
	result, err := service.Apply(ctx, command)
	return result, true, err
}

func (service OptOutService) Apply(ctx context.Context, command OptOutCommand) (OptOutResult, error) {
	if service.Repository == nil || command.TenantID == "" || command.BrandToken == "" || command.RecipientToken == "" ||
		command.SourceEventID == "" || !validOptOutSource(command.Source) {
		return OptOutResult{}, ErrInvalidRequest
	}
	if command.OccurredAt.IsZero() {
		if service.Now == nil {
			return OptOutResult{}, ErrInvalidRequest
		}
		command.OccurredAt = service.Now().UTC()
	}
	return service.Repository.ApplyOptOut(ctx, command)
}

func (service OptOutService) CanDispatch(ctx context.Context, tenantID, brandToken, recipientToken string) error {
	if service.Repository == nil || tenantID == "" || brandToken == "" || recipientToken == "" {
		return ErrInvalidRequest
	}
	suppressed, err := service.Repository.IsSuppressed(ctx, tenantID, brandToken, recipientToken)
	if err != nil {
		return deny(CodeSuppressed, ErrSuppressed)
	}
	if suppressed {
		return deny(CodeSuppressed, ErrSuppressed)
	}
	return nil
}

func IsOptOutKeyword(body string) bool {
	normalized := strings.ToUpper(strings.TrimSpace(body))
	normalized = strings.Trim(normalized, ".,;:!?\"'()[]{}")
	switch normalized {
	case "RET", "IPTAL", "İPTAL", "CIKIS", "ÇIKIŞ":
		return true
	default:
		return false
	}
}

func validOptOutSource(source OptOutSource) bool {
	switch source {
	case OptOutMO, OptOutIYSPull, OptOutConsentAPI, OptOutOperator:
		return true
	default:
		return false
	}
}

type MemoryOptOutRepository struct {
	mu           sync.RWMutex
	suppressions map[string]OptOutResult
	events       map[string]string
}

func NewMemoryOptOutRepository() *MemoryOptOutRepository {
	return &MemoryOptOutRepository{suppressions: make(map[string]OptOutResult), events: make(map[string]string)}
}

func (repository *MemoryOptOutRepository) ApplyOptOut(_ context.Context, command OptOutCommand) (OptOutResult, error) {
	key := consentCacheKey(command.TenantID, command.BrandToken, command.RecipientToken)
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if existingKey, replay := repository.events[command.SourceEventID]; replay {
		if existingKey != key {
			return OptOutResult{}, ErrInvalidRequest
		}
		return repository.suppressions[key], nil
	}
	jobs := append([]string(nil), command.NonterminalJobs...)
	sort.Strings(jobs)
	jobs = compactStrings(jobs)
	result := OptOutResult{SuppressionCreated: true, CancelledJobs: jobs, IYSWriteEnqueued: true,
		WebhookEnqueued: true, EvidenceEnqueued: true, CommittedAt: command.OccurredAt.UTC()}
	repository.suppressions[key] = result
	repository.events[command.SourceEventID] = key
	return result, nil
}

func (repository *MemoryOptOutRepository) IsSuppressed(_ context.Context, tenantID, brandToken, recipientToken string) (bool, error) {
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	_, found := repository.suppressions[consentCacheKey(tenantID, brandToken, recipientToken)]
	return found, nil
}

func compactStrings(values []string) []string {
	result := values[:0]
	for _, value := range values {
		if value == "" || (len(result) > 0 && result[len(result)-1] == value) {
			continue
		}
		result = append(result, value)
	}
	return result
}
