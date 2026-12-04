// Package expansion builds immutable campaign recipient snapshots in bounded,
// replay-safe batches. Recipient plaintext is confined to the injected
// Materializer and never appears in jobs, events, telemetry, or errors.
package expansion

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	domain "github.com/kosmazlabs/smsforge/internal/campaign"
	"github.com/kosmazlabs/smsforge/internal/platform/fencing"
)

var (
	ErrInvalidConfig = errors.New("campaign expansion: invalid configuration")
	ErrUnavailable   = errors.New("campaign expansion: unavailable")
	ErrLeaseLost     = errors.New("campaign expansion: lease lost")
	ErrCancelled     = errors.New("campaign expansion: cancelled")
)

const (
	EmptyManifestHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	MaxRecipients     = 1_000_000
)

type Variant struct {
	ID             string          `json:"id"`
	Weight         uint32          `json:"weight"`
	BodyCiphertext json.RawMessage `json:"body_ciphertext"`
}

type Job struct {
	ID                  string          `json:"id"`
	DeploymentID        string          `json:"deployment_id"`
	TenantID            string          `json:"tenant_id"`
	CampaignID          string          `json:"campaign_id"`
	SnapshotID          string          `json:"snapshot_id"`
	SegmentVersionID    string          `json:"segment_version_id"`
	TemplateVersionID   string          `json:"template_version_id"`
	PolicyVersion       string          `json:"policy_version"`
	MessageClass        string          `json:"message_class"`
	RuleAST             json.RawMessage `json:"rule_ast"`
	MaterialHash        string          `json:"material_hash"`
	CursorContactID     string          `json:"cursor_contact_id,omitempty"`
	RollingManifestHash string          `json:"rolling_manifest_hash"`
	PriceVersion        string          `json:"price_version,omitempty"`
	ScannedCount        int64           `json:"scanned_count"`
	TotalCount          int64           `json:"total_count"`
	EligibleCount       int64           `json:"eligible_count"`
	SuppressedCount     int64           `json:"suppressed_count"`
	InvalidCount        int64           `json:"invalid_count"`
	LeaseOwner          string          `json:"lease_owner"`
	LeaseEpoch          uint64          `json:"lease_epoch"`
	LeaseUntil          time.Time       `json:"lease_until"`
	Variants            []Variant       `json:"variants"`
}

type Contact struct {
	ID                   string          `json:"id"`
	MSISDNCiphertext     json.RawMessage `json:"msisdn_ciphertext"`
	MSISDNToken          string          `json:"msisdn_token"`
	FirstNameCiphertext  json.RawMessage `json:"first_name_ciphertext,omitempty"`
	LastNameCiphertext   json.RawMessage `json:"last_name_ciphertext,omitempty"`
	AttributesCiphertext json.RawMessage `json:"attributes_ciphertext"`
	ListIDs              []string        `json:"list_ids"`
	Tags                 []string        `json:"tags"`
	Suppressed           bool            `json:"suppressed"`
	SourceHash           string          `json:"source_hash"`
	CreatedAt            time.Time       `json:"created_at"`
}

type Batch struct {
	Contacts   []Contact `json:"contacts"`
	Exhausted  bool      `json:"exhausted"`
	SourceHash string    `json:"source_hash"`
}

type Item struct {
	ID                  string          `json:"id"`
	ContactID           string          `json:"contact_id"`
	VariantID           string          `json:"variant_id"`
	RecipientToken      string          `json:"recipient_token"`
	VariablesCiphertext json.RawMessage `json:"variables_ciphertext"`
	VariablesHash       string          `json:"variables_hash"`
	RenderedBodyHash    string          `json:"rendered_body_hash"`
	QuoteHash           string          `json:"quote_hash"`
	ItemHash            string          `json:"item_hash"`
	SourceHash          string          `json:"source_hash"`
}

type Disposition string

const (
	DispositionUnmatched  Disposition = "unmatched"
	DispositionEligible   Disposition = "eligible"
	DispositionSuppressed Disposition = "suppressed"
	DispositionInvalid    Disposition = "invalid"
)

type Materialized struct {
	Disposition  Disposition
	Item         Item
	PriceVersion string
}

type Claim struct {
	DeploymentID string
	SiteID       string
	WorkerID     string
	ActorID      string
	RequestID    string
	Epoch        uint64
	Lease        time.Duration
}

type Lease struct {
	DeploymentID string
	SiteID       string
	WorkerID     string
	ActorID      string
	RequestID    string
	JobID        string
	Epoch        uint64
}

type Apply struct {
	Lease
	ExpectedCursor    string
	NextCursor        string
	ExpectedScanned   int64
	ScannedDelta      int64
	TotalDelta        int64
	EligibleDelta     int64
	SuppressedDelta   int64
	InvalidDelta      int64
	PriceVersion      string
	PriorManifestHash string
	NextManifestHash  string
	SourceHash        string
	Items             []Item
}

type Finalize struct {
	Lease
	ManifestHash string
}

type Repository interface {
	Claim(context.Context, Claim) (Job, bool, error)
	LoadBatch(context.Context, Lease, string, int) (Batch, error)
	Apply(context.Context, Apply) error
	Finalize(context.Context, Finalize) error
}

// Materializer is the sole boundary allowed to see decrypted contact/template
// material. Implementations must be deterministic except for ciphertext nonce;
// VariablesHash and ItemHash deliberately bind plaintext-derived hashes rather
// than nonce-dependent ciphertext.
type Materializer interface {
	Materialize(context.Context, Job, Contact, domain.Rule) (Materialized, error)
}

type IDPort interface{ NewID() (string, error) }
type Clock interface{ Now() time.Time }

type Config struct {
	DeploymentID string
	SiteID       string
	ActorID      string
	WorkerID     string
	Repository   Repository
	Materializer Materializer
	Authority    fencing.Authority
	Guard        *fencing.Guard
	IDs          IDPort
	Clock        Clock
	BatchSize    int
	Lease        time.Duration
	PollInterval time.Duration
}

type Worker struct{ config Config }

func New(config Config) (*Worker, error) {
	if config.DeploymentID == "" || config.SiteID == "" || config.ActorID == "" || config.WorkerID == "" ||
		config.Repository == nil || config.Materializer == nil || config.Authority == nil || config.Guard == nil ||
		config.IDs == nil || config.Clock == nil || config.BatchSize < 1 || config.BatchSize > 1000 ||
		config.Lease < 10*time.Second || config.Lease > 10*time.Minute ||
		config.PollInterval < 25*time.Millisecond || config.PollInterval > time.Minute {
		return nil, ErrInvalidConfig
	}
	return &Worker{config: config}, nil
}

func (worker *Worker) Ready(ctx context.Context) error {
	if worker == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	_, err := worker.authorize(ctx)
	return err
}

func (worker *Worker) authorize(ctx context.Context) (fencing.Snapshot, error) {
	snapshot, err := worker.config.Authority.Current(ctx)
	if err != nil || snapshot.Epoch == 0 {
		return fencing.Snapshot{}, ErrUnavailable
	}
	if err := worker.config.Guard.Check(ctx, fencing.Claim{
		DeploymentID: worker.config.DeploymentID, SiteID: worker.config.SiteID,
		Epoch: snapshot.Epoch, MinimumStage: fencing.StageAsyncEnabled,
	}); err != nil {
		return fencing.Snapshot{}, errors.Join(ErrUnavailable, err)
	}
	return snapshot, nil
}

// RunOnce performs at most one bounded contact batch or one constant-memory
// finalize. A database RPC atomically advances both staged items and cursor.
func (worker *Worker) RunOnce(ctx context.Context) (int, error) {
	if worker == nil || ctx == nil || ctx.Err() != nil {
		return 0, ErrUnavailable
	}
	snapshot, err := worker.authorize(ctx)
	if err != nil {
		return 0, err
	}
	requestID, err := worker.config.IDs.NewID()
	if err != nil || requestID == "" || worker.config.Clock.Now().UTC().IsZero() {
		return 0, ErrUnavailable
	}
	job, found, err := worker.config.Repository.Claim(ctx, Claim{
		DeploymentID: worker.config.DeploymentID, SiteID: worker.config.SiteID,
		WorkerID: worker.config.WorkerID, ActorID: worker.config.ActorID,
		RequestID: requestID, Epoch: snapshot.Epoch, Lease: worker.config.Lease,
	})
	if err != nil {
		return 0, errors.Join(ErrUnavailable, err)
	}
	if !found {
		return 0, nil
	}
	if err := validateClaimedJob(job, worker.config, snapshot.Epoch); err != nil {
		return 0, err
	}
	rule, err := domain.ParseRule(job.RuleAST)
	if err != nil {
		return 0, ErrUnavailable
	}
	lease := Lease{DeploymentID: job.DeploymentID, SiteID: worker.config.SiteID,
		WorkerID: worker.config.WorkerID, ActorID: worker.config.ActorID,
		RequestID: requestID, JobID: job.ID, Epoch: snapshot.Epoch}
	batch, err := worker.config.Repository.LoadBatch(ctx, lease, job.CursorContactID, worker.config.BatchSize)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return 1, nil
		}
		return 0, err
	}
	if len(batch.Contacts) == 0 {
		if !batch.Exhausted {
			return 0, ErrUnavailable
		}
		manifest := FinalManifest(job.MaterialHash, job.RollingManifestHash, job.PriceVersion,
			job.TotalCount, job.EligibleCount, job.SuppressedCount, job.InvalidCount)
		if err := worker.config.Repository.Finalize(ctx, Finalize{Lease: lease, ManifestHash: manifest}); err != nil {
			if errors.Is(err, ErrCancelled) {
				return 1, nil
			}
			return 0, err
		}
		return 1, nil
	}
	if !isHash(batch.SourceHash) || batch.SourceHash != BatchEvidenceHash(batch.Contacts) {
		return 0, ErrUnavailable
	}
	if job.ScannedCount+int64(len(batch.Contacts)) > MaxRecipients ||
		!validContactOrder(job.CursorContactID, batch.Contacts) {
		return 0, ErrUnavailable
	}
	items := make([]Item, 0, len(batch.Contacts))
	rolling := job.RollingManifestHash
	priceVersion := job.PriceVersion
	var total, eligible, suppressed, invalid int64
	for _, contact := range batch.Contacts {
		matched, matchErr := domain.Match(rule, domain.ContactView{
			ContactID: contact.ID, ListIDs: contact.ListIDs, Tags: contact.Tags,
			CreatedAt: contact.CreatedAt,
		})
		// Attribute rules are evaluated by the materializer after authenticated
		// decryption; a nil Attributes map here must not turn them into matches.
		if matchErr != nil {
			return 0, ErrUnavailable
		}
		if !matched && !RuleNeedsAttributes(rule) {
			continue
		}
		materialized, materialErr := worker.config.Materializer.Materialize(ctx, job, contact, rule)
		if materialErr != nil {
			return 0, errors.Join(ErrUnavailable, materialErr)
		}
		switch materialized.Disposition {
		case DispositionUnmatched:
			continue
		case DispositionSuppressed:
			total++
			suppressed++
		case DispositionInvalid:
			total++
			invalid++
		case DispositionEligible:
			if err := validateItem(materialized.Item); err != nil || materialized.PriceVersion == "" ||
				materialized.Item.ContactID != contact.ID ||
				materialized.Item.RecipientToken != contact.MSISDNToken ||
				materialized.Item.SourceHash != contact.SourceHash ||
				!jobHasVariant(job, materialized.Item.VariantID) {
				return 0, ErrUnavailable
			}
			if priceVersion == "" {
				priceVersion = materialized.PriceVersion
			} else if priceVersion != materialized.PriceVersion {
				return 0, ErrUnavailable
			}
			total++
			eligible++
			rolling = RollManifest(rolling, materialized.Item.ItemHash)
			items = append(items, materialized.Item)
		default:
			return 0, ErrUnavailable
		}
	}
	if total != eligible+suppressed+invalid {
		return 0, ErrUnavailable
	}
	nextCursor := batch.Contacts[len(batch.Contacts)-1].ID
	err = worker.config.Repository.Apply(ctx, Apply{
		Lease: lease, ExpectedCursor: job.CursorContactID, NextCursor: nextCursor,
		ExpectedScanned: job.ScannedCount, ScannedDelta: int64(len(batch.Contacts)),
		TotalDelta: total, EligibleDelta: eligible, SuppressedDelta: suppressed,
		InvalidDelta: invalid, PriceVersion: priceVersion,
		SourceHash:        batch.SourceHash,
		PriorManifestHash: job.RollingManifestHash, NextManifestHash: rolling, Items: items,
	})
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return 1, nil
		}
		return 0, err
	}
	return len(batch.Contacts), nil
}

func (worker *Worker) Run(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return ErrInvalidConfig
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			processed, err := worker.RunOnce(ctx)
			if err != nil && ctx.Err() == nil {
				return err
			}
			if processed > 0 {
				timer.Reset(25 * time.Millisecond)
			} else {
				timer.Reset(worker.config.PollInterval)
			}
		}
	}
}

func validateClaimedJob(job Job, config Config, epoch uint64) error {
	if job.ID == "" || job.DeploymentID != config.DeploymentID || job.TenantID == "" || job.CampaignID == "" ||
		job.SnapshotID == "" || !validJobMessageClass(job.MessageClass) ||
		job.LeaseOwner != config.WorkerID || job.LeaseEpoch != epoch ||
		job.LeaseUntil.IsZero() || len(job.Variants) == 0 || len(job.Variants) > 32 || !isHash(job.MaterialHash) ||
		!isHash(job.RollingManifestHash) || job.ScannedCount < 0 || job.TotalCount < 0 ||
		job.EligibleCount < 0 || job.SuppressedCount < 0 || job.InvalidCount < 0 ||
		job.ScannedCount > MaxRecipients || job.TotalCount > job.ScannedCount ||
		job.TotalCount != job.EligibleCount+job.SuppressedCount+job.InvalidCount {
		return ErrUnavailable
	}
	return nil
}

func validJobMessageClass(value string) bool {
	switch value {
	case "commercial", "transactional", "informational", "otp":
		return true
	default:
		return false
	}
}

func validContactOrder(cursor string, contacts []Contact) bool {
	prior := cursor
	for _, contact := range contacts {
		if contact.ID == "" || (prior != "" && contact.ID <= prior) || !isHash(contact.MSISDNToken) ||
			!isHash(contact.SourceHash) || contact.CreatedAt.IsZero() || len(contact.MSISDNCiphertext) > 64<<10 ||
			len(contact.AttributesCiphertext) > 64<<10 || len(contact.FirstNameCiphertext) > 64<<10 ||
			len(contact.LastNameCiphertext) > 64<<10 {
			return false
		}
		prior = contact.ID
	}
	return true
}

func jobHasVariant(job Job, variantID string) bool {
	for _, variant := range job.Variants {
		if variant.ID == variantID && variant.Weight > 0 && len(variant.BodyCiphertext) >= 2 &&
			len(variant.BodyCiphertext) <= 64<<10 {
			return true
		}
	}
	return false
}

func validateItem(item Item) error {
	if item.ID == "" || item.ContactID == "" || item.VariantID == "" || !isHash(item.RecipientToken) ||
		!isHash(item.SourceHash) ||
		!isHash(item.VariablesHash) || !isHash(item.RenderedBodyHash) || !isHash(item.QuoteHash) ||
		!isHash(item.ItemHash) || len(item.VariablesCiphertext) < 2 || len(item.VariablesCiphertext) > 32<<10 {
		return ErrUnavailable
	}
	expected := ItemEvidenceHash(item.ContactID, item.RecipientToken, item.VariantID, item.SourceHash,
		item.VariablesHash, item.RenderedBodyHash, item.QuoteHash)
	if item.ItemHash != expected {
		return ErrUnavailable
	}
	return nil
}

func ItemEvidenceHash(contactID, token, variantID, sourceHash, variablesHash, bodyHash, quoteHash string) string {
	return hashParts("campaign-snapshot-item-v2", contactID, token, variantID, sourceHash,
		variablesHash, bodyHash, quoteHash)
}

// BatchEvidenceHash binds the ordered keyset page to the immutable source
// evidence supplied for every contact. It is recomputed by the worker instead
// of trusting an opaque repository checksum.
func BatchEvidenceHash(contacts []Contact) string {
	rolling := EmptyManifestHash
	for _, contact := range contacts {
		rolling = hashParts("campaign-source-row-v1", rolling, contact.ID, contact.SourceHash)
	}
	return hashParts("campaign-source-batch-v1", rolling, fmt.Sprintf("%d", len(contacts)))
}

func RollManifest(prior, itemHash string) string {
	return hashParts("campaign-snapshot-roll-v2", prior, itemHash)
}

func FinalManifest(materialHash, rollingHash, priceVersion string, total, eligible, suppressed, invalid int64) string {
	return hashParts("campaign-snapshot-final-v2", materialHash, rollingHash, priceVersion,
		fmt.Sprintf("%d", total), fmt.Sprintf("%d", eligible),
		fmt.Sprintf("%d", suppressed), fmt.Sprintf("%d", invalid))
}

func DeterministicItemID(jobID, contactID string) string {
	digest := sha256.Sum256([]byte("campaign-snapshot-item-id-v1\x00" + jobID + "\x00" + contactID))
	value := digest[:16]
	value[6] = (value[6] & 0x0f) | 0x50
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16])
}

func CanonicalVariablesHash(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hasher := sha256.New()
	_, _ = hasher.Write([]byte("campaign-variables-v1\x00"))
	var length [8]byte
	for _, key := range keys {
		binary.BigEndian.PutUint64(length[:], uint64(len(key)))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(key))
		binary.BigEndian.PutUint64(length[:], uint64(len(values[key])))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(values[key]))
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func RuleNeedsAttributes(rule domain.Rule) bool {
	if strings.HasPrefix(rule.Field, "attributes.") {
		return true
	}
	for _, child := range rule.Children {
		if RuleNeedsAttributes(child) {
			return true
		}
	}
	return false
}

func hashParts(parts ...string) string {
	hasher := sha256.New()
	var length [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write([]byte(part))
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func isHash(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}
