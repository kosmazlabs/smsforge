package reporting

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

const maxProjectionDataBytes = 8 << 20

var (
	ErrInvalidInput        = errors.New("reporting: invalid input")
	ErrIdempotencyConflict = errors.New("reporting: idempotency conflict")
	ErrInvalidState        = errors.New("reporting: invalid state transition")
)

type ProjectionRow struct {
	TenantID   string            `json:"tenant_id"`
	Key        string            `json:"key"`
	OccurredAt time.Time         `json:"occurred_at"`
	Values     map[string]string `json:"values"`
}

type InsertBatch struct {
	TenantID          string
	Projection        string
	ProjectionVersion uint32
	InsertID          string
	Rows              []ProjectionRow
	Hash              [sha256.Size]byte
}

type InsertReceipt struct {
	TenantID   string
	InsertID   string
	BatchHash  [sha256.Size]byte
	RowCount   int
	InsertedAt time.Time
	Replayed   bool
}

type Query struct {
	TenantID   string
	Projection string
	From       time.Time
	Until      time.Time
	Limit      int
}

type ClickHouseSink interface {
	Insert(context.Context, InsertBatch) (InsertReceipt, error)
}

type ClickHouseQuery interface {
	Query(context.Context, Query) ([]ProjectionRow, error)
}

type fakeStoredBatch struct {
	hash    [sha256.Size]byte
	receipt InsertReceipt
}

type FakeClickHouse struct {
	mu       sync.RWMutex
	now      func() time.Time
	receipts map[string]fakeStoredBatch
	rows     map[string][]ProjectionRow
}

func NewFakeClickHouse(environment core.Environment, now func() time.Time) (*FakeClickHouse, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	if now == nil {
		return nil, ErrInvalidInput
	}
	return &FakeClickHouse{now: now, receipts: make(map[string]fakeStoredBatch), rows: make(map[string][]ProjectionRow)}, nil
}

func NewInsertBatch(tenantID, projection string, version uint32, insertID string, rows []ProjectionRow) (InsertBatch, error) {
	if !safeToken(tenantID) || !safeProjection(projection) || version == 0 || !safeToken(insertID) ||
		len(rows) > 10000 || !validProjectionRows(tenantID, rows) {
		return InsertBatch{}, ErrInvalidInput
	}
	batch := InsertBatch{TenantID: tenantID, Projection: projection, ProjectionVersion: version,
		InsertID: insertID, Rows: cloneRows(rows)}
	hash, err := canonicalBatchHash(batch)
	if err != nil {
		return InsertBatch{}, err
	}
	batch.Hash = hash
	return batch, nil
}

func (fake *FakeClickHouse) Insert(ctx context.Context, batch InsertBatch) (InsertReceipt, error) {
	if fake == nil || ctx == nil {
		return InsertReceipt{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return InsertReceipt{}, err
	}
	expectedHash, err := canonicalBatchHash(batch)
	if err != nil || batch.Hash == ([sha256.Size]byte{}) || batch.Hash != expectedHash {
		return InsertReceipt{}, ErrInvalidInput
	}
	key := batch.TenantID + "\x00" + batch.InsertID
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if previous, ok := fake.receipts[key]; ok {
		if previous.hash != batch.Hash {
			return InsertReceipt{}, ErrIdempotencyConflict
		}
		receipt := previous.receipt
		receipt.Replayed = true
		return receipt, nil
	}
	receipt := InsertReceipt{TenantID: batch.TenantID, InsertID: batch.InsertID,
		BatchHash: batch.Hash, RowCount: len(batch.Rows), InsertedAt: fake.now().UTC()}
	fake.receipts[key] = fakeStoredBatch{hash: batch.Hash, receipt: receipt}
	rowKey := batch.TenantID + "\x00" + batch.Projection
	fake.rows[rowKey] = append(fake.rows[rowKey], cloneRows(batch.Rows)...)
	return receipt, nil
}

func (fake *FakeClickHouse) Query(ctx context.Context, query Query) ([]ProjectionRow, error) {
	if fake == nil || ctx == nil || !safeToken(query.TenantID) || !safeProjection(query.Projection) ||
		query.Limit < 1 || query.Limit > 10000 || query.From.IsZero() || !query.Until.After(query.From) {
		return nil, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fake.mu.RLock()
	rows := cloneRows(fake.rows[query.TenantID+"\x00"+query.Projection])
	fake.mu.RUnlock()
	result := make([]ProjectionRow, 0, min(query.Limit, len(rows)))
	for _, row := range rows {
		if !row.OccurredAt.Before(query.From) && row.OccurredAt.Before(query.Until) {
			result = append(result, row)
			if len(result) == query.Limit {
				break
			}
		}
	}
	return result, nil
}

func (fake *FakeClickHouse) Ping(ctx context.Context) error {
	if fake == nil || ctx == nil || ctx.Err() != nil {
		return ErrInvalidInput
	}
	return nil
}

func canonicalBatchHash(batch InsertBatch) ([sha256.Size]byte, error) {
	if !safeToken(batch.TenantID) || !safeProjection(batch.Projection) || batch.ProjectionVersion == 0 ||
		!safeToken(batch.InsertID) || len(batch.Rows) > 10000 ||
		!validProjectionRows(batch.TenantID, batch.Rows) {
		return [sha256.Size]byte{}, ErrInvalidInput
	}
	manifest := struct {
		TenantID   string          `json:"tenant_id"`
		Projection string          `json:"projection"`
		Version    uint32          `json:"version"`
		InsertID   string          `json:"insert_id"`
		Rows       []ProjectionRow `json:"rows"`
	}{batch.TenantID, batch.Projection, batch.ProjectionVersion, batch.InsertID, cloneRows(batch.Rows)}
	for index := range manifest.Rows {
		manifest.Rows[index].OccurredAt = manifest.Rows[index].OccurredAt.UTC()
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalidInput
	}
	return sha256.Sum256(encoded), nil
}

func validProjectionRows(tenantID string, rows []ProjectionRow) bool {
	var aggregateBytes int64
	for _, row := range rows {
		if !validProjectionRow(tenantID, row, &aggregateBytes) {
			return false
		}
	}
	return true
}

func validProjectionRow(tenantID string, row ProjectionRow, aggregateBytes *int64) bool {
	if aggregateBytes == nil || row.TenantID != tenantID || !safeToken(row.Key) || row.OccurredAt.IsZero() ||
		len(row.Values) == 0 || len(row.Values) > 64 {
		return false
	}
	if !addProjectionBytes(aggregateBytes, len(row.Key)) {
		return false
	}
	for key, value := range row.Values {
		if !safeProjection(key) || len(value) > 1000 || strings.ContainsAny(value, "\x00\r\n") ||
			!addProjectionBytes(aggregateBytes, len(key)+len(value)) {
			return false
		}
	}
	return true
}

func addProjectionBytes(total *int64, amount int) bool {
	if amount < 0 || int64(amount) > maxProjectionDataBytes-*total {
		return false
	}
	*total += int64(amount)
	return true
}

func cloneRows(source []ProjectionRow) []ProjectionRow {
	result := make([]ProjectionRow, len(source))
	for index, row := range source {
		result[index] = row
		result[index].Values = make(map[string]string, len(row.Values))
		keys := make([]string, 0, len(row.Values))
		for key := range row.Values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			result[index].Values[key] = row.Values[key]
		}
	}
	return result
}

func safeProjection(value string) bool {
	if value == "" || len(value) > 120 {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9' && index > 0) ||
			(character == '_' && index > 0) {
			continue
		}
		return false
	}
	return true
}

func safeToken(value string) bool {
	return value != "" && len(value) <= 200 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n")
}

func min(left, right int) int {
	if left < right {
		return left
	}
	return right
}

var _ ClickHouseSink = (*FakeClickHouse)(nil)
var _ ClickHouseQuery = (*FakeClickHouse)(nil)
