package reporting

import (
	"crypto/sha256"
	"strings"
	"time"
)

type ExportFormat string

const (
	FormatCSV     ExportFormat = "csv"
	FormatXLSX    ExportFormat = "xlsx"
	FormatPDF     ExportFormat = "pdf"
	FormatParquet ExportFormat = "parquet"
)

type ExportState string

const (
	ExportQueued    ExportState = "queued"
	ExportRunning   ExportState = "running"
	ExportCompleted ExportState = "completed"
	ExportFailed    ExportState = "failed"
)

type ExportJob struct {
	ID                 string
	TenantID           string
	Format             ExportFormat
	State              ExportState
	FilterSnapshotHash [sha256.Size]byte
	ObjectID           string
	ObjectHash         [sha256.Size]byte
	DeliveryTokenHash  [sha256.Size]byte
	RequestedAt        time.Time
	StartedAt          time.Time
	CompletedAt        time.Time
	FailureCode        string
}

func NewExportJob(id, tenantID string, format ExportFormat, filterHash [sha256.Size]byte, at time.Time) (ExportJob, error) {
	if !safeToken(id) || !safeToken(tenantID) || !validFormat(format) ||
		filterHash == ([sha256.Size]byte{}) || at.IsZero() {
		return ExportJob{}, ErrInvalidInput
	}
	return ExportJob{ID: id, TenantID: tenantID, Format: format, State: ExportQueued,
		FilterSnapshotHash: filterHash, RequestedAt: at.UTC()}, nil
}

func (job ExportJob) Claim(at time.Time) (ExportJob, error) {
	if job.State != ExportQueued || at.IsZero() || at.Before(job.RequestedAt) {
		return ExportJob{}, ErrInvalidState
	}
	job.State, job.StartedAt = ExportRunning, at.UTC()
	return job, nil
}

func (job ExportJob) Complete(
	objectID string,
	objectHash, deliveryTokenHash [sha256.Size]byte,
	at time.Time,
) (ExportJob, error) {
	if job.State != ExportRunning || !validUUID(objectID) || strings.Contains(objectID, "://") ||
		objectHash == ([sha256.Size]byte{}) || deliveryTokenHash == ([sha256.Size]byte{}) ||
		at.IsZero() || at.Before(job.StartedAt) {
		return ExportJob{}, ErrInvalidState
	}
	job.State, job.ObjectID, job.ObjectHash = ExportCompleted, objectID, objectHash
	job.DeliveryTokenHash, job.CompletedAt = deliveryTokenHash, at.UTC()
	return job, nil
}

func (job ExportJob) Fail(code string, at time.Time) (ExportJob, error) {
	if job.State != ExportRunning || !safeProjection(code) || at.IsZero() || at.Before(job.StartedAt) {
		return ExportJob{}, ErrInvalidState
	}
	job.State, job.FailureCode, job.CompletedAt = ExportFailed, code, at.UTC()
	return job, nil
}

func validFormat(format ExportFormat) bool {
	switch format {
	case FormatCSV, FormatXLSX, FormatPDF, FormatParquet:
		return true
	default:
		return false
	}
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
