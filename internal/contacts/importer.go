package contacts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
)

var (
	ErrInvalidMapping      = errors.New("contacts: invalid mapping")
	ErrXLSXAdapterRequired = errors.New("contacts: production xlsx streaming adapter required")
)

type DuplicatePolicy string

const (
	DuplicateSkip   DuplicatePolicy = "skip"
	DuplicateUpdate DuplicatePolicy = "update"
	DuplicateReject DuplicatePolicy = "reject"
)

type Mapping struct {
	MSISDN    int            `json:"msisdn"`
	FirstName int            `json:"first_name"`
	LastName  int            `json:"last_name"`
	Custom    map[string]int `json:"custom"`
}

type ImportedContact struct {
	Row              int64
	TenantID         string
	NormalizedMSISDN string
	MSISDNToken      [32]byte
	FirstName        string
	LastName         string
	Custom           map[string]string
	Action           string
}

type Tokenizer interface {
	Token(context.Context, string, string) ([32]byte, error)
}

// Deduplicator must be backed by the database uniqueness boundary in production;
// keeping all tokens in a process map would violate the one-million-row bound.
type Deduplicator interface {
	SeenOrAdd(context.Context, string, [32]byte) (bool, error)
}

type ContactSink interface {
	Write(context.Context, ImportedContact) error
}

type ImportError struct {
	Row    int64  `json:"row"`
	Column string `json:"column,omitempty"`
	Code   string `json:"code"`
}

type ErrorSink interface {
	WriteError(context.Context, ImportError) error
}

type Result struct {
	TotalRows     int64 `json:"total_rows"`
	AcceptedRows  int64 `json:"accepted_rows"`
	RejectedRows  int64 `json:"rejected_rows"`
	DuplicateRows int64 `json:"duplicate_rows"`
}

type Importer struct {
	Tokenizer    Tokenizer
	Deduplicator Deduplicator
	Sink         ContactSink
	Errors       ErrorSink
}

func (i Importer) ImportCSV(
	ctx context.Context,
	tenantID string,
	input io.Reader,
	mapping Mapping,
	policy DuplicatePolicy,
	hasHeader bool,
) (Result, error) {
	rows, err := NewCSVRowReader(input, ',', DefaultMaxRecordBytes, DefaultMaxColumns)
	if err != nil {
		return Result{}, err
	}
	if hasHeader {
		if _, err := rows.Next(ctx); err != nil {
			return Result{}, err
		}
	}
	return i.ImportRows(ctx, tenantID, rows, mapping, policy)
}

func (i Importer) ImportRows(
	ctx context.Context,
	tenantID string,
	rows RowReader,
	mapping Mapping,
	policy DuplicatePolicy,
) (Result, error) {
	if tenantID == "" || rows == nil || i.Tokenizer == nil || i.Deduplicator == nil ||
		i.Sink == nil || i.Errors == nil || mapping.MSISDN < 0 ||
		(policy != DuplicateSkip && policy != DuplicateUpdate && policy != DuplicateReject) {
		return Result{}, ErrInvalidMapping
	}
	var result Result
	for {
		row, err := rows.Next(ctx)
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			var rowErr *RowError
			if errors.As(err, &rowErr) {
				result.TotalRows++
				result.RejectedRows++
				if writeErr := i.Errors.WriteError(ctx, ImportError{Row: rowErr.Row, Code: rowErr.Code}); writeErr != nil {
					return result, writeErr
				}
				continue
			}
			return result, err
		}
		result.TotalRows++
		if mapping.MSISDN >= len(row.Fields) || !mappingIndexesValid(mapping, len(row.Fields)) {
			result.RejectedRows++
			if err := i.Errors.WriteError(ctx, ImportError{
				Row: row.Number, Column: "msisdn", Code: "column_missing",
			}); err != nil {
				return result, err
			}
			continue
		}
		normalized, err := NormalizeTRMSISDN(row.Fields[mapping.MSISDN])
		if err != nil {
			result.RejectedRows++
			if err := i.Errors.WriteError(ctx, ImportError{
				Row: row.Number, Column: "msisdn", Code: "invalid_msisdn",
			}); err != nil {
				return result, err
			}
			continue
		}
		token, err := i.Tokenizer.Token(ctx, tenantID, normalized)
		if err != nil {
			return result, err
		}
		duplicate, err := i.Deduplicator.SeenOrAdd(ctx, tenantID, token)
		if err != nil {
			return result, err
		}
		action := "insert"
		if duplicate {
			result.DuplicateRows++
			switch policy {
			case DuplicateSkip:
				continue
			case DuplicateReject:
				if err := i.Errors.WriteError(ctx, ImportError{
					Row: row.Number, Column: "msisdn", Code: "duplicate_msisdn",
				}); err != nil {
					return result, err
				}
				continue
			case DuplicateUpdate:
				action = "update"
			}
		}
		contact := ImportedContact{
			Row: row.Number, TenantID: tenantID, NormalizedMSISDN: normalized,
			MSISDNToken: token, Action: action, Custom: make(map[string]string, len(mapping.Custom)),
		}
		if mapping.FirstName >= 0 {
			contact.FirstName = row.Fields[mapping.FirstName]
		}
		if mapping.LastName >= 0 {
			contact.LastName = row.Fields[mapping.LastName]
		}
		for key, index := range mapping.Custom {
			contact.Custom[key] = row.Fields[index]
		}
		if err := i.Sink.Write(ctx, contact); err != nil {
			return result, err
		}
		result.AcceptedRows++
	}
}

func mappingIndexesValid(mapping Mapping, fieldCount int) bool {
	if mapping.FirstName >= fieldCount || mapping.LastName >= fieldCount {
		return false
	}
	for key, index := range mapping.Custom {
		if key == "" || index < 0 || index >= fieldCount {
			return false
		}
	}
	return true
}

type JSONLErrorWriter struct {
	encoder *json.Encoder
}

func NewJSONLErrorWriter(writer io.Writer) (*JSONLErrorWriter, error) {
	if writer == nil {
		return nil, ErrInvalidMapping
	}
	return &JSONLErrorWriter{encoder: json.NewEncoder(writer)}, nil
}

func (w *JSONLErrorWriter) WriteError(_ context.Context, importError ImportError) error {
	return w.encoder.Encode(importError)
}

type PreviewRow struct {
	Row          int64  `json:"row"`
	MaskedMSISDN string `json:"masked_msisdn,omitempty"`
	Valid        bool   `json:"valid"`
	ErrorCode    string `json:"error_code,omitempty"`
}

func Preview(ctx context.Context, rows RowReader, mapping Mapping, limit int) ([]PreviewRow, error) {
	if rows == nil || mapping.MSISDN < 0 || limit <= 0 || limit > 100 {
		return nil, ErrInvalidMapping
	}
	preview := make([]PreviewRow, 0, limit)
	for len(preview) < limit {
		row, err := rows.Next(ctx)
		if errors.Is(err, io.EOF) {
			return preview, nil
		}
		if err != nil {
			var rowErr *RowError
			if errors.As(err, &rowErr) {
				preview = append(preview, PreviewRow{Row: rowErr.Row, ErrorCode: rowErr.Code})
				continue
			}
			return nil, err
		}
		if mapping.MSISDN >= len(row.Fields) {
			preview = append(preview, PreviewRow{Row: row.Number, ErrorCode: "column_missing"})
			continue
		}
		normalized, err := NormalizeTRMSISDN(row.Fields[mapping.MSISDN])
		if err != nil {
			preview = append(preview, PreviewRow{Row: row.Number, ErrorCode: "invalid_msisdn"})
			continue
		}
		preview = append(preview, PreviewRow{
			Row: row.Number, MaskedMSISDN: maskMSISDN(normalized), Valid: true,
		})
	}
	return preview, nil
}

func maskMSISDN(normalized string) string {
	if len(normalized) < 7 {
		return "****"
	}
	return normalized[:3] + "******" + normalized[len(normalized)-4:]
}
