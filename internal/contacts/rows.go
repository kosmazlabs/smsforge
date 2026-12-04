package contacts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"io"
)

const (
	DefaultMaxRecordBytes = 64 * 1024
	DefaultMaxColumns     = 256
)

var (
	ErrRowTooLarge   = errors.New("contacts: row_too_large")
	ErrMalformedCSV  = errors.New("contacts: malformed_csv")
	ErrTooManyFields = errors.New("contacts: too_many_fields")
)

type Row struct {
	Number int64
	Fields []string
}

type RowError struct {
	Row  int64
	Code string
}

func (e *RowError) Error() string {
	if e == nil {
		return ""
	}
	return "contacts: " + e.Code
}

type RowReader interface {
	Next(context.Context) (Row, error)
}

type CSVRowReader struct {
	reader     *bufio.Reader
	row        int64
	maxColumns int
	delimiter  rune
	raw        bytes.Reader
	parser     *csv.Reader
}

func NewCSVRowReader(input io.Reader, delimiter rune, maxRecordBytes, maxColumns int) (*CSVRowReader, error) {
	if input == nil {
		return nil, ErrMalformedCSV
	}
	if delimiter == 0 {
		delimiter = ','
	}
	if maxRecordBytes <= 0 {
		maxRecordBytes = DefaultMaxRecordBytes
	}
	if maxColumns <= 0 {
		maxColumns = DefaultMaxColumns
	}
	rows := &CSVRowReader{
		reader:     bufio.NewReaderSize(input, maxRecordBytes+1),
		maxColumns: maxColumns,
		delimiter:  delimiter,
	}
	rows.parser = csv.NewReader(&rows.raw)
	rows.parser.Comma = delimiter
	rows.parser.FieldsPerRecord = -1
	rows.parser.ReuseRecord = true
	return rows, nil
}

func (r *CSVRowReader) Next(ctx context.Context) (Row, error) {
	select {
	case <-ctx.Done():
		return Row{}, ctx.Err()
	default:
	}
	line, err := r.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		r.row++
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = r.reader.ReadSlice('\n')
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return Row{}, err
		}
		return Row{}, &RowError{Row: r.row, Code: "row_too_large"}
	}
	if errors.Is(err, io.EOF) && len(line) == 0 {
		return Row{}, io.EOF
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return Row{}, err
	}
	r.row++
	r.raw.Reset(line)
	record, parseErr := r.parser.Read()
	if parseErr != nil {
		return Row{}, &RowError{Row: r.row, Code: "malformed_csv"}
	}
	if len(record) > r.maxColumns {
		return Row{}, &RowError{Row: r.row, Code: "too_many_fields"}
	}
	return Row{Number: r.row, Fields: record}, nil
}
