package contacts

import (
	"context"
	"io"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

// WorkbookOpener is the production integration boundary for a streaming XLSX
// reader. Implementations must enforce compressed/uncompressed size, sheet,
// shared-string, relationship, formula, and row/column limits before yielding
// rows. No such parser is claimed by this stdlib-only package.
type WorkbookOpener interface {
	Open(context.Context, io.Reader) (RowReader, io.Closer, error)
}

func OpenXLSX(
	ctx context.Context,
	opener WorkbookOpener,
	input io.Reader,
) (RowReader, io.Closer, error) {
	if opener == nil {
		return nil, nil, ErrXLSXAdapterRequired
	}
	return opener.Open(ctx, input)
}

// FixtureWorkbook is deterministic and restricted to LOCAL/CI/TEST. It is only
// a contract fixture; because it retains rows, it must never be used for load or
// production imports.
type FixtureWorkbook struct {
	rows [][]string
}

func NewFixtureWorkbook(environment core.Environment, rows [][]string) (*FixtureWorkbook, error) {
	if err := core.ValidateFakeEnvironment(environment); err != nil {
		return nil, err
	}
	copyRows := make([][]string, len(rows))
	for index := range rows {
		copyRows[index] = append([]string(nil), rows[index]...)
	}
	return &FixtureWorkbook{rows: copyRows}, nil
}

func (f *FixtureWorkbook) Open(context.Context, io.Reader) (RowReader, io.Closer, error) {
	return &fixtureRows{rows: f.rows}, io.NopCloser(nilReader{}), nil
}

type fixtureRows struct {
	rows  [][]string
	index int
}

func (r *fixtureRows) Next(ctx context.Context) (Row, error) {
	select {
	case <-ctx.Done():
		return Row{}, ctx.Err()
	default:
	}
	if r.index >= len(r.rows) {
		return Row{}, io.EOF
	}
	r.index++
	return Row{Number: int64(r.index), Fields: append([]string(nil), r.rows[r.index-1]...)}, nil
}

type nilReader struct{}

func (nilReader) Read([]byte) (int, error) { return 0, io.EOF }
