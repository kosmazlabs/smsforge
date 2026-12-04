package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

type integrityRow struct {
	values []string
	err    error
}

func (row integrityRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != len(row.values) {
		return errors.New("unexpected scan shape")
	}
	for index, destination := range destinations {
		value, ok := destination.(*string)
		if !ok {
			return errors.New("unexpected scan target")
		}
		*value = row.values[index]
	}
	return nil
}

type integrityQueryer struct {
	row   pgx.Row
	query string
}

func (queryer *integrityQueryer) QueryRow(_ context.Context, query string, _ ...any) pgx.Row {
	queryer.query = query
	return queryer.row
}

func TestRuntimeIntegritySourceReadsOnlyBoundedFunction(t *testing.T) {
	t.Parallel()
	queryer := &integrityQueryer{row: integrityRow{values: []string{
		"20260823003300",
		"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}}}
	source, err := newRuntimeIntegritySource(queryer)
	if err != nil {
		t.Fatalf("newRuntimeIntegritySource: %v", err)
	}
	result, err := source.Current(context.Background())
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if result.AppliedMigrationVersion != "20260823003300" ||
		result.RLSMigrationChecksum != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("Current result = %#v", result)
	}
	if strings.TrimSpace(queryer.query) != strings.TrimSpace(runtimeIntegrityQuery) ||
		strings.Contains(strings.ToLower(queryer.query), "supabase_migrations") {
		t.Fatalf("unsafe integrity query: %q", queryer.query)
	}
}

func TestRuntimeIntegritySourceFailsClosed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		row  pgx.Row
	}{
		{"database error", integrityRow{err: errors.New("database unavailable")}},
		{"invalid version", integrityRow{values: []string{"latest", "sha256:" + strings.Repeat("a", 64)}}},
		{"invalid checksum", integrityRow{values: []string{"20260823003300", strings.Repeat("a", 64)}}},
		{"uppercase checksum", integrityRow{values: []string{"20260823003300", "sha256:" + strings.Repeat("A", 64)}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			source, err := newRuntimeIntegritySource(&integrityQueryer{row: test.row})
			if err != nil {
				t.Fatalf("newRuntimeIntegritySource: %v", err)
			}
			if _, err := source.Current(context.Background()); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Current error = %v", err)
			}
		})
	}
}

func TestRuntimeIntegritySourceRejectsNilDependencies(t *testing.T) {
	t.Parallel()
	if _, err := newRuntimeIntegritySource(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil queryer error = %v", err)
	}
	var source *RuntimeIntegritySource
	if _, err := source.Current(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil source error = %v", err)
	}
}
