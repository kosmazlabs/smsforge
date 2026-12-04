package contacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

func TestCSVImportPreviewMappingNormalizeDedupAndPIIFreeErrors(t *testing.T) {
	t.Parallel()
	input := strings.NewReader("phone,name,tier\n05551234567,Ada,gold\ninvalid,Raw Secret,silver\n+90 555 123 45 67,Ada,gold\n")
	var report bytes.Buffer
	errorWriter, err := NewJSONLErrorWriter(&report)
	if err != nil {
		t.Fatal(err)
	}
	sink := &countSink{}
	importer := Importer{
		Tokenizer: staticTokenizer{}, Deduplicator: &singleTokenDeduper{},
		Sink: sink, Errors: errorWriter,
	}
	result, err := importer.ImportCSV(context.Background(), "tenant-a", input, Mapping{
		MSISDN: 0, FirstName: 1, LastName: -1, Custom: map[string]int{"tier": 2},
	}, DuplicateSkip, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.TotalRows != 3 || result.AcceptedRows != 1 || result.RejectedRows != 1 ||
		result.DuplicateRows != 1 || sink.count != 1 {
		t.Fatalf("unexpected import result: %#v sink=%d", result, sink.count)
	}
	if strings.Contains(report.String(), "\"invalid\"") || strings.Contains(report.String(), "Raw Secret") ||
		!strings.Contains(report.String(), "invalid_msisdn") {
		t.Fatalf("error report leaked raw row or missed code: %q", report.String())
	}
}

func TestPreviewMasksMSISDNAndCapsRows(t *testing.T) {
	t.Parallel()
	rows, err := NewCSVRowReader(strings.NewReader("05551234567\nbad\n"), ',', 1024, 8)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := Preview(context.Background(), rows, Mapping{
		MSISDN: 0, FirstName: -1, LastName: -1,
	}, 2)
	if err != nil || len(preview) != 2 {
		t.Fatalf("unexpected preview: %#v %v", preview, err)
	}
	if preview[0].MaskedMSISDN != "+90******4567" || !preview[0].Valid ||
		preview[1].ErrorCode != "invalid_msisdn" {
		t.Fatalf("preview did not mask/fail safely: %#v", preview)
	}
}

func TestCSVReaderRejectsOversizedPhysicalRecordWithoutRetainingIt(t *testing.T) {
	t.Parallel()
	input := strings.NewReader(strings.Repeat("5", 2048) + "\n05551234567\n")
	rows, err := NewCSVRowReader(input, ',', 128, 8)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rows.Next(context.Background()); rowErrorCode(err) != "row_too_large" {
		t.Fatalf("expected row_too_large, got %v", err)
	}
	row, err := rows.Next(context.Background())
	if err != nil || row.Number != 2 || row.Fields[0] != "05551234567" {
		t.Fatalf("reader did not recover after oversized row: %#v %v", row, err)
	}
}

func TestXLSXIsExplicitPortAndFixtureFailsClosedInProduction(t *testing.T) {
	t.Parallel()
	if _, _, err := OpenXLSX(context.Background(), nil, strings.NewReader("")); !errors.Is(err, ErrXLSXAdapterRequired) {
		t.Fatalf("missing XLSX adapter was not explicit: %v", err)
	}
	if _, err := NewFixtureWorkbook(core.EnvironmentProductionPrimary, nil); !errors.Is(err, core.ErrFakeAdapterForbidden) {
		t.Fatalf("XLSX fixture started in production: %v", err)
	}
	fixture, err := NewFixtureWorkbook(core.EnvironmentTest, [][]string{{"05551234567"}})
	if err != nil {
		t.Fatal(err)
	}
	rows, closer, err := OpenXLSX(context.Background(), fixture, strings.NewReader("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	row, err := rows.Next(context.Background())
	if err != nil || row.Fields[0] != "05551234567" {
		t.Fatalf("fixture contract failed: %#v %v", row, err)
	}
}

// This acceptance test processes one million synthetic rows from a constant-size
// generator. It asserts retained heap, not cumulative allocation, which is the
// relevant guarantee for avoiding a one-million-row in-memory collection.
func TestCSVImportOneMillionRowsBoundedRetainedHeap(t *testing.T) {
	if testing.Short() {
		t.Skip("million-row acceptance test")
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	sink := &countSink{}
	importer := Importer{
		Tokenizer: staticTokenizer{}, Deduplicator: neverDuplicate{},
		Sink: sink, Errors: discardErrors{},
	}
	input := &repeatReader{line: []byte("05551234567\n"), remaining: 1_000_000}
	result, err := importer.ImportCSV(context.Background(), "tenant-a", input, Mapping{
		MSISDN: 0, FirstName: -1, LastName: -1,
	}, DuplicateSkip, false)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	var retained uint64
	if after.HeapAlloc > before.HeapAlloc {
		retained = after.HeapAlloc - before.HeapAlloc
	}
	t.Logf("million-row retained_heap_bytes=%d total_alloc_bytes=%d", retained, after.TotalAlloc-before.TotalAlloc)
	if result.TotalRows != 1_000_000 || result.AcceptedRows != 1_000_000 || sink.count != 1_000_000 {
		t.Fatalf("million-row count mismatch: %#v sink=%d", result, sink.count)
	}
	if retained > 32<<20 {
		t.Fatalf("retained heap exceeds 32 MiB: %d", retained)
	}
}

func BenchmarkCSVImportOneMillionRows(b *testing.B) {
	for iteration := 0; iteration < b.N; iteration++ {
		importer := Importer{
			Tokenizer: staticTokenizer{}, Deduplicator: neverDuplicate{},
			Sink: &countSink{}, Errors: discardErrors{},
		}
		input := &repeatReader{line: []byte("05551234567\n"), remaining: 1_000_000}
		if _, err := importer.ImportCSV(context.Background(), "tenant-a", input, Mapping{
			MSISDN: 0, FirstName: -1, LastName: -1,
		}, DuplicateSkip, false); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(1_000_000, "rows/op")
}

func FuzzNormalizeTRMSISDN(f *testing.F) {
	f.Add("05551234567")
	f.Add("+90 555 123 45 67")
	f.Add("٠٥٥٥١٢٣٤٥٦٧")
	f.Fuzz(func(t *testing.T, raw string) {
		normalized, err := NormalizeTRMSISDN(raw)
		if err == nil {
			if len(normalized) != 13 || !strings.HasPrefix(normalized, "+905") {
				t.Fatalf("non-canonical normalized value: %q", normalized)
			}
			again, secondErr := NormalizeTRMSISDN(normalized)
			if secondErr != nil || again != normalized {
				t.Fatalf("normalization is not idempotent: %q %q %v", normalized, again, secondErr)
			}
		}
	})
}

type staticTokenizer struct{}

func (staticTokenizer) Token(_ context.Context, tenantID, normalized string) ([32]byte, error) {
	return sha256.Sum256([]byte(tenantID + "\x00" + normalized)), nil
}

type singleTokenDeduper struct {
	seen bool
}

func (d *singleTokenDeduper) SeenOrAdd(context.Context, string, [32]byte) (bool, error) {
	duplicate := d.seen
	d.seen = true
	return duplicate, nil
}

type neverDuplicate struct{}

func (neverDuplicate) SeenOrAdd(context.Context, string, [32]byte) (bool, error) {
	return false, nil
}

type countSink struct {
	count int64
}

func (s *countSink) Write(_ context.Context, _ ImportedContact) error {
	s.count++
	return nil
}

type discardErrors struct{}

func (discardErrors) WriteError(context.Context, ImportError) error { return nil }

type repeatReader struct {
	line      []byte
	remaining int
	offset    int
}

func (r *repeatReader) Read(destination []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	written := 0
	for written < len(destination) && r.remaining > 0 {
		count := copy(destination[written:], r.line[r.offset:])
		written += count
		r.offset += count
		if r.offset == len(r.line) {
			r.offset = 0
			r.remaining--
		}
	}
	return written, nil
}

func rowErrorCode(err error) string {
	var rowErr *RowError
	if errors.As(err, &rowErr) {
		return rowErr.Code
	}
	return ""
}
