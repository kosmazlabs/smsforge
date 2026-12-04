package reporting

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

func TestParquetRendererProducesDeterministicBoundedFile(t *testing.T) {
	t.Parallel()
	renderer := NewParquetRenderer()
	rows := []map[string]string{
		{"currency": "TRY", "amount_minor": "12345", "event_type": "usage", "note": "İstanbul 📨"},
		{"currency": "TRY", "amount_minor": "7", "event_type": "refund", "note": ""},
	}
	first, err := renderer.RenderParquet(rows)
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderer.RenderParquet(rows)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("Parquet output is not deterministic")
	}
	assertParquetEnvelope(t, first)
	if !bytes.Contains(first, []byte("amount_minor")) || !bytes.Contains(first, []byte("12345")) {
		t.Fatal("expected schema/value is absent from PLAIN column chunks")
	}
	if path := os.Getenv("PARQUET_VERIFY_PATH"); path != "" {
		if err := os.WriteFile(path, first, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParquetRendererSupportsEmptyResultWithoutInventingRows(t *testing.T) {
	t.Parallel()
	body, err := NewParquetRenderer().RenderParquet(nil)
	if err != nil {
		t.Fatal(err)
	}
	assertParquetEnvelope(t, body)
	if !bytes.Contains(body, []byte("_empty")) {
		t.Fatal("empty result has no stable schema")
	}
	if path := os.Getenv("PARQUET_EMPTY_VERIFY_PATH"); path != "" {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStandardRendererUsesCorrectFormatSignaturesAndEscapesFormulaCells(t *testing.T) {
	t.Parallel()
	renderer := NewStandardRenderer(NewParquetRenderer())
	rows := []map[string]string{{"value": "=HYPERLINK(\"https://invalid\")"}}
	tests := []struct {
		format ExportFormat
		magic  []byte
		mime   string
	}{
		{FormatCSV, []byte("value\r\n"), mimeCSV},
		{FormatXLSX, []byte("PK"), mimeXLSX},
		{FormatPDF, []byte("%PDF-1.4"), mimePDF},
		{FormatParquet, []byte("PAR1"), mimeParquet},
	}
	for _, test := range tests {
		body, contentType, err := renderer.Render(test.format, rows)
		if err != nil {
			t.Errorf("%s: %v", test.format, err)
			continue
		}
		if contentType != test.mime || !bytes.HasPrefix(body, test.magic) {
			t.Errorf("%s: content type/signature mismatch", test.format)
		}
		if test.format == FormatCSV && !bytes.Contains(body, []byte("'=HYPERLINK")) {
			t.Errorf("%s: spreadsheet formula was not neutralized", test.format)
		}
	}
	if got := safeSpreadsheetCell(" =SUM(A1:A2)"); got != "' =SUM(A1:A2)" {
		t.Fatalf("spreadsheet formula neutralization = %q", got)
	}
}

func assertParquetEnvelope(t *testing.T, body []byte) {
	t.Helper()
	if len(body) < 12 || !bytes.Equal(body[:4], []byte("PAR1")) ||
		!bytes.Equal(body[len(body)-4:], []byte("PAR1")) {
		t.Fatalf("invalid Parquet envelope (%d bytes)", len(body))
	}
	metadataLength := int(binary.LittleEndian.Uint32(body[len(body)-8 : len(body)-4]))
	if metadataLength < 1 || metadataLength > len(body)-12 {
		t.Fatalf("invalid Parquet metadata length %d", metadataLength)
	}
}
