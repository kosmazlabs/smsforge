package contacts

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

const (
	spreadsheetRelationship = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"
	sharedRelationship      = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings"
)

func TestStreamingWorkbookOpenerReadsSharedInlineAndSparseCells(t *testing.T) {
	t.Parallel()
	workbook := testXLSX(t, map[string]string{
		"xl/worksheets/sheet1.xml": `<?xml version="1.0"?><worksheet><sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Ad Soyad</t></is></c></row>
<row r="2"><c r="A2" t="str"><v>+905551112233</v></c><c r="B2"><v>42</v></c></row>
</sheetData></worksheet>`,
		"xl/sharedStrings.xml": `<?xml version="1.0"?><sst><si><r><t>Telefon</t></r></si></sst>`,
	}, defaultRelationships(true))
	opener, err := NewStreamingWorkbookOpener(XLSXLimits{})
	if err != nil {
		t.Fatal(err)
	}
	rows, closer, err := opener.Open(context.Background(), bytes.NewReader(workbook))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closer.Close() })
	first, err := rows.Next(context.Background())
	if err != nil || first.Number != 1 || len(first.Fields) != 3 ||
		first.Fields[0] != "Telefon" || first.Fields[1] != "" || first.Fields[2] != "Ad Soyad" {
		t.Fatalf("first=%#v err=%v", first, err)
	}
	second, err := rows.Next(context.Background())
	if err != nil || second.Number != 2 || len(second.Fields) != 2 ||
		second.Fields[0] != "+905551112233" || second.Fields[1] != "42" {
		t.Fatalf("second=%#v err=%v", second, err)
	}
	if _, err := rows.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("idempotent close failed: %v", err)
	}
}

func TestStreamingWorkbookOpenerRejectsFormulaExternalRelationshipAndTraversal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		relationships string
		entries       map[string]string
		openFails     bool
	}{
		{
			name:          "formula",
			relationships: defaultRelationships(false),
			entries:       map[string]string{"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row r="1"><c r="A1"><f>WEBSERVICE(&quot;https://attacker.invalid&quot;)</f><v>1</v></c></row></sheetData></worksheet>`},
		},
		{
			name: "external relationship", openFails: true,
			relationships: `<Relationships><Relationship Id="rId1" Type="` + spreadsheetRelationship +
				`" Target="https://attacker.invalid/sheet.xml" TargetMode="External"/></Relationships>`,
			entries: map[string]string{"xl/worksheets/sheet1.xml": `<worksheet><sheetData/></worksheet>`},
		},
		{
			name: "relationship traversal", openFails: true,
			relationships: `<Relationships><Relationship Id="rId1" Type="` + spreadsheetRelationship +
				`" Target="../../outside.xml"/></Relationships>`,
			entries: map[string]string{"xl/worksheets/sheet1.xml": `<worksheet><sheetData/></worksheet>`},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opener, _ := NewStreamingWorkbookOpener(XLSXLimits{})
			workbook := testXLSX(t, test.entries, test.relationships)
			rows, closer, err := opener.Open(context.Background(), bytes.NewReader(workbook))
			if test.openFails {
				if !errors.Is(err, ErrMalformedXLSX) || rows != nil || closer != nil {
					t.Fatalf("unsafe workbook accepted: rows=%T closer=%T err=%v", rows, closer, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer closer.Close()
			if _, err := rows.Next(context.Background()); !errors.Is(err, ErrMalformedXLSX) {
				t.Fatalf("formula accepted: %v", err)
			}
		})
	}
}

func TestStreamingWorkbookOpenerEnforcesArchiveRowColumnFieldAndSharedStringLimits(t *testing.T) {
	t.Parallel()
	base := DefaultXLSXLimits()
	for _, test := range []struct {
		name    string
		limits  XLSXLimits
		entries map[string]string
	}{
		{
			name: "field", limits: withXLSXLimit(base, func(value *XLSXLimits) { value.MaxFieldBytes = 4 }),
			entries: map[string]string{"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>12345</t></is></c></row></sheetData></worksheet>`},
		},
		{
			name: "column", limits: withXLSXLimit(base, func(value *XLSXLimits) { value.MaxColumns = 2 }),
			entries: map[string]string{"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row r="1"><c r="C1"><v>1</v></c></row></sheetData></worksheet>`},
		},
		{
			name: "row", limits: withXLSXLimit(base, func(value *XLSXLimits) { value.MaxRows = 1 }),
			entries: map[string]string{"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row r="2"><c r="A2"><v>1</v></c></row></sheetData></worksheet>`},
		},
		{
			name: "shared string", limits: withXLSXLimit(base, func(value *XLSXLimits) {
				value.MaxSharedStrings = 1
				value.MaxSharedStringBytes = 4
			}),
			entries: map[string]string{
				"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>`,
				"xl/sharedStrings.xml":     `<sst><si><t>12345</t></si></sst>`,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			opener, err := NewStreamingWorkbookOpener(test.limits)
			if err != nil {
				t.Fatal(err)
			}
			workbook := testXLSX(t, test.entries, defaultRelationships(test.entries["xl/sharedStrings.xml"] != ""))
			rows, closer, err := opener.Open(context.Background(), bytes.NewReader(workbook))
			if errors.Is(err, ErrXLSXLimit) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer closer.Close()
			if _, err := rows.Next(context.Background()); !errors.Is(err, ErrXLSXLimit) &&
				!errors.Is(err, ErrMalformedXLSX) {
				t.Fatalf("limit bypassed: %v", err)
			}
		})
	}
}

func TestStreamingWorkbookOpenerHonorsCancellationAndCompressedBound(t *testing.T) {
	t.Parallel()
	base := DefaultXLSXLimits()
	base.MaxCompressedBytes = 8
	base.MaxUncompressedBytes = 8
	opener, err := NewStreamingWorkbookOpener(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := opener.Open(context.Background(), strings.NewReader("0123456789")); !errors.Is(err, ErrXLSXLimit) {
		t.Fatalf("compressed bound bypassed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	base = DefaultXLSXLimits()
	opener, _ = NewStreamingWorkbookOpener(base)
	if _, _, err := opener.Open(ctx, strings.NewReader("content")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation ignored: %v", err)
	}
}

func withXLSXLimit(base XLSXLimits, change func(*XLSXLimits)) XLSXLimits {
	change(&base)
	return base
}

func defaultRelationships(shared bool) string {
	result := `<Relationships><Relationship Id="rId1" Type="` + spreadsheetRelationship +
		`" Target="worksheets/sheet1.xml"/>`
	if shared {
		result += `<Relationship Id="rId2" Type="` + sharedRelationship + `" Target="sharedStrings.xml"/>`
	}
	return result + `</Relationships>`
}

func testXLSX(t *testing.T, entries map[string]string, relationships string) []byte {
	t.Helper()
	var result bytes.Buffer
	archive := zip.NewWriter(&result)
	files := map[string]string{
		"[Content_Types].xml":        `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`,
		"xl/workbook.xml":            `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Contacts" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": relationships,
	}
	for name, value := range entries {
		files[name] = value
	}
	for name, value := range files {
		writer, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return result.Bytes()
}
