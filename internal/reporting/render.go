package reporting

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	mimeCSV     = "text/csv"
	mimeXLSX    = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	mimePDF     = "application/pdf"
	mimeParquet = "application/vnd.apache.parquet"
)

type ParquetFormatRenderer interface {
	RenderParquet([]map[string]string) ([]byte, error)
}

type StandardRenderer struct{ parquet ParquetFormatRenderer }

func NewStandardRenderer(parquet ParquetFormatRenderer) *StandardRenderer {
	return &StandardRenderer{parquet: parquet}
}

func (renderer *StandardRenderer) Render(
	format ExportFormat, rows []map[string]string,
) ([]byte, string, error) {
	if renderer == nil || len(rows) > maxSnapshotRows {
		return nil, "", ErrInvalidInput
	}
	columns, err := exportColumns(rows)
	if err != nil {
		return nil, "", err
	}
	var body []byte
	switch format {
	case FormatCSV:
		body, err = renderCSV(columns, rows)
		return boundedRendered(body, mimeCSV, err)
	case FormatXLSX:
		body, err = renderXLSX(columns, rows)
		return boundedRendered(body, mimeXLSX, err)
	case FormatPDF:
		body, err = renderPDF(columns, rows)
		return boundedRendered(body, mimePDF, err)
	case FormatParquet:
		if renderer.parquet == nil {
			return nil, "", ErrFormatUnavailable
		}
		body, err = renderer.parquet.RenderParquet(rows)
		if err != nil || len(body) < 12 || string(body[:4]) != "PAR1" ||
			string(body[len(body)-4:]) != "PAR1" {
			return nil, "", ErrFormatUnavailable
		}
		return boundedRendered(body, mimeParquet, nil)
	default:
		return nil, "", ErrFormatUnavailable
	}
}

func boundedRendered(body []byte, contentType string, err error) ([]byte, string, error) {
	if err != nil || len(body) == 0 || len(body) > 64<<20 {
		if err == nil {
			err = ErrInvalidInput
		}
		return nil, "", err
	}
	return body, contentType, nil
}

func exportColumns(rows []map[string]string) ([]string, error) {
	set := make(map[string]struct{})
	for _, row := range rows {
		if len(row) > 64 {
			return nil, ErrSnapshotPolicy
		}
		for column, value := range row {
			if !safeProjection(column) || len(value) > 1000 || strings.ContainsRune(value, '\x00') {
				return nil, ErrSnapshotPolicy
			}
			set[column] = struct{}{}
		}
	}
	columns := make([]string, 0, len(set))
	for column := range set {
		columns = append(columns, column)
	}
	sort.Strings(columns)
	return columns, nil
}

func renderCSV(columns []string, rows []map[string]string) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	writer.UseCRLF = true
	if len(columns) > 0 {
		if err := writer.Write(columns); err != nil {
			return nil, err
		}
	}
	for _, row := range rows {
		record := make([]string, len(columns))
		for index, column := range columns {
			record[index] = safeSpreadsheetCell(row[column])
		}
		if err := writer.Write(record); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	if buffer.Len() == 0 {
		buffer.WriteString("\r\n")
	}
	return buffer.Bytes(), nil
}

func safeSpreadsheetCell(value string) string {
	trimmed := strings.TrimLeft(value, "\t\r\n ")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + value
	}
	return value
}

func renderXLSX(columns []string, rows []map[string]string) ([]byte, error) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	files := []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`},
		{"xl/workbook.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Rapor" sheetId="1" r:id="rId1"/></sheets></workbook>`},
		{"xl/_rels/workbook.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`},
		{"xl/worksheets/sheet1.xml", worksheetXML(columns, rows)},
	}
	stableTime := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, file := range files {
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate, Modified: stableTime}
		entry, err := archive.CreateHeader(header)
		if err != nil {
			_ = archive.Close()
			return nil, err
		}
		if _, err = io.WriteString(entry, file.body); err != nil {
			_ = archive.Close()
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func worksheetXML(columns []string, rows []map[string]string) string {
	var builder strings.Builder
	builder.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	rowNumber := 1
	if len(columns) > 0 {
		writeSheetRow(&builder, rowNumber, columns)
		rowNumber++
	}
	for _, row := range rows {
		values := make([]string, len(columns))
		for index, column := range columns {
			values[index] = safeSpreadsheetCell(row[column])
		}
		writeSheetRow(&builder, rowNumber, values)
		rowNumber++
	}
	builder.WriteString(`</sheetData></worksheet>`)
	return builder.String()
}

func writeSheetRow(builder *strings.Builder, row int, values []string) {
	builder.WriteString(`<row r="`)
	builder.WriteString(strconv.Itoa(row))
	builder.WriteString(`">`)
	for column, value := range values {
		builder.WriteString(`<c r="`)
		builder.WriteString(excelColumn(column + 1))
		builder.WriteString(strconv.Itoa(row))
		builder.WriteString(`" t="inlineStr"><is><t xml:space="preserve">`)
		_ = xml.EscapeText(builder, []byte(value))
		builder.WriteString(`</t></is></c>`)
	}
	builder.WriteString(`</row>`)
}

func excelColumn(index int) string {
	var value [4]byte
	position := len(value)
	for index > 0 {
		index--
		position--
		value[position] = byte('A' + index%26)
		index /= 26
	}
	return string(value[position:])
}

func renderPDF(columns []string, rows []map[string]string) ([]byte, error) {
	lines := []string{"Toplu SMS Platformu - Rapor"}
	if len(columns) == 0 {
		lines = append(lines, "Kayit bulunamadi.")
	} else {
		lines = append(lines, strings.Join(columns, " | "))
		for _, row := range rows {
			values := make([]string, len(columns))
			for index, column := range columns {
				values[index] = row[column]
			}
			lines = append(lines, strings.Join(values, " | "))
		}
	}
	const linesPerPage = 48
	pageCount := (len(lines) + linesPerPage - 1) / linesPerPage
	fontObject := 3 + pageCount*2
	objects := make([]string, fontObject+1)
	objects[1] = `<< /Type /Catalog /Pages 2 0 R >>`
	kids := make([]string, pageCount)
	for page := 0; page < pageCount; page++ {
		pageObject, contentObject := 3+page*2, 4+page*2
		kids[page] = fmt.Sprintf("%d 0 R", pageObject)
		objects[pageObject] = fmt.Sprintf(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>`, fontObject, contentObject)
		start, finish := page*linesPerPage, min((page+1)*linesPerPage, len(lines))
		var content strings.Builder
		content.WriteString("BT /F1 8 Tf 36 806 Td 11 TL ")
		for _, line := range lines[start:finish] {
			content.WriteString("(")
			content.WriteString(pdfASCII(line, 150))
			content.WriteString(") Tj T* ")
		}
		content.WriteString("ET")
		stream := content.String()
		objects[contentObject] = fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream)
	}
	objects[2] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), pageCount)
	objects[fontObject] = `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>`

	var output bytes.Buffer
	output.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	offsets := make([]int, len(objects))
	for number := 1; number < len(objects); number++ {
		offsets[number] = output.Len()
		fmt.Fprintf(&output, "%d 0 obj\n%s\nendobj\n", number, objects[number])
	}
	xref := output.Len()
	fmt.Fprintf(&output, "xref\n0 %d\n0000000000 65535 f \n", len(objects))
	for number := 1; number < len(objects); number++ {
		fmt.Fprintf(&output, "%010d 00000 n \n", offsets[number])
	}
	fmt.Fprintf(&output, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects), xref)
	return output.Bytes(), nil
}

func pdfASCII(value string, limit int) string {
	var builder strings.Builder
	for _, character := range value {
		if builder.Len() >= limit {
			break
		}
		switch {
		case character == '(' || character == ')' || character == '\\':
			builder.WriteByte('\\')
			builder.WriteRune(character)
		case character >= 32 && character <= 126:
			builder.WriteRune(character)
		case character == '\t' || character == '\n' || character == '\r':
			builder.WriteByte(' ')
		default:
			builder.WriteByte('?')
		}
	}
	return builder.String()
}
