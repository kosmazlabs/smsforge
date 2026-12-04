package contacts

import (
	"archive/zip"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
)

var (
	ErrMalformedXLSX = errors.New("contacts: malformed_xlsx")
	ErrXLSXLimit     = errors.New("contacts: xlsx_limit_exceeded")
)

const (
	defaultXLSXCompressedBytes   int64 = 256 << 20
	defaultXLSXUncompressedBytes int64 = 1 << 30
	defaultXLSXEntries                 = 512
	defaultXLSXSheets                  = 32
	defaultXLSXRows                    = 1_100_000
	defaultXLSXSharedStrings           = 1_000_000
	defaultXLSXSharedStringBytes int64 = 64 << 20
	maximumXMLDepth                    = 64
)

// XLSXLimits bounds every dimension that can amplify a workbook. The opener
// spools only the compressed archive and yields one worksheet row at a time.
// Shared strings are retained under an explicit total-byte ceiling because
// worksheet cells address them randomly by index.
type XLSXLimits struct {
	MaxCompressedBytes   int64
	MaxUncompressedBytes int64
	MaxEntries           int
	MaxSheets            int
	MaxRows              int64
	MaxColumns           int
	MaxFieldBytes        int
	MaxRecordBytes       int
	MaxSharedStrings     int
	MaxSharedStringBytes int64
}

// DefaultXLSXLimits returns production-safe, finite defaults. Callers may
// tighten them, but NewStreamingWorkbookOpener rejects unbounded values.
func DefaultXLSXLimits() XLSXLimits {
	return XLSXLimits{
		MaxCompressedBytes:   defaultXLSXCompressedBytes,
		MaxUncompressedBytes: defaultXLSXUncompressedBytes,
		MaxEntries:           defaultXLSXEntries, MaxSheets: defaultXLSXSheets,
		MaxRows: defaultXLSXRows, MaxColumns: DefaultMaxColumns,
		MaxFieldBytes: DefaultMaxRecordBytes, MaxRecordBytes: 4 * DefaultMaxRecordBytes,
		MaxSharedStrings:     defaultXLSXSharedStrings,
		MaxSharedStringBytes: defaultXLSXSharedStringBytes,
	}
}

// StreamingWorkbookOpener is the bounded production implementation of
// WorkbookOpener. It never evaluates formulas, follows external relationships,
// or trusts caller-controlled archive paths.
type StreamingWorkbookOpener struct{ limits XLSXLimits }

func NewStreamingWorkbookOpener(limits XLSXLimits) (*StreamingWorkbookOpener, error) {
	defaults := DefaultXLSXLimits()
	if limits == (XLSXLimits{}) {
		limits = defaults
	}
	if limits.MaxCompressedBytes < 1 || limits.MaxCompressedBytes > 1<<30 ||
		limits.MaxUncompressedBytes < limits.MaxCompressedBytes || limits.MaxUncompressedBytes > 4<<30 ||
		limits.MaxEntries < 4 || limits.MaxEntries > 4096 ||
		limits.MaxSheets < 1 || limits.MaxSheets > 256 ||
		limits.MaxRows < 1 || limits.MaxRows > defaultXLSXRows ||
		limits.MaxColumns < 1 || limits.MaxColumns > 16_384 ||
		limits.MaxFieldBytes < 1 || limits.MaxFieldBytes > 1<<20 ||
		limits.MaxRecordBytes < limits.MaxFieldBytes || limits.MaxRecordBytes > 16<<20 ||
		limits.MaxSharedStrings < 0 || limits.MaxSharedStrings > 4_000_000 ||
		limits.MaxSharedStringBytes < 0 || limits.MaxSharedStringBytes > 512<<20 {
		return nil, ErrXLSXLimit
	}
	return &StreamingWorkbookOpener{limits: limits}, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	select {
	case <-reader.ctx.Done():
		return 0, reader.ctx.Err()
	default:
		return reader.reader.Read(buffer)
	}
}

type workbookCloser struct {
	once    sync.Once
	sheet   io.Closer
	archive *zip.ReadCloser
	path    string
	err     error
}

func (closer *workbookCloser) Close() error {
	closer.once.Do(func() {
		if closer.sheet != nil {
			closer.err = closer.sheet.Close()
		}
		if closer.archive != nil {
			if err := closer.archive.Close(); closer.err == nil {
				closer.err = err
			}
		}
		if closer.path != "" {
			if err := os.Remove(closer.path); closer.err == nil && !errors.Is(err, os.ErrNotExist) {
				closer.err = err
			}
		}
	})
	return closer.err
}

type relationship struct {
	target string
	typeID string
}

func (opener *StreamingWorkbookOpener) Open(
	ctx context.Context,
	input io.Reader,
) (rows RowReader, closeWorkbook io.Closer, returnErr error) {
	if opener == nil || ctx == nil || input == nil {
		return nil, nil, ErrMalformedXLSX
	}
	temporary, err := os.CreateTemp("", "sms-contacts-xlsx-*.xlsx")
	if err != nil {
		return nil, nil, ErrMalformedXLSX
	}
	closer := &workbookCloser{path: temporary.Name()}
	defer func() {
		if returnErr != nil {
			_ = temporary.Close()
			_ = closer.Close()
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return nil, nil, ErrMalformedXLSX
	}
	written, err := io.Copy(
		temporary,
		io.LimitReader(contextReader{ctx: ctx, reader: input}, opener.limits.MaxCompressedBytes+1),
	)
	if err != nil {
		return nil, nil, err
	}
	if written < 1 || written > opener.limits.MaxCompressedBytes {
		return nil, nil, ErrXLSXLimit
	}
	if err := temporary.Close(); err != nil {
		return nil, nil, ErrMalformedXLSX
	}

	archive, err := zip.OpenReader(closer.path)
	if err != nil {
		return nil, nil, ErrMalformedXLSX
	}
	closer.archive = archive
	entries, err := validateXLSXArchive(archive.File, opener.limits)
	if err != nil {
		return nil, nil, err
	}
	relationships, err := parseWorkbookRelationships(entries["xl/_rels/workbook.xml.rels"], opener.limits)
	if err != nil {
		return nil, nil, err
	}
	worksheetID, err := parseWorkbook(entries["xl/workbook.xml"], opener.limits)
	if err != nil {
		return nil, nil, err
	}
	worksheet, found := relationships[worksheetID]
	if !found || !strings.HasSuffix(worksheet.typeID, "/worksheet") {
		return nil, nil, ErrMalformedXLSX
	}
	worksheetFile := entries[worksheet.target]
	if worksheetFile == nil {
		return nil, nil, ErrMalformedXLSX
	}

	var sharedStrings []string
	sharedStringsSeen := false
	for _, candidate := range relationships {
		if strings.HasSuffix(candidate.typeID, "/sharedStrings") {
			if sharedStringsSeen || entries[candidate.target] == nil {
				return nil, nil, ErrMalformedXLSX
			}
			sharedStringsSeen = true
			sharedStrings, err = parseSharedStrings(entries[candidate.target], opener.limits)
			if err != nil {
				return nil, nil, err
			}
		}
	}

	sheetReader, err := worksheetFile.Open()
	if err != nil {
		return nil, nil, ErrMalformedXLSX
	}
	closer.sheet = sheetReader
	return &xlsxRowReader{
		decoder: xml.NewDecoder(sheetReader), limits: opener.limits,
		sharedStrings: sharedStrings,
	}, closer, nil
}

func validateXLSXArchive(files []*zip.File, limits XLSXLimits) (map[string]*zip.File, error) {
	if len(files) < 4 || len(files) > limits.MaxEntries {
		return nil, ErrXLSXLimit
	}
	entries := make(map[string]*zip.File, len(files))
	var total uint64
	for _, file := range files {
		name := file.Name
		trimmed := strings.TrimSuffix(name, "/")
		if len(name) < 1 || len(name) > 512 || strings.Contains(name, "\\") ||
			strings.HasPrefix(name, "/") || trimmed == "" || path.Clean(trimmed) != trimmed ||
			strings.HasPrefix(trimmed, "../") || file.Flags&1 != 0 {
			return nil, ErrMalformedXLSX
		}
		if _, duplicate := entries[name]; duplicate {
			return nil, ErrMalformedXLSX
		}
		if file.UncompressedSize64 > uint64(limits.MaxUncompressedBytes) ||
			total > uint64(limits.MaxUncompressedBytes)-file.UncompressedSize64 {
			return nil, ErrXLSXLimit
		}
		total += file.UncompressedSize64
		if !file.FileInfo().IsDir() {
			entries[name] = file
		}
	}
	for _, required := range []string{
		"[Content_Types].xml", "xl/workbook.xml", "xl/_rels/workbook.xml.rels",
	} {
		if entries[required] == nil {
			return nil, ErrMalformedXLSX
		}
	}
	return entries, nil
}

func parseWorkbookRelationships(file *zip.File, limits XLSXLimits) (map[string]relationship, error) {
	if file == nil {
		return nil, ErrMalformedXLSX
	}
	reader, err := file.Open()
	if err != nil {
		return nil, ErrMalformedXLSX
	}
	defer reader.Close()
	decoder := xml.NewDecoder(reader)
	result := make(map[string]relationship)
	depth := 0
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			return nil, ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			depth++
			if depth > maximumXMLDepth || len(current.Attr) > 32 {
				return nil, ErrXLSXLimit
			}
			if current.Name.Local != "Relationship" {
				continue
			}
			id, target, typeID, mode := "", "", "", ""
			for _, attribute := range current.Attr {
				switch attribute.Name.Local {
				case "Id":
					id = attribute.Value
				case "Target":
					target = attribute.Value
				case "Type":
					typeID = attribute.Value
				case "TargetMode":
					mode = attribute.Value
				}
			}
			if (mode != "" && mode != "Internal") || len(id) < 1 || len(id) > 128 ||
				len(typeID) < 1 || len(typeID) > 512 {
				return nil, ErrMalformedXLSX
			}
			resolved, err := resolveWorkbookTarget(target)
			if err != nil {
				return nil, err
			}
			if _, duplicate := result[id]; duplicate {
				return nil, ErrMalformedXLSX
			}
			result[id] = relationship{target: resolved, typeID: typeID}
			if len(result) > limits.MaxEntries {
				return nil, ErrXLSXLimit
			}
		case xml.EndElement:
			depth--
			if depth < 0 {
				return nil, ErrMalformedXLSX
			}
		}
	}
}

func resolveWorkbookTarget(target string) (string, error) {
	if target == "" || len(target) > 512 || strings.Contains(target, "\\") || strings.Contains(target, "?") ||
		strings.Contains(target, "#") {
		return "", ErrMalformedXLSX
	}
	var resolved string
	if strings.HasPrefix(target, "/") {
		resolved = strings.TrimPrefix(target, "/")
	} else {
		resolved = path.Join("xl", target)
	}
	if path.Clean(resolved) != resolved || !strings.HasPrefix(resolved, "xl/") {
		return "", ErrMalformedXLSX
	}
	return resolved, nil
}

func parseWorkbook(file *zip.File, limits XLSXLimits) (string, error) {
	if file == nil {
		return "", ErrMalformedXLSX
	}
	reader, err := file.Open()
	if err != nil {
		return "", ErrMalformedXLSX
	}
	defer reader.Close()
	decoder := xml.NewDecoder(reader)
	depth, sheets := 0, 0
	selected := ""
	seenIDs := make(map[string]struct{})
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			if selected == "" || sheets == 0 {
				return "", ErrMalformedXLSX
			}
			return selected, nil
		}
		if err != nil {
			return "", ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			depth++
			if depth > maximumXMLDepth || len(current.Attr) > 32 {
				return "", ErrXLSXLimit
			}
			if current.Name.Local != "sheet" {
				continue
			}
			sheets++
			if sheets > limits.MaxSheets {
				return "", ErrXLSXLimit
			}
			id, state := "", "visible"
			for _, attribute := range current.Attr {
				switch attribute.Name.Local {
				case "id":
					id = attribute.Value
				case "state":
					state = attribute.Value
				}
			}
			if len(id) < 1 || len(id) > 128 {
				return "", ErrMalformedXLSX
			}
			if _, duplicate := seenIDs[id]; duplicate {
				return "", ErrMalformedXLSX
			}
			seenIDs[id] = struct{}{}
			if selected == "" && (state == "visible" || state == "") {
				selected = id
			}
		case xml.EndElement:
			depth--
			if depth < 0 {
				return "", ErrMalformedXLSX
			}
		}
	}
}

func parseSharedStrings(file *zip.File, limits XLSXLimits) ([]string, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, ErrMalformedXLSX
	}
	defer reader.Close()
	decoder := xml.NewDecoder(reader)
	stringsTable := make([]string, 0)
	var total int64
	depth := 0
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return stringsTable, nil
		}
		if err != nil {
			return nil, ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			depth++
			if depth > maximumXMLDepth || len(current.Attr) > 32 {
				return nil, ErrXLSXLimit
			}
			if current.Name.Local != "si" {
				continue
			}
			value, err := readSharedString(decoder, limits.MaxFieldBytes)
			if err != nil {
				return nil, err
			}
			depth--
			if len(stringsTable) >= limits.MaxSharedStrings ||
				int64(len(value)) > limits.MaxSharedStringBytes-total {
				return nil, ErrXLSXLimit
			}
			total += int64(len(value))
			stringsTable = append(stringsTable, value)
		case xml.EndElement:
			depth--
			if depth < 0 {
				return nil, ErrMalformedXLSX
			}
		}
	}
}

func readSharedString(decoder *xml.Decoder, maximum int) (string, error) {
	var result strings.Builder
	depth := 1
	for depth > 0 {
		token, err := decoder.Token()
		if err != nil {
			return "", ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			if current.Name.Local == "f" {
				return "", ErrMalformedXLSX
			}
			if current.Name.Local == "t" {
				value, err := readXMLText(decoder, maximum-result.Len())
				if err != nil {
					return "", err
				}
				result.WriteString(value)
				continue
			}
			depth++
			if depth > maximumXMLDepth {
				return "", ErrXLSXLimit
			}
		case xml.EndElement:
			depth--
		}
	}
	return result.String(), nil
}

func readXMLText(decoder *xml.Decoder, maximum int) (string, error) {
	if maximum < 0 {
		return "", ErrXLSXLimit
	}
	var result strings.Builder
	for {
		token, err := decoder.Token()
		if err != nil {
			return "", ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.CharData:
			if len(current) > maximum-result.Len() {
				return "", ErrXLSXLimit
			}
			result.Write(current)
		case xml.StartElement:
			return "", ErrMalformedXLSX
		case xml.EndElement:
			return result.String(), nil
		}
	}
}

type xlsxRowReader struct {
	decoder        *xml.Decoder
	limits         XLSXLimits
	sharedStrings  []string
	depth          int
	sheetDataDepth int
	sawSheetData   bool
	rowsSeen       int64
	lastRowNumber  int64
	done           bool
}

func (reader *xlsxRowReader) Next(ctx context.Context) (Row, error) {
	if reader == nil || reader.decoder == nil {
		return Row{}, ErrMalformedXLSX
	}
	if reader.done {
		return Row{}, io.EOF
	}
	for {
		select {
		case <-ctx.Done():
			return Row{}, ctx.Err()
		default:
		}
		token, err := reader.decoder.Token()
		if errors.Is(err, io.EOF) {
			reader.done = true
			if !reader.sawSheetData {
				return Row{}, ErrMalformedXLSX
			}
			return Row{}, io.EOF
		}
		if err != nil {
			return Row{}, ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			reader.depth++
			if reader.depth > maximumXMLDepth || len(current.Attr) > 32 {
				return Row{}, ErrXLSXLimit
			}
			if current.Name.Local == "sheetData" {
				if reader.sawSheetData {
					return Row{}, ErrMalformedXLSX
				}
				reader.sawSheetData = true
				reader.sheetDataDepth = reader.depth
				continue
			}
			if current.Name.Local == "row" && reader.sheetDataDepth > 0 &&
				reader.depth == reader.sheetDataDepth+1 {
				row, err := reader.readRow(current)
				reader.depth--
				return row, err
			}
		case xml.EndElement:
			if current.Name.Local == "sheetData" && reader.depth == reader.sheetDataDepth {
				reader.sheetDataDepth = 0
			}
			reader.depth--
			if reader.depth < 0 {
				return Row{}, ErrMalformedXLSX
			}
		}
	}
}

func (reader *xlsxRowReader) readRow(start xml.StartElement) (Row, error) {
	reader.rowsSeen++
	if reader.rowsSeen > reader.limits.MaxRows {
		return Row{}, ErrXLSXLimit
	}
	rowNumber := reader.lastRowNumber + 1
	for _, attribute := range start.Attr {
		if attribute.Name.Local == "r" {
			parsed, err := strconv.ParseInt(attribute.Value, 10, 64)
			if err != nil {
				return Row{}, ErrMalformedXLSX
			}
			rowNumber = parsed
		}
	}
	if rowNumber < 1 || rowNumber > reader.limits.MaxRows || rowNumber <= reader.lastRowNumber {
		return Row{}, ErrMalformedXLSX
	}
	reader.lastRowNumber = rowNumber
	fields := make([]string, 0)
	lastColumn := -1
	rowBytes := 0
	depth := 1
	for depth > 0 {
		token, err := reader.decoder.Token()
		if err != nil {
			return Row{}, ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			if current.Name.Local == "f" {
				return Row{}, ErrMalformedXLSX
			}
			if current.Name.Local == "c" && depth == 1 {
				column, err := cellColumn(current, rowNumber, lastColumn+1)
				if err != nil || column <= lastColumn || column >= reader.limits.MaxColumns {
					return Row{}, ErrMalformedXLSX
				}
				value, err := reader.readCell(current)
				if err != nil {
					return Row{}, err
				}
				if len(value) > reader.limits.MaxFieldBytes ||
					len(value) > reader.limits.MaxRecordBytes-rowBytes {
					return Row{}, ErrXLSXLimit
				}
				for len(fields) <= column {
					fields = append(fields, "")
				}
				fields[column] = value
				rowBytes += len(value)
				lastColumn = column
				continue
			}
			depth++
			if depth > maximumXMLDepth {
				return Row{}, ErrXLSXLimit
			}
		case xml.EndElement:
			depth--
		}
	}
	return Row{Number: rowNumber, Fields: fields}, nil
}

func cellColumn(start xml.StartElement, rowNumber int64, fallback int) (int, error) {
	reference := ""
	for _, attribute := range start.Attr {
		if attribute.Name.Local == "r" {
			reference = attribute.Value
		}
	}
	if reference == "" {
		return fallback, nil
	}
	letterEnd := 0
	for letterEnd < len(reference) && reference[letterEnd] >= 'A' && reference[letterEnd] <= 'Z' {
		letterEnd++
	}
	if letterEnd == 0 || letterEnd == len(reference) {
		return 0, ErrMalformedXLSX
	}
	parsedRow, err := strconv.ParseInt(reference[letterEnd:], 10, 64)
	if err != nil || parsedRow != rowNumber {
		return 0, ErrMalformedXLSX
	}
	column := 0
	for index := 0; index < letterEnd; index++ {
		if column > 16_384/26 {
			return 0, ErrMalformedXLSX
		}
		column = column*26 + int(reference[index]-'A'+1)
	}
	return column - 1, nil
}

func (reader *xlsxRowReader) readCell(start xml.StartElement) (string, error) {
	cellType := "n"
	if len(start.Attr) > 32 {
		return "", ErrXLSXLimit
	}
	for _, attribute := range start.Attr {
		if attribute.Name.Local == "t" {
			cellType = attribute.Value
		}
	}
	if cellType != "n" && cellType != "s" && cellType != "inlineStr" &&
		cellType != "str" && cellType != "b" {
		return "", ErrMalformedXLSX
	}
	value := ""
	valueSeen := false
	depth := 1
	for depth > 0 {
		token, err := reader.decoder.Token()
		if err != nil {
			return "", ErrMalformedXLSX
		}
		switch current := token.(type) {
		case xml.StartElement:
			if current.Name.Local == "f" {
				return "", ErrMalformedXLSX
			}
			if current.Name.Local == "v" || current.Name.Local == "t" {
				part, err := readXMLText(reader.decoder, reader.limits.MaxFieldBytes-len(value))
				if err != nil {
					return "", err
				}
				if current.Name.Local == "v" && valueSeen {
					return "", ErrMalformedXLSX
				}
				value += part
				valueSeen = true
				continue
			}
			depth++
			if depth > maximumXMLDepth {
				return "", ErrXLSXLimit
			}
		case xml.EndElement:
			depth--
		}
	}
	if cellType == "s" {
		index, err := strconv.Atoi(value)
		if err != nil || index < 0 || index >= len(reader.sharedStrings) {
			return "", ErrMalformedXLSX
		}
		return reader.sharedStrings[index], nil
	}
	if cellType == "b" && value != "0" && value != "1" && value != "" {
		return "", ErrMalformedXLSX
	}
	return value, nil
}

var _ WorkbookOpener = (*StreamingWorkbookOpener)(nil)
var _ RowReader = (*xlsxRowReader)(nil)
