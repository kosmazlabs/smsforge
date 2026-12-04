package reporting

import (
	"bytes"
	"encoding/binary"
)

// ParquetRenderer writes one bounded, uncompressed row group using Parquet
// data-page v1, PLAIN BYTE_ARRAY values and Thrift Compact metadata. Keeping
// the encoder deliberately small makes the local artifact reproducible while
// still producing a standards-conformant Parquet file rather than a magic-byte
// placeholder. PostgreSQL remains the source of truth for every row.
type ParquetRenderer struct{}

func NewParquetRenderer() *ParquetRenderer { return &ParquetRenderer{} }

type parquetColumn struct {
	name                  string
	offset                int64
	numValues             int64
	totalCompressedSize   int64
	totalUncompressedSize int64
}

func (*ParquetRenderer) RenderParquet(rows []map[string]string) ([]byte, error) {
	if len(rows) > maxSnapshotRows {
		return nil, ErrSnapshotPolicy
	}
	columns, err := exportColumns(rows)
	if err != nil {
		return nil, err
	}
	if len(columns) == 0 {
		columns = []string{"_empty"}
	}

	var file bytes.Buffer
	file.WriteString("PAR1")
	metadataColumns := make([]parquetColumn, 0, len(columns))
	for _, column := range columns {
		if len(rows) == 0 {
			break
		}
		values := make([]string, len(rows))
		for index, row := range rows {
			values[index] = row[column]
		}
		body, encodeErr := parquetPlainStrings(values)
		if encodeErr != nil {
			return nil, encodeErr
		}
		header := parquetPageHeader(len(values), len(body))
		if len(header) == 0 || file.Len()+len(header)+len(body) > 64<<20 {
			return nil, ErrInvalidInput
		}
		offset := int64(file.Len())
		file.Write(header)
		file.Write(body)
		total := int64(len(header) + len(body))
		metadataColumns = append(metadataColumns, parquetColumn{
			name: column, offset: offset, numValues: int64(len(values)),
			totalCompressedSize: total, totalUncompressedSize: total,
		})
	}

	metadata := parquetFileMetadata(columns, metadataColumns, int64(len(rows)))
	if len(metadata) == 0 || len(metadata) > 16<<20 ||
		file.Len()+len(metadata)+8 > 64<<20 {
		return nil, ErrInvalidInput
	}
	file.Write(metadata)
	var footerLength [4]byte
	binary.LittleEndian.PutUint32(footerLength[:], uint32(len(metadata)))
	file.Write(footerLength[:])
	file.WriteString("PAR1")
	return file.Bytes(), nil
}

func parquetPlainStrings(values []string) ([]byte, error) {
	var body bytes.Buffer
	for _, value := range values {
		if len(value) > 1000 || body.Len()+4+len(value) > 64<<20 {
			return nil, ErrSnapshotPolicy
		}
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(value)))
		body.Write(length[:])
		body.WriteString(value)
	}
	return body.Bytes(), nil
}

func parquetPageHeader(valueCount, bodySize int) []byte {
	writer := newCompactWriter()
	writer.i32Field(1, 0) // PageType.DATA_PAGE
	writer.i32Field(2, int32(bodySize))
	writer.i32Field(3, int32(bodySize))
	writer.structField(5, func(header *compactWriter) {
		header.i32Field(1, int32(valueCount))
		header.i32Field(2, 0) // Encoding.PLAIN
		header.i32Field(3, 3) // Encoding.RLE (definition levels)
		header.i32Field(4, 3) // Encoding.RLE (repetition levels)
	})
	writer.stop()
	return writer.bytes()
}

func parquetFileMetadata(
	columns []string,
	chunks []parquetColumn,
	rowCount int64,
) []byte {
	writer := newCompactWriter()
	writer.i32Field(1, 1)
	writer.listStructField(2, len(columns)+1, func(index int, schema *compactWriter) {
		if index == 0 {
			schema.binaryField(4, []byte("schema"))
			schema.i32Field(5, int32(len(columns)))
			return
		}
		schema.i32Field(1, 6) // Type.BYTE_ARRAY
		schema.i32Field(3, 0) // FieldRepetitionType.REQUIRED
		schema.binaryField(4, []byte(columns[index-1]))
		schema.i32Field(6, 0) // ConvertedType.UTF8
	})
	writer.i64Field(3, rowCount)
	rowGroupCount := 0
	if rowCount > 0 {
		rowGroupCount = 1
	}
	writer.listStructField(4, rowGroupCount, func(_ int, group *compactWriter) {
		group.listStructField(1, len(chunks), func(index int, chunk *compactWriter) {
			column := chunks[index]
			chunk.i64Field(2, column.offset)
			chunk.structField(3, func(metadata *compactWriter) {
				metadata.i32Field(1, 6) // Type.BYTE_ARRAY
				metadata.listI32Field(2, []int32{0, 3})
				metadata.listBinaryField(3, [][]byte{[]byte(column.name)})
				metadata.i32Field(4, 0) // CompressionCodec.UNCOMPRESSED
				metadata.i64Field(5, column.numValues)
				metadata.i64Field(6, column.totalUncompressedSize)
				metadata.i64Field(7, column.totalCompressedSize)
				metadata.i64Field(9, column.offset)
			})
		})
		var total int64
		for _, column := range chunks {
			total += column.totalUncompressedSize
		}
		group.i64Field(2, total)
		group.i64Field(3, rowCount)
		group.i64Field(5, chunks[0].offset)
		group.i64Field(6, total)
	})
	writer.binaryField(6, []byte("smsplatform parquet-v1"))
	writer.stop()
	return writer.bytes()
}

const (
	compactStop   = byte(0)
	compactI32    = byte(5)
	compactI64    = byte(6)
	compactBinary = byte(8)
	compactList   = byte(9)
	compactStruct = byte(12)
)

type compactWriter struct {
	buffer bytes.Buffer
	lastID int16
}

func newCompactWriter() *compactWriter { return &compactWriter{} }

func (writer *compactWriter) bytes() []byte {
	return append([]byte(nil), writer.buffer.Bytes()...)
}

func (writer *compactWriter) field(fieldID int16, fieldType byte) {
	delta := fieldID - writer.lastID
	if delta > 0 && delta <= 15 {
		writer.buffer.WriteByte(byte(delta<<4) | fieldType)
	} else {
		writer.buffer.WriteByte(fieldType)
		writer.writeVarint(zigzag(int64(fieldID)))
	}
	writer.lastID = fieldID
}

func (writer *compactWriter) stop() { writer.buffer.WriteByte(compactStop) }

func (writer *compactWriter) i32Field(fieldID int16, value int32) {
	writer.field(fieldID, compactI32)
	writer.writeVarint(zigzag(int64(value)))
}

func (writer *compactWriter) i64Field(fieldID int16, value int64) {
	writer.field(fieldID, compactI64)
	writer.writeVarint(zigzag(value))
}

func (writer *compactWriter) binaryField(fieldID int16, value []byte) {
	writer.field(fieldID, compactBinary)
	writer.writeVarint(uint64(len(value)))
	writer.buffer.Write(value)
}

func (writer *compactWriter) structField(fieldID int16, fill func(*compactWriter)) {
	writer.field(fieldID, compactStruct)
	child := newCompactWriter()
	fill(child)
	child.stop()
	writer.buffer.Write(child.buffer.Bytes())
}

func (writer *compactWriter) listStructField(
	fieldID int16,
	size int,
	fill func(int, *compactWriter),
) {
	writer.field(fieldID, compactList)
	writer.listHeader(size, compactStruct)
	for index := 0; index < size; index++ {
		child := newCompactWriter()
		fill(index, child)
		child.stop()
		writer.buffer.Write(child.buffer.Bytes())
	}
}

func (writer *compactWriter) listI32Field(fieldID int16, values []int32) {
	writer.field(fieldID, compactList)
	writer.listHeader(len(values), compactI32)
	for _, value := range values {
		writer.writeVarint(zigzag(int64(value)))
	}
}

func (writer *compactWriter) listBinaryField(fieldID int16, values [][]byte) {
	writer.field(fieldID, compactList)
	writer.listHeader(len(values), compactBinary)
	for _, value := range values {
		writer.writeVarint(uint64(len(value)))
		writer.buffer.Write(value)
	}
}

func (writer *compactWriter) listHeader(size int, elementType byte) {
	if size < 0 {
		size = 0
	}
	if size <= 14 {
		writer.buffer.WriteByte(byte(size<<4) | elementType)
		return
	}
	writer.buffer.WriteByte(0xf0 | elementType)
	writer.writeVarint(uint64(size))
}

func (writer *compactWriter) writeVarint(value uint64) {
	for value >= 0x80 {
		writer.buffer.WriteByte(byte(value) | 0x80)
		value >>= 7
	}
	writer.buffer.WriteByte(byte(value))
}

func zigzag(value int64) uint64 { return uint64(value<<1) ^ uint64(value>>63) }

var _ ParquetFormatRenderer = (*ParquetRenderer)(nil)
