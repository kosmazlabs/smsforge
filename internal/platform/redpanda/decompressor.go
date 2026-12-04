package redpanda

import (
	"errors"

	"github.com/twmb/franz-go/pkg/kgo"
)

// ErrCompressedBatch is a closed transport-policy error. Every platform
// producer is configured with kgo.NoCompression and production topics must
// preserve the producer codec. Rejecting every compressed codec before codec
// expansion prevents a broker, stolen producer credential, or corrupt batch
// from turning a small wire response into an attacker-controlled heap
// allocation.
var ErrCompressedBatch = errors.New("compressed Redpanda batch rejected")

// uncompressedOnlyDecompressor deliberately implements every compressed codec
// path as a zero-allocation rejection. Franz-go does not invoke a custom
// decompressor for CodecNone; the passthrough branch below only satisfies the
// interface contract for direct callers. The vendored parser's allocation-free
// structural preflight protects that uncompressed path. Supporting a codec
// later requires a separately reviewed, allocation-before-check bounded decoder
// and a matching topic/producer contract; falling back to franz-go's permissive
// decoder is not allowed.
type uncompressedOnlyDecompressor struct{}

func (uncompressedOnlyDecompressor) Decompress(
	source []byte,
	codec kgo.CompressionCodecType,
) ([]byte, error) {
	if codec == kgo.CodecNone {
		return source, nil
	}
	return nil, ErrCompressedBatch
}

var _ kgo.Decompressor = uncompressedOnlyDecompressor{}
