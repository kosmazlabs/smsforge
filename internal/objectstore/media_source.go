package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"os"
)

const (
	mediaCopyBufferBytes = 64 << 10
	mediaSampleBytes     = 512

	// MaximumAudioMediaSourceBytes and MaximumVideoMediaSourceBytes mirror the
	// immutable media-asset profile. A trusted policy may name an exact object
	// below these ceilings; callers cannot use the media source as an unbounded
	// object-store reader.
	MaximumAudioMediaSourceBytes = int64(100 * 1024 * 1024)
	MaximumVideoMediaSourceBytes = int64(1024 * 1024 * 1024)
)

var (
	ErrInvalidMediaSourceRequest = errors.New("objectstore: invalid media source request")
	ErrMediaSourceNotReady       = errors.New("objectstore: media source not ready")
	ErrMediaSourceMIMEMismatch   = errors.New("objectstore: media source mime mismatch")
	ErrMediaSourceIntegrity      = errors.New("objectstore: media source integrity mismatch")
	ErrMediaSourceUnavailable    = errors.New("objectstore: media source unavailable")
)

// MediaSourceKind is the closed playback asset profile. It is intentionally
// independent of an HTTP parameter or an object key.
type MediaSourceKind string

const (
	MediaSourceAudio      MediaSourceKind = "audio"
	MediaSourceVideo      MediaSourceKind = "video"
	MediaSourceAudioVideo MediaSourceKind = "audio_video"
)

// MediaSourcePolicy is an immutable, asset-resolver-owned expectation. Its
// fields are private so a transport caller cannot construct a partially bound
// policy or change the exact content identity after validation.
type MediaSourcePolicy struct {
	kind           MediaSourceKind
	exactMIME      string
	expectedSize   int64
	expectedSHA256 [sha256.Size]byte
}

// NewMediaSourcePolicy binds one clean media asset to the closed MIME and size
// profile for its kind. audio_video is deliberately limited to the reviewed
// combined MP4 container profile.
func NewMediaSourcePolicy(
	kind MediaSourceKind,
	exactMIME string,
	expectedSize int64,
	expectedSHA256 [sha256.Size]byte,
) (MediaSourcePolicy, error) {
	policy := MediaSourcePolicy{
		kind: kind, exactMIME: exactMIME,
		expectedSize: expectedSize, expectedSHA256: expectedSHA256,
	}
	if !policy.valid() {
		return MediaSourcePolicy{}, ErrInvalidMediaSourceRequest
	}
	return policy, nil
}

func (policy MediaSourcePolicy) Kind() MediaSourceKind { return policy.kind }

func (policy MediaSourcePolicy) ExactMIME() string { return policy.exactMIME }

func (policy MediaSourcePolicy) ExpectedSizeBytes() int64 { return policy.expectedSize }

func (policy MediaSourcePolicy) ExpectedSHA256() [sha256.Size]byte {
	return policy.expectedSHA256
}

func (policy MediaSourcePolicy) MaximumSizeBytes() int64 {
	return maximumMediaSourceBytes(policy.kind)
}

func (policy MediaSourcePolicy) valid() bool {
	maximum := maximumMediaSourceBytes(policy.kind)
	return maximum > 0 && policy.expectedSize >= 1 && policy.expectedSize <= maximum &&
		!zeroContentHash(policy.expectedSHA256) && validMediaSourceKindMIME(policy.kind, policy.exactMIME)
}

func validMediaSourceKindMIME(kind MediaSourceKind, exactMIME string) bool {
	normalized, ok := NormalizeMediaAssetMIME(exactMIME)
	if !ok || normalized != exactMIME {
		return false
	}
	switch kind {
	case MediaSourceAudio:
		return exactMIME == "audio/wav" || exactMIME == "audio/mpeg" ||
			exactMIME == "audio/mp4" || exactMIME == "audio/ogg"
	case MediaSourceVideo:
		return exactMIME == "video/mp4" || exactMIME == "video/webm"
	case MediaSourceAudioVideo:
		return exactMIME == "video/mp4"
	default:
		return false
	}
}

func maximumMediaSourceBytes(kind MediaSourceKind) int64 {
	if kind == MediaSourceAudio {
		return MaximumAudioMediaSourceBytes
	}
	if kind == MediaSourceVideo || kind == MediaSourceAudioVideo {
		return MaximumVideoMediaSourceBytes
	}
	return 0
}

// ValidateAvailableMediaObject proves that trusted object metadata is the
// canonical media-assets row named by policy. It performs no network access.
func ValidateAvailableMediaObject(object Object, policy MediaSourcePolicy) error {
	if !policy.valid() {
		return ErrInvalidMediaSourceRequest
	}
	key, err := ParseKey(object.Key)
	if err != nil || key.TenantID != object.TenantID || key.ObjectID != object.ID ||
		key.Category != MediaAssetCategory || object.Bucket != MediaAssetsBucket ||
		object.State != "available" || object.ScanStatus != "clean" {
		return ErrMediaSourceNotReady
	}
	if object.DeclaredMIME != policy.exactMIME || object.DetectedMIME != policy.exactMIME ||
		object.DeclaredMIME != object.DetectedMIME ||
		!ValidMediaObjectMetadata(object.Bucket, key.Category, object.DeclaredMIME, object.DetectedMIME) {
		return ErrMediaSourceMIMEMismatch
	}
	if object.SizeBytes != policy.expectedSize || object.SizeBytes < 1 ||
		object.SizeBytes > policy.MaximumSizeBytes() ||
		subtle.ConstantTimeCompare(object.ContentHash[:], policy.expectedSHA256[:]) != 1 {
		return ErrMediaSourceIntegrity
	}
	return nil
}

// AvailableMediaContentSource is the policy-typed transport boundary. It may
// expose unverified bytes only to VerifiedMediaSource; application parsers and
// playback adapters consume VerifiedMediaFile instead.
type AvailableMediaContentSource interface {
	OpenAvailableMedia(context.Context, Object, MediaSourcePolicy) (io.ReadCloser, error)
}

// MediaObjectRepository permits lookup of an existing lifecycle object but no
// upload, quarantine, scan, or promotion mutation.
type MediaObjectRepository interface {
	GetUpload(context.Context, LifecycleScope, string) (Object, error)
}

// VerifiedMediaFile is an anonymous, fully verified 0600 spool. No temporary
// path or storage URL is exposed through this interface.
type VerifiedMediaFile interface {
	io.ReadSeeker
	io.Closer
	Metadata() Object
	Policy() MediaSourcePolicy
}

// MediaSource resolves a tenant-bound clean object and withholds every byte
// until exact MIME/container, byte length, and SHA-256 validation completes.
type MediaSource interface {
	OpenVerified(context.Context, LifecycleScope, string, MediaSourcePolicy) (VerifiedMediaFile, error)
}

type VerifiedMediaSource struct {
	repository MediaObjectRepository
	source     AvailableMediaContentSource
}

// VerifiedMediaObjectSource accepts only an immutable object snapshot returned
// by the protected prepare transaction. It exists so the object gateway does
// not need direct SELECT authority on objectstore tables.
type VerifiedMediaObjectSource struct {
	source AvailableMediaContentSource
}

func NewVerifiedMediaSource(
	repository MediaObjectRepository,
	source AvailableMediaContentSource,
) (*VerifiedMediaSource, error) {
	if repository == nil || source == nil {
		return nil, ErrInvalidMediaSourceRequest
	}
	return &VerifiedMediaSource{repository: repository, source: source}, nil
}

func NewVerifiedMediaObjectSource(
	source AvailableMediaContentSource,
) (*VerifiedMediaObjectSource, error) {
	if source == nil {
		return nil, ErrInvalidMediaSourceRequest
	}
	return &VerifiedMediaObjectSource{source: source}, nil
}

func (source *VerifiedMediaSource) OpenVerified(
	ctx context.Context,
	scope LifecycleScope,
	objectID string,
	policy MediaSourcePolicy,
) (VerifiedMediaFile, error) {
	if source == nil || source.repository == nil || source.source == nil || ctx == nil ||
		!validLifecycleScope(scope) || !uuidPattern.MatchString(objectID) || !policy.valid() {
		return nil, ErrInvalidMediaSourceRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	object, err := source.repository.GetUpload(ctx, scope, objectID)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrMediaSourceUnavailable
	}
	if object.ID != objectID || object.TenantID != scope.TenantID {
		return nil, ErrMediaSourceNotReady
	}
	if err := ValidateAvailableMediaObject(object, policy); err != nil {
		return nil, err
	}
	return openVerifiedMediaObject(ctx, source.source, object, policy)
}

// OpenVerifiedObject verifies a trusted prepare-RPC snapshot. The method has
// no URL, filesystem path, bucket, key, or credential parameter; those values
// remain derived from the canonical snapshot and policy.
func (source *VerifiedMediaObjectSource) OpenVerifiedObject(
	ctx context.Context,
	object Object,
	policy MediaSourcePolicy,
) (VerifiedMediaFile, error) {
	if source == nil || source.source == nil || ctx == nil || !policy.valid() {
		return nil, ErrInvalidMediaSourceRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateAvailableMediaObject(object, policy); err != nil {
		return nil, err
	}
	return openVerifiedMediaObject(ctx, source.source, object, policy)
}

func openVerifiedMediaObject(
	ctx context.Context,
	source AvailableMediaContentSource,
	object Object,
	policy MediaSourcePolicy,
) (VerifiedMediaFile, error) {
	content, err := source.OpenAvailableMedia(ctx, object, policy)
	if err != nil || content == nil {
		if content != nil {
			_ = content.Close()
		}
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrMediaSourceUnavailable
	}

	file, err := os.CreateTemp("", "sms-media-source-*")
	if err != nil {
		_ = content.Close()
		return nil, ErrMediaSourceUnavailable
	}
	temporaryPath := file.Name()
	unlinked := false
	keepFile := false
	defer func() {
		if !keepFile {
			_ = file.Close()
		}
		if !unlinked {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		_ = content.Close()
		return nil, ErrMediaSourceUnavailable
	}
	if err := os.Remove(temporaryPath); err != nil {
		_ = content.Close()
		return nil, ErrMediaSourceUnavailable
	}
	unlinked = true

	copyErr := copyAndVerifyMedia(ctx, file, content, policy)
	closeErr := content.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeErr != nil {
		return nil, ErrMediaSourceUnavailable
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, ErrMediaSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	keepFile = true
	return &verifiedMediaFile{File: file, metadata: object, policy: policy}, nil
}

func copyAndVerifyMedia(
	ctx context.Context,
	target io.Writer,
	content io.Reader,
	policy MediaSourcePolicy,
) error {
	hasher := sha256.New()
	sample := &mediaSampleWriter{maximum: mediaSampleBytes}
	reader := &io.LimitedReader{
		R: &contextMediaReader{ctx: ctx, reader: content},
		N: policy.expectedSize + 1,
	}
	written, err := io.CopyBuffer(
		io.MultiWriter(target, hasher, sample),
		reader,
		make([]byte, mediaCopyBufferBytes),
	)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return contextErr
		}
		return ErrMediaSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if written != policy.expectedSize || subtle.ConstantTimeCompare(
		hasher.Sum(nil), policy.expectedSHA256[:],
	) != 1 {
		return ErrMediaSourceIntegrity
	}
	if !mediaSampleMatchesMIME(sample.bytes, policy.exactMIME) {
		return ErrMediaSourceMIMEMismatch
	}
	return nil
}

type contextMediaReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader *contextMediaReader) Read(target []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(target)
}

type mediaSampleWriter struct {
	bytes   []byte
	maximum int
}

func (writer *mediaSampleWriter) Write(value []byte) (int, error) {
	if remaining := writer.maximum - len(writer.bytes); remaining > 0 {
		if remaining > len(value) {
			remaining = len(value)
		}
		writer.bytes = append(writer.bytes, value[:remaining]...)
	}
	return len(value), nil
}

func mediaSampleMatchesMIME(sample []byte, exactMIME string) bool {
	switch exactMIME {
	case "audio/wav":
		return len(sample) >= 12 && bytes.Equal(sample[:4], []byte("RIFF")) &&
			bytes.Equal(sample[8:12], []byte("WAVE"))
	case "audio/mpeg":
		return validMPEGSample(sample)
	case "audio/mp4", "video/mp4":
		return len(sample) >= 12 && bytes.Equal(sample[4:8], []byte("ftyp"))
	case "audio/ogg":
		return len(sample) >= 4 && bytes.Equal(sample[:4], []byte("OggS")) &&
			(bytes.Contains(sample, []byte("OpusHead")) ||
				bytes.Contains(sample, append([]byte{1}, []byte("vorbis")...)))
	case "video/webm":
		return len(sample) >= 4 && bytes.Equal(sample[:4], []byte{0x1a, 0x45, 0xdf, 0xa3}) &&
			bytes.Contains(bytes.ToLower(sample), []byte{0x42, 0x82, 0x84, 'w', 'e', 'b', 'm'})
	default:
		return false
	}
}

func validMPEGSample(sample []byte) bool {
	if len(sample) >= 10 && bytes.Equal(sample[:3], []byte("ID3")) &&
		sample[3] != 0xff && sample[4] != 0xff &&
		sample[6]&0x80 == 0 && sample[7]&0x80 == 0 &&
		sample[8]&0x80 == 0 && sample[9]&0x80 == 0 {
		return true
	}
	if len(sample) < 4 || sample[0] != 0xff || sample[1]&0xe0 != 0xe0 {
		return false
	}
	version := (sample[1] >> 3) & 0x03
	layer := (sample[1] >> 1) & 0x03
	bitrate := sample[2] >> 4
	sampleRate := (sample[2] >> 2) & 0x03
	return version != 0x01 && layer != 0 && bitrate != 0 && bitrate != 0x0f && sampleRate != 0x03
}

type verifiedMediaFile struct {
	*os.File
	metadata Object
	policy   MediaSourcePolicy
}

func (file *verifiedMediaFile) Metadata() Object { return file.metadata }

func (file *verifiedMediaFile) Policy() MediaSourcePolicy { return file.policy }

var _ MediaSource = (*VerifiedMediaSource)(nil)
