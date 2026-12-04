package objectstore

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"os"
)

const importCopyBufferBytes = 64 << 10

var (
	ErrInvalidImportSourceRequest = errors.New("objectstore: invalid import source request")
	ErrImportSourceNotReady       = errors.New("objectstore: import source not ready")
	ErrImportSourceFormatMismatch = errors.New("objectstore: import source format mismatch")
	ErrImportSourceIntegrity      = errors.New("objectstore: import source integrity mismatch")
	ErrImportSourceUnavailable    = errors.New("objectstore: import source unavailable")
)

// AvailableContentSource opens only the canonical, malware-clean object
// represented by trusted repository metadata. Implementations must never
// accept a caller URL or derive metadata from an HTTP request body.
type AvailableContentSource interface {
	OpenAvailable(context.Context, Object) (io.ReadCloser, error)
}

// ImportFile is an anonymous, fully verified local copy of one import object.
// Callers may not recover its temporary path through this interface.
type ImportFile interface {
	io.ReadSeeker
	io.Closer
	Metadata() Object
}

// ImportSource resolves tenant-bound metadata and verifies every source byte
// before exposing it to a CSV or XLSX parser.
type ImportSource interface {
	OpenVerified(context.Context, LifecycleScope, string, string) (ImportFile, error)
}

// ImportObjectRepository is deliberately narrower than LifecycleRepository:
// import processing may inspect an existing object but cannot mutate its
// lifecycle state.
type ImportObjectRepository interface {
	GetUpload(context.Context, LifecycleScope, string) (Object, error)
}

type VerifiedImportSource struct {
	repository ImportObjectRepository
	source     AvailableContentSource
	maxBytes   int64
}

// NewVerifiedImportSource constructs the fail-closed import source boundary.
func NewVerifiedImportSource(
	repository ImportObjectRepository,
	source AvailableContentSource,
	maxBytes int64,
) (*VerifiedImportSource, error) {
	if repository == nil || source == nil || maxBytes < 1 || maxBytes > 5<<30 {
		return nil, ErrInvalidImportSourceRequest
	}
	return &VerifiedImportSource{
		repository: repository,
		source:     source,
		maxBytes:   maxBytes,
	}, nil
}

func (source *VerifiedImportSource) OpenVerified(
	ctx context.Context,
	scope LifecycleScope,
	objectID string,
	format string,
) (ImportFile, error) {
	if source == nil || source.repository == nil || source.source == nil ||
		ctx == nil || !validLifecycleScope(scope) || !uuidPattern.MatchString(objectID) {
		return nil, ErrInvalidImportSourceRequest
	}
	expectedMIME, ok := importMIME(format)
	if !ok {
		return nil, ErrInvalidImportSourceRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	object, err := source.repository.GetUpload(ctx, scope, objectID)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrImportSourceUnavailable
	}
	if err := validateImportObject(object, scope, objectID, expectedMIME, source.maxBytes); err != nil {
		return nil, err
	}

	content, err := source.source.OpenAvailable(ctx, object)
	if err != nil || content == nil {
		if content != nil {
			_ = content.Close()
		}
		if contextErr := ctx.Err(); contextErr != nil {
			return nil, contextErr
		}
		return nil, ErrImportSourceUnavailable
	}

	file, err := os.CreateTemp("", "sms-import-source-*")
	if err != nil {
		_ = content.Close()
		return nil, ErrImportSourceUnavailable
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
		return nil, ErrImportSourceUnavailable
	}
	if err := os.Remove(temporaryPath); err != nil {
		_ = content.Close()
		return nil, ErrImportSourceUnavailable
	}
	unlinked = true

	verified, copyErr := copyAndVerifyImport(
		ctx,
		file,
		content,
		object.SizeBytes,
		object.ContentHash,
	)
	closeErr := content.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeErr != nil {
		return nil, ErrImportSourceUnavailable
	}
	if !verified {
		return nil, ErrImportSourceIntegrity
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, ErrImportSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	keepFile = true
	return &verifiedImportFile{File: file, metadata: object}, nil
}

func validateImportObject(
	object Object,
	scope LifecycleScope,
	objectID string,
	expectedMIME string,
	maxBytes int64,
) error {
	key, err := ParseKey(object.Key)
	if err != nil || object.ID != objectID || object.TenantID != scope.TenantID ||
		key.TenantID != scope.TenantID || key.ObjectID != objectID || key.Category != "imports" ||
		object.Bucket != "imports-quarantine" {
		return ErrImportSourceNotReady
	}
	if object.State != "available" || object.ScanStatus != "clean" {
		return ErrImportSourceNotReady
	}
	if object.DeclaredMIME != expectedMIME || object.DetectedMIME != expectedMIME ||
		object.DeclaredMIME != object.DetectedMIME {
		return ErrImportSourceFormatMismatch
	}
	if object.SizeBytes < 1 || object.SizeBytes > maxBytes || zeroContentHash(object.ContentHash) {
		return ErrImportSourceIntegrity
	}
	return nil
}

func importMIME(format string) (string, bool) {
	switch format {
	case "csv":
		return "text/csv", true
	case "xlsx":
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", true
	default:
		return "", false
	}
}

func copyAndVerifyImport(
	ctx context.Context,
	target io.Writer,
	content io.Reader,
	expectedSize int64,
	expectedHash [sha256.Size]byte,
) (bool, error) {
	hasher := sha256.New()
	reader := &io.LimitedReader{
		R: &contextImportReader{ctx: ctx, reader: content},
		N: expectedSize + 1,
	}
	written, err := io.CopyBuffer(
		io.MultiWriter(target, hasher),
		reader,
		make([]byte, importCopyBufferBytes),
	)
	if err != nil {
		if contextErr := ctx.Err(); contextErr != nil {
			return false, contextErr
		}
		return false, ErrImportSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if written != expectedSize || subtle.ConstantTimeCompare(
		hasher.Sum(nil), expectedHash[:],
	) != 1 {
		return false, nil
	}
	return true, nil
}

type contextImportReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader *contextImportReader) Read(target []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(target)
}

type verifiedImportFile struct {
	*os.File
	metadata Object
}

func (file *verifiedImportFile) Metadata() Object {
	return file.metadata
}

var _ ImportSource = (*VerifiedImportSource)(nil)
