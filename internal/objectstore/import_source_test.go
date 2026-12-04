package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type importRepositoryStub struct {
	object   Object
	err      error
	calls    int
	scope    LifecycleScope
	objectID string
}

func (repository *importRepositoryStub) GetUpload(
	_ context.Context,
	scope LifecycleScope,
	objectID string,
) (Object, error) {
	repository.calls++
	repository.scope = scope
	repository.objectID = objectID
	return repository.object, repository.err
}

type importContentSourceStub struct {
	open   func(context.Context, Object) (io.ReadCloser, error)
	calls  int
	object Object
}

func (source *importContentSourceStub) OpenAvailable(
	ctx context.Context,
	object Object,
) (io.ReadCloser, error) {
	source.calls++
	source.object = object
	return source.open(ctx, object)
}

type trackedReadCloser struct {
	reader   io.Reader
	closeErr error
	closed   bool
}

func (reader *trackedReadCloser) Read(target []byte) (int, error) {
	return reader.reader.Read(target)
}

func (reader *trackedReadCloser) Close() error {
	reader.closed = true
	return reader.closeErr
}

func TestVerifiedImportSourceReturnsAnonymousExactSeekableFile(t *testing.T) {
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	payload := []byte("phone,name\n05551234567,Ada\n")
	object := validImportSourceObject(payload, "text/csv")
	repository := &importRepositoryStub{object: object}
	stream := &trackedReadCloser{reader: bytes.NewReader(payload)}
	content := &importContentSourceStub{open: func(context.Context, Object) (io.ReadCloser, error) {
		return stream, nil
	}}
	source, err := NewVerifiedImportSource(repository, content, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	file, err := source.OpenVerified(
		context.Background(), validLifecycleTestScope(), lifecycleObject, "csv",
	)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if repository.calls != 1 || repository.scope != validLifecycleTestScope() ||
		repository.objectID != lifecycleObject || content.calls != 1 ||
		content.object != object || !stream.closed || file.Metadata() != object {
		t.Fatalf("canonical source binding failed: repo=%#v source=%#v", repository, content)
	}
	entries, err := os.ReadDir(temporary)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("verified spool remained name-addressable: %#v", entries)
	}
	concrete, ok := file.(*verifiedImportFile)
	if !ok {
		t.Fatalf("unexpected import file type %T", file)
	}
	info, err := concrete.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("spool mode = %o", info.Mode().Perm())
	}
	actual, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("verified bytes = %q err=%v", actual, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, 5)
	if _, err := io.ReadFull(file, prefix); err != nil || string(prefix) != "phone" {
		t.Fatalf("seekable prefix = %q err=%v", prefix, err)
	}
}

func TestVerifiedImportSourceRejectsMetadataBeforeOpeningContent(t *testing.T) {
	payload := []byte("phone\n05551234567\n")
	base := validImportSourceObject(payload, "text/csv")
	tests := []struct {
		name   string
		format string
		mutate func(*Object)
		want   error
	}{
		{name: "wrong tenant", format: "csv", mutate: func(value *Object) { value.TenantID = lifecycleObject }, want: ErrImportSourceNotReady},
		{name: "wrong id", format: "csv", mutate: func(value *Object) { value.ID = lifecycleTenant }, want: ErrImportSourceNotReady},
		{name: "noncanonical key", format: "csv", mutate: func(value *Object) { value.Key += "/extra" }, want: ErrImportSourceNotReady},
		{name: "wrong category", format: "csv", mutate: func(value *Object) {
			value.Key, _ = BuildKey(lifecycleTenant, "documents", lifecycleObject)
		}, want: ErrImportSourceNotReady},
		{name: "wrong bucket", format: "csv", mutate: func(value *Object) { value.Bucket = "tenant-documents" }, want: ErrImportSourceNotReady},
		{name: "quarantined", format: "csv", mutate: func(value *Object) { value.State = "quarantined" }, want: ErrImportSourceNotReady},
		{name: "pending scan", format: "csv", mutate: func(value *Object) { value.ScanStatus = "pending" }, want: ErrImportSourceNotReady},
		{name: "declared mismatch", format: "csv", mutate: func(value *Object) { value.DeclaredMIME = "text/plain" }, want: ErrImportSourceFormatMismatch},
		{name: "detected mismatch", format: "csv", mutate: func(value *Object) { value.DetectedMIME = "text/plain" }, want: ErrImportSourceFormatMismatch},
		{name: "format mismatch", format: "xlsx", mutate: func(*Object) {}, want: ErrImportSourceFormatMismatch},
		{name: "empty", format: "csv", mutate: func(value *Object) { value.SizeBytes = 0 }, want: ErrImportSourceIntegrity},
		{name: "oversized", format: "csv", mutate: func(value *Object) { value.SizeBytes = 1025 }, want: ErrImportSourceIntegrity},
		{name: "zero hash", format: "csv", mutate: func(value *Object) { value.ContentHash = [32]byte{} }, want: ErrImportSourceIntegrity},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			object := base
			test.mutate(&object)
			repository := &importRepositoryStub{object: object}
			content := &importContentSourceStub{open: func(context.Context, Object) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(payload)), nil
			}}
			source, err := NewVerifiedImportSource(repository, content, 1024)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := source.OpenVerified(
				context.Background(), validLifecycleTestScope(), lifecycleObject, test.format,
			); !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
			if content.calls != 0 {
				t.Fatal("invalid metadata reached content source")
			}
		})
	}
}

func TestVerifiedImportSourceRejectsByteAttacksAndCleansSpool(t *testing.T) {
	payload := []byte("phone\n05551234567\n")
	object := validImportSourceObject(payload, "text/csv")
	tests := []struct {
		name string
		body []byte
	}{
		{name: "same length different hash", body: []byte("phone\n05550000000\n")},
		{name: "shorter", body: payload[:len(payload)-1]},
		{name: "longer", body: append(append([]byte(nil), payload...), 'x')},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			temporary := t.TempDir()
			t.Setenv("TMPDIR", temporary)
			stream := &trackedReadCloser{reader: bytes.NewReader(test.body)}
			source := newImportSourceForTest(t, object, func(context.Context, Object) (io.ReadCloser, error) {
				return stream, nil
			})
			if _, err := source.OpenVerified(
				context.Background(), validLifecycleTestScope(), lifecycleObject, "csv",
			); !errors.Is(err, ErrImportSourceIntegrity) {
				t.Fatalf("attack accepted: %v", err)
			}
			if !stream.closed {
				t.Fatal("attacker stream was not closed")
			}
			assertEmptyDirectory(t, temporary)
		})
	}
}

func TestVerifiedImportSourceCancellationAndSourceFailuresAreSafe(t *testing.T) {
	payload := []byte("phone\n05551234567\n")
	object := validImportSourceObject(payload, "text/csv")
	t.Run("pre-cancelled", func(t *testing.T) {
		repository := &importRepositoryStub{object: object}
		content := &importContentSourceStub{open: func(context.Context, Object) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(payload)), nil
		}}
		source, _ := NewVerifiedImportSource(repository, content, 1024)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := source.OpenVerified(
			ctx, validLifecycleTestScope(), lifecycleObject, "csv",
		); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation = %v", err)
		}
		if repository.calls != 0 || content.calls != 0 {
			t.Fatal("pre-cancelled request reached dependencies")
		}
	})

	t.Run("mid-copy cancellation", func(t *testing.T) {
		temporary := t.TempDir()
		t.Setenv("TMPDIR", temporary)
		ctx, cancel := context.WithCancel(context.Background())
		stream := &trackedReadCloser{reader: &cancelAfterReader{
			reader: bytes.NewReader(payload), cancel: cancel,
		}}
		source := newImportSourceForTest(t, object, func(context.Context, Object) (io.ReadCloser, error) {
			return stream, nil
		})
		if _, err := source.OpenVerified(
			ctx, validLifecycleTestScope(), lifecycleObject, "csv",
		); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation = %v", err)
		}
		if !stream.closed {
			t.Fatal("cancelled stream was not closed")
		}
		assertEmptyDirectory(t, temporary)
	})

	t.Run("read error is redacted", func(t *testing.T) {
		temporary := t.TempDir()
		t.Setenv("TMPDIR", temporary)
		stream := &trackedReadCloser{reader: io.MultiReader(
			strings.NewReader("phone\n"),
			errorReader{err: errors.New("sensitive storage diagnostic")},
		)}
		source := newImportSourceForTest(t, object, func(context.Context, Object) (io.ReadCloser, error) {
			return stream, nil
		})
		_, err := source.OpenVerified(
			context.Background(), validLifecycleTestScope(), lifecycleObject, "csv",
		)
		if !errors.Is(err, ErrImportSourceUnavailable) || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("unsafe source error = %v", err)
		}
		if !stream.closed {
			t.Fatal("failed stream was not closed")
		}
		assertEmptyDirectory(t, temporary)
	})

	t.Run("close error is redacted", func(t *testing.T) {
		temporary := t.TempDir()
		t.Setenv("TMPDIR", temporary)
		stream := &trackedReadCloser{
			reader: bytes.NewReader(payload), closeErr: errors.New("sensitive close diagnostic"),
		}
		source := newImportSourceForTest(t, object, func(context.Context, Object) (io.ReadCloser, error) {
			return stream, nil
		})
		_, err := source.OpenVerified(
			context.Background(), validLifecycleTestScope(), lifecycleObject, "csv",
		)
		if !errors.Is(err, ErrImportSourceUnavailable) || strings.Contains(err.Error(), "sensitive") {
			t.Fatalf("unsafe close error = %v", err)
		}
		assertEmptyDirectory(t, temporary)
	})
}

func TestVerifiedImportSourceRejectsInvalidConstructionAndCalls(t *testing.T) {
	payload := []byte("phone\n05551234567\n")
	object := validImportSourceObject(payload, "text/csv")
	repository := &importRepositoryStub{object: object}
	content := &importContentSourceStub{open: func(context.Context, Object) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}}
	if _, err := NewVerifiedImportSource(nil, content, 1024); !errors.Is(err, ErrInvalidImportSourceRequest) {
		t.Fatalf("nil repository accepted: %v", err)
	}
	if _, err := NewVerifiedImportSource(repository, nil, 1024); !errors.Is(err, ErrInvalidImportSourceRequest) {
		t.Fatalf("nil source accepted: %v", err)
	}
	if _, err := NewVerifiedImportSource(repository, content, 0); !errors.Is(err, ErrInvalidImportSourceRequest) {
		t.Fatalf("zero limit accepted: %v", err)
	}
	source, _ := NewVerifiedImportSource(repository, content, 1024)
	for _, test := range []struct {
		name     string
		ctx      context.Context
		scope    LifecycleScope
		objectID string
		format   string
	}{
		{name: "nil context", scope: validLifecycleTestScope(), objectID: lifecycleObject, format: "csv"},
		{name: "invalid scope", ctx: context.Background(), objectID: lifecycleObject, format: "csv"},
		{name: "invalid id", ctx: context.Background(), scope: validLifecycleTestScope(), objectID: "not-a-uuid", format: "csv"},
		{name: "invalid format", ctx: context.Background(), scope: validLifecycleTestScope(), objectID: lifecycleObject, format: "pdf"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := source.OpenVerified(
				test.ctx, test.scope, test.objectID, test.format,
			); !errors.Is(err, ErrInvalidImportSourceRequest) {
				t.Fatalf("invalid call accepted: %v", err)
			}
		})
	}
}

type cancelAfterReader struct {
	reader io.Reader
	cancel context.CancelFunc
	done   bool
}

func (reader *cancelAfterReader) Read(target []byte) (int, error) {
	if reader.done {
		return reader.reader.Read(target)
	}
	reader.done = true
	if len(target) > 1 {
		target = target[:1]
	}
	count, err := reader.reader.Read(target)
	reader.cancel()
	return count, err
}

type errorReader struct {
	err error
}

func (reader errorReader) Read([]byte) (int, error) {
	return 0, reader.err
}

func validImportSourceObject(payload []byte, mime string) Object {
	key, _ := BuildKey(lifecycleTenant, "imports", lifecycleObject)
	return Object{
		ID: lifecycleObject, TenantID: lifecycleTenant,
		Bucket: "imports-quarantine", Key: key,
		State: "available", ScanStatus: "clean",
		DeclaredMIME: mime, DetectedMIME: mime,
		SizeBytes: int64(len(payload)), ContentHash: sha256.Sum256(payload),
	}
}

func newImportSourceForTest(
	t *testing.T,
	object Object,
	open func(context.Context, Object) (io.ReadCloser, error),
) *VerifiedImportSource {
	t.Helper()
	source, err := NewVerifiedImportSource(
		&importRepositoryStub{object: object},
		&importContentSourceStub{open: open},
		1024,
	)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func assertEmptyDirectory(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("temporary files leaked: %#v", entries)
	}
}
