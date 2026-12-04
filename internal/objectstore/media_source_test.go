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

type mediaRepositoryStub struct {
	object   Object
	err      error
	calls    int
	scope    LifecycleScope
	objectID string
}

func (repository *mediaRepositoryStub) GetUpload(
	_ context.Context,
	scope LifecycleScope,
	objectID string,
) (Object, error) {
	repository.calls++
	repository.scope = scope
	repository.objectID = objectID
	return repository.object, repository.err
}

type mediaContentSourceStub struct {
	open   func(context.Context, Object, MediaSourcePolicy) (io.ReadCloser, error)
	calls  int
	object Object
	policy MediaSourcePolicy
}

func (source *mediaContentSourceStub) OpenAvailableMedia(
	ctx context.Context,
	object Object,
	policy MediaSourcePolicy,
) (io.ReadCloser, error) {
	source.calls++
	source.object = object
	source.policy = policy
	return source.open(ctx, object, policy)
}

type mediaTrackedReadCloser struct {
	reader   io.Reader
	closeErr error
	closed   bool
}

func (reader *mediaTrackedReadCloser) Read(target []byte) (int, error) {
	return reader.reader.Read(target)
}

func (reader *mediaTrackedReadCloser) Close() error {
	reader.closed = true
	return reader.closeErr
}

func TestMediaSourcePolicyIsClosedAndBounded(t *testing.T) {
	digest := sha256.Sum256([]byte("immutable-media"))
	tests := []struct {
		kind    MediaSourceKind
		mime    string
		maximum int64
	}{
		{MediaSourceAudio, "audio/wav", MaximumAudioMediaSourceBytes},
		{MediaSourceAudio, "audio/mpeg", MaximumAudioMediaSourceBytes},
		{MediaSourceAudio, "audio/mp4", MaximumAudioMediaSourceBytes},
		{MediaSourceAudio, "audio/ogg", MaximumAudioMediaSourceBytes},
		{MediaSourceVideo, "video/mp4", MaximumVideoMediaSourceBytes},
		{MediaSourceVideo, "video/webm", MaximumVideoMediaSourceBytes},
		{MediaSourceAudioVideo, "video/mp4", MaximumVideoMediaSourceBytes},
	}
	for _, test := range tests {
		policy, err := NewMediaSourcePolicy(test.kind, test.mime, 4096, digest)
		if err != nil {
			t.Fatalf("valid %s/%s policy rejected: %v", test.kind, test.mime, err)
		}
		if policy.Kind() != test.kind || policy.ExactMIME() != test.mime ||
			policy.ExpectedSizeBytes() != 4096 || policy.ExpectedSHA256() != digest ||
			policy.MaximumSizeBytes() != test.maximum {
			t.Fatalf("policy binding changed: %#v", policy)
		}
	}

	invalid := []struct {
		name string
		kind MediaSourceKind
		mime string
		size int64
		hash [sha256.Size]byte
	}{
		{"unknown kind", MediaSourceKind("data"), "audio/wav", 1, digest},
		{"audio with video mime", MediaSourceAudio, "video/mp4", 1, digest},
		{"video with audio mime", MediaSourceVideo, "audio/wav", 1, digest},
		{"audio video webm unreviewed", MediaSourceAudioVideo, "video/webm", 1, digest},
		{"parameterized mime", MediaSourceAudio, "audio/wav; charset=binary", 1, digest},
		{"noncanonical mime", MediaSourceAudio, "Audio/Wav", 1, digest},
		{"zero size", MediaSourceAudio, "audio/wav", 0, digest},
		{"audio oversize", MediaSourceAudio, "audio/wav", MaximumAudioMediaSourceBytes + 1, digest},
		{"video oversize", MediaSourceVideo, "video/mp4", MaximumVideoMediaSourceBytes + 1, digest},
		{"zero digest", MediaSourceAudio, "audio/wav", 1, [sha256.Size]byte{}},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewMediaSourcePolicy(
				test.kind, test.mime, test.size, test.hash,
			); !errors.Is(err, ErrInvalidMediaSourceRequest) {
				t.Fatalf("invalid policy accepted: %v", err)
			}
		})
	}
}

func TestVerifiedMediaSourceReturnsAnonymousExactSeekableFile(t *testing.T) {
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	payload := validWAVPayload()
	object, policy := validMediaSourceObjectAndPolicy(t, payload, MediaSourceAudio, "audio/wav")
	repository := &mediaRepositoryStub{object: object}
	var streams []*mediaTrackedReadCloser
	content := &mediaContentSourceStub{open: func(
		context.Context, Object, MediaSourcePolicy,
	) (io.ReadCloser, error) {
		stream := &mediaTrackedReadCloser{reader: bytes.NewReader(payload)}
		streams = append(streams, stream)
		return stream, nil
	}}
	source, err := NewVerifiedMediaSource(repository, content)
	if err != nil {
		t.Fatal(err)
	}

	file, err := source.OpenVerified(
		context.Background(), validLifecycleTestScope(), lifecycleObject, policy,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if repository.calls != 1 || repository.scope != validLifecycleTestScope() ||
		repository.objectID != lifecycleObject || content.calls != 1 ||
		content.object != object || content.policy != policy || len(streams) != 1 ||
		!streams[0].closed || file.Metadata() != object || file.Policy() != policy {
		t.Fatalf("canonical source binding failed: repo=%#v source=%#v", repository, content)
	}
	assertEmptyDirectory(t, temporary)
	concrete, ok := file.(*verifiedMediaFile)
	if !ok {
		t.Fatalf("unexpected verified media type %T", file)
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
		t.Fatalf("verified bytes = %x err=%v", actual, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, 4)
	if _, err := io.ReadFull(file, prefix); err != nil || string(prefix) != "RIFF" {
		t.Fatalf("seekable prefix = %q err=%v", prefix, err)
	}
}

func TestVerifiedMediaObjectSourceAcceptsOnlyCanonicalPreparedSnapshot(t *testing.T) {
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	payload := validMP4Payload()
	object, policy := validMediaSourceObjectAndPolicy(
		t, payload, MediaSourceAudioVideo, "video/mp4",
	)
	stream := &mediaTrackedReadCloser{reader: bytes.NewReader(payload)}
	content := &mediaContentSourceStub{open: func(
		context.Context, Object, MediaSourcePolicy,
	) (io.ReadCloser, error) {
		return stream, nil
	}}
	source, err := NewVerifiedMediaObjectSource(content)
	if err != nil {
		t.Fatal(err)
	}
	file, err := source.OpenVerifiedObject(context.Background(), object, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if content.calls != 1 || content.object != object || content.policy != policy ||
		!stream.closed || file.Metadata() != object || file.Policy() != policy {
		t.Fatalf("prepared snapshot binding failed: %#v", content)
	}
	assertEmptyDirectory(t, temporary)
	actual, readErr := io.ReadAll(file)
	if readErr != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("prepared snapshot bytes = %x err=%v", actual, readErr)
	}
}

func TestVerifiedMediaSourceRejectsMetadataAndTraversalBeforeTransport(t *testing.T) {
	payload := validWAVPayload()
	base, policy := validMediaSourceObjectAndPolicy(t, payload, MediaSourceAudio, "audio/wav")
	otherDigest := sha256.Sum256([]byte("other-media"))
	tests := []struct {
		name   string
		mutate func(*Object)
		want   error
	}{
		{"path traversal", func(value *Object) { value.Key += "/../" + lifecycleObject }, ErrMediaSourceNotReady},
		{"backslash traversal", func(value *Object) { value.Key += `\\..\\` }, ErrMediaSourceNotReady},
		{"wrong tenant", func(value *Object) { value.TenantID = lifecycleObject }, ErrMediaSourceNotReady},
		{"wrong object id", func(value *Object) { value.ID = lifecycleTenant }, ErrMediaSourceNotReady},
		{"wrong category", func(value *Object) {
			value.Key, _ = BuildKey(lifecycleTenant, "documents", lifecycleObject)
		}, ErrMediaSourceNotReady},
		{"wrong bucket", func(value *Object) { value.Bucket = "tenant-documents" }, ErrMediaSourceNotReady},
		{"quarantined", func(value *Object) { value.State = "quarantined" }, ErrMediaSourceNotReady},
		{"pending scan", func(value *Object) { value.ScanStatus = "pending" }, ErrMediaSourceNotReady},
		{"declared mime mismatch", func(value *Object) { value.DeclaredMIME = "audio/mpeg" }, ErrMediaSourceMIMEMismatch},
		{"detected mime mismatch", func(value *Object) { value.DetectedMIME = "audio/mpeg" }, ErrMediaSourceMIMEMismatch},
		{"size mismatch", func(value *Object) { value.SizeBytes++ }, ErrMediaSourceIntegrity},
		{"hash mismatch", func(value *Object) { value.ContentHash = otherDigest }, ErrMediaSourceIntegrity},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			object := base
			test.mutate(&object)
			content := &mediaContentSourceStub{open: func(
				context.Context, Object, MediaSourcePolicy,
			) (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(payload)), nil
			}}
			source, err := NewVerifiedMediaObjectSource(content)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := source.OpenVerifiedObject(
				context.Background(), object, policy,
			); !errors.Is(err, test.want) {
				t.Fatalf("attack error = %v, want %v", err, test.want)
			}
			if content.calls != 0 {
				t.Fatal("invalid metadata reached object transport")
			}
		})
	}
}

func TestVerifiedMediaSourceRejectsByteAttacksAndCleansSpool(t *testing.T) {
	payload := validWAVPayload()
	object, policy := validMediaSourceObjectAndPolicy(t, payload, MediaSourceAudio, "audio/wav")
	sameLengthWrongHash := append([]byte(nil), payload...)
	sameLengthWrongHash[len(sameLengthWrongHash)-1] ^= 0xff
	tests := []struct {
		name   string
		body   []byte
		object Object
		policy MediaSourcePolicy
		want   error
	}{
		{"short", payload[:len(payload)-1], object, policy, ErrMediaSourceIntegrity},
		{"long", append(append([]byte(nil), payload...), 0), object, policy, ErrMediaSourceIntegrity},
		{"hash", sameLengthWrongHash, object, policy, ErrMediaSourceIntegrity},
	}
	wrongMIME := []byte("%PDF-1.7 synthetic media confusion payload")
	wrongObject, wrongPolicy := validMediaSourceObjectAndPolicy(
		t, wrongMIME, MediaSourceAudio, "audio/wav",
	)
	tests = append(tests, struct {
		name   string
		body   []byte
		object Object
		policy MediaSourcePolicy
		want   error
	}{"mime magic", wrongMIME, wrongObject, wrongPolicy, ErrMediaSourceMIMEMismatch})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			temporary := t.TempDir()
			t.Setenv("TMPDIR", temporary)
			stream := &mediaTrackedReadCloser{reader: bytes.NewReader(test.body)}
			content := &mediaContentSourceStub{open: func(
				context.Context, Object, MediaSourcePolicy,
			) (io.ReadCloser, error) {
				return stream, nil
			}}
			source, _ := NewVerifiedMediaObjectSource(content)
			if _, err := source.OpenVerifiedObject(
				context.Background(), test.object, test.policy,
			); !errors.Is(err, test.want) {
				t.Fatalf("byte attack accepted: %v", err)
			}
			if !stream.closed {
				t.Fatal("attacker stream was not closed")
			}
			assertEmptyDirectory(t, temporary)
		})
	}
}

func TestVerifiedMediaSourceFailuresAreRedactedAndClean(t *testing.T) {
	payload := validWAVPayload()
	object, policy := validMediaSourceObjectAndPolicy(t, payload, MediaSourceAudio, "audio/wav")
	tests := []struct {
		name   string
		stream *mediaTrackedReadCloser
	}{
		{"read", &mediaTrackedReadCloser{reader: errorReader{err: errors.New("sensitive storage path")}}},
		{"close", &mediaTrackedReadCloser{reader: bytes.NewReader(payload), closeErr: errors.New("sensitive close detail")}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			temporary := t.TempDir()
			t.Setenv("TMPDIR", temporary)
			content := &mediaContentSourceStub{open: func(
				context.Context, Object, MediaSourcePolicy,
			) (io.ReadCloser, error) {
				return test.stream, nil
			}}
			source, _ := NewVerifiedMediaObjectSource(content)
			_, err := source.OpenVerifiedObject(context.Background(), object, policy)
			if !errors.Is(err, ErrMediaSourceUnavailable) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("unsafe media source error = %v", err)
			}
			if !test.stream.closed {
				t.Fatal("failed stream was not closed")
			}
			assertEmptyDirectory(t, temporary)
		})
	}
}

func TestVerifiedMediaSourceRejectsInvalidConstructionAndCalls(t *testing.T) {
	payload := validWAVPayload()
	object, policy := validMediaSourceObjectAndPolicy(t, payload, MediaSourceAudio, "audio/wav")
	repository := &mediaRepositoryStub{object: object}
	content := &mediaContentSourceStub{open: func(
		context.Context, Object, MediaSourcePolicy,
	) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}}
	if _, err := NewVerifiedMediaSource(nil, content); !errors.Is(err, ErrInvalidMediaSourceRequest) {
		t.Fatalf("nil repository accepted: %v", err)
	}
	if _, err := NewVerifiedMediaSource(repository, nil); !errors.Is(err, ErrInvalidMediaSourceRequest) {
		t.Fatalf("nil content source accepted: %v", err)
	}
	if _, err := NewVerifiedMediaObjectSource(nil); !errors.Is(err, ErrInvalidMediaSourceRequest) {
		t.Fatalf("nil snapshot content source accepted: %v", err)
	}
	source, _ := NewVerifiedMediaSource(repository, content)
	if _, err := source.OpenVerified(
		nil, validLifecycleTestScope(), lifecycleObject, policy,
	); !errors.Is(err, ErrInvalidMediaSourceRequest) {
		t.Fatalf("nil context accepted: %v", err)
	}
	if _, err := source.OpenVerified(
		context.Background(), LifecycleScope{}, lifecycleObject, policy,
	); !errors.Is(err, ErrInvalidMediaSourceRequest) {
		t.Fatalf("invalid scope accepted: %v", err)
	}
	if _, err := source.OpenVerified(
		context.Background(), validLifecycleTestScope(), "../object", policy,
	); !errors.Is(err, ErrInvalidMediaSourceRequest) {
		t.Fatalf("invalid object id accepted: %v", err)
	}
	if content.calls != 0 || repository.calls != 0 {
		t.Fatal("invalid calls reached dependencies")
	}
}

func validMediaSourceObjectAndPolicy(
	t *testing.T,
	payload []byte,
	kind MediaSourceKind,
	exactMIME string,
) (Object, MediaSourcePolicy) {
	t.Helper()
	digest := sha256.Sum256(payload)
	policy, err := NewMediaSourcePolicy(kind, exactMIME, int64(len(payload)), digest)
	if err != nil {
		t.Fatal(err)
	}
	key, err := BuildKey(lifecycleTenant, MediaAssetCategory, lifecycleObject)
	if err != nil {
		t.Fatal(err)
	}
	return Object{
		ID: lifecycleObject, TenantID: lifecycleTenant,
		Bucket: MediaAssetsBucket, Key: key,
		State: "available", ScanStatus: "clean",
		DeclaredMIME: exactMIME, DetectedMIME: exactMIME,
		SizeBytes: int64(len(payload)), ContentHash: digest,
	}, policy
}

func validWAVPayload() []byte {
	return append([]byte("RIFF\x24\x00\x00\x00WAVEfmt "), make([]byte, 28)...)
}

func validMP4Payload() []byte {
	return []byte("\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom")
}

func TestVerifiedMediaSourceSpoolIsClosedOnSuccessfulCallerClose(t *testing.T) {
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)
	payload := validWAVPayload()
	object, policy := validMediaSourceObjectAndPolicy(t, payload, MediaSourceAudio, "audio/wav")
	content := &mediaContentSourceStub{open: func(
		context.Context, Object, MediaSourcePolicy,
	) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}}
	source, _ := NewVerifiedMediaObjectSource(content)
	file, err := source.OpenVerifiedObject(context.Background(), object, policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if concrete, ok := file.(*verifiedMediaFile); !ok {
		t.Fatalf("unexpected file type %T", file)
	} else if _, err := concrete.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed spool remained usable: %v", err)
	}
	assertEmptyDirectory(t, temporary)
}
