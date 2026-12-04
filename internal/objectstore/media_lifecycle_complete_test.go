package objectstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestMediaLifecycleCompletesOnlyExactInspectedObject(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("media"))
	key, _ := BuildKey(lifecycleTenant, MediaAssetCategory, lifecycleObject)
	repository := &lifecycleRepositoryFake{object: Object{
		ID: lifecycleObject, TenantID: lifecycleTenant, Bucket: MediaAssetsBucket, Key: key,
		State: "upload_pending", ScanStatus: "pending", DeclaredMIME: "audio/mpeg",
		SizeBytes: 5, ContentHash: digest,
	}}
	inspector := &inspectorFake{inspection: UploadInspection{
		SizeBytes: 5, ContentHash: digest, DetectedMIME: "audio/mpeg",
	}}
	lifecycle, err := NewLifecycle(repository, inspector, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := lifecycle.Complete(
		context.Background(), validLifecycleTestScope(), lifecycleObject,
	)
	if err != nil || completed.State != "quarantined" || completed.DetectedMIME != "audio/mpeg" {
		t.Fatalf("valid media completion failed: %#v %v", completed, err)
	}

	repository.marked = 0
	repository.object.Key, _ = BuildKey(lifecycleTenant, "documents", lifecycleObject)
	if _, err := lifecycle.Complete(
		context.Background(), validLifecycleTestScope(), lifecycleObject,
	); !errors.Is(err, ErrInvalidRequest) || repository.marked != 0 {
		t.Fatalf("media category swap reached quarantine transition: %v marked=%d", err, repository.marked)
	}
	repository.object.Key, _ = BuildKey(
		"20000000-0000-4000-8000-000000000002", MediaAssetCategory, lifecycleObject,
	)
	if _, err := lifecycle.Complete(
		context.Background(), validLifecycleTestScope(), lifecycleObject,
	); !errors.Is(err, ErrAccessDenied) || repository.marked != 0 {
		t.Fatalf("cross-tenant media path reached quarantine transition: %v marked=%d", err, repository.marked)
	}
}
