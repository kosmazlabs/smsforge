package objectstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestMediaAssetBucketCategoryAndMIMEProfileIsClosed(t *testing.T) {
	t.Parallel()
	bindings := []struct {
		bucket, category string
		want             bool
	}{
		{MediaAssetsBucket, MediaAssetCategory, true},
		{MediaAssetsBucket, "documents", false},
		{"tenant-documents", MediaAssetCategory, false},
		{"imports-quarantine", MediaAssetCategory, false},
		{"tenant-documents", "documents", true},
		{"imports-quarantine", "imports", true},
		{"attacker", MediaAssetCategory, false},
	}
	for _, test := range bindings {
		if got := ValidBucketCategory(test.bucket, test.category); got != test.want {
			t.Errorf("binding %s/%s = %v, want %v", test.bucket, test.category, got, test.want)
		}
	}

	for _, value := range []string{
		"audio/wav", "audio/mpeg", "audio/mp4", "audio/ogg", "video/mp4", "video/webm",
	} {
		if normalized, ok := NormalizeMediaAssetMIME(value); !ok || normalized != value {
			t.Errorf("SQL 070 media MIME %q rejected: %q %v", value, normalized, ok)
		}
	}
	for _, value := range []string{
		"application/pdf", "audio/WAV", "audio/wav; codecs=pcm", " audio/wav", "audio/wav\n",
	} {
		if _, ok := NormalizeMediaAssetMIME(value); ok {
			t.Errorf("out-of-profile media MIME %q accepted", value)
		}
	}
}

func TestMediaMetadataRequiresCanonicalTenantPathAndCleanScan(t *testing.T) {
	t.Parallel()
	key, err := BuildKey(tenantA, MediaAssetCategory, objectA)
	if err != nil {
		t.Fatal(err)
	}
	object := Object{
		ID: objectA, TenantID: tenantA, Bucket: MediaAssetsBucket, Key: key,
		SizeBytes: 64, DeclaredMIME: "audio/wav", DetectedMIME: "audio/wav",
		ScanStatus: "clean",
	}
	if err := ValidateMetadata(object, 1024); err != nil {
		t.Fatalf("valid clean media metadata rejected: %v", err)
	}
	object.ScanStatus = "pending"
	if err := ValidateMetadata(object, 1024); !errors.Is(err, ErrScanRequired) {
		t.Fatalf("pre-scan media access accepted: %v", err)
	}
	object.ScanStatus = "clean"
	object.Key, _ = BuildKey(tenantB, MediaAssetCategory, objectA)
	if err := ValidateMetadata(object, 1024); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("cross-tenant media path accepted: %v", err)
	}
	object.Key, _ = BuildKey(tenantA, "documents", objectA)
	if err := ValidateMetadata(object, 1024); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("media bucket/category swap accepted: %v", err)
	}
	object.Bucket = "tenant-documents"
	object.DeclaredMIME, object.DetectedMIME = "audio/wav", "audio/wav"
	if err := ValidateMetadata(object, 1024); !errors.Is(err, ErrMIMERejected) {
		t.Fatalf("media MIME crossed into document metadata: %v", err)
	}
}

func TestMediaLifecycleRejectsCrossCombinationsBeforeRepository(t *testing.T) {
	t.Parallel()
	repository := &lifecycleRepositoryFake{}
	lifecycle, err := NewLifecycle(repository, &inspectorFake{}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("media"))
	base := CreateUpload{
		ID: lifecycleObject, Bucket: MediaAssetsBucket, Category: MediaAssetCategory,
		DeclaredMIME: "audio/wav", SizeBytes: 5, ContentHash: digest,
	}
	if _, err := lifecycle.Create(context.Background(), validLifecycleTestScope(), base); err != nil {
		t.Fatalf("valid media lifecycle create rejected: %v", err)
	}
	attacks := []CreateUpload{
		func() CreateUpload { value := base; value.Category = "documents"; return value }(),
		func() CreateUpload { value := base; value.Bucket = "tenant-documents"; return value }(),
		func() CreateUpload { value := base; value.DeclaredMIME = "application/pdf"; return value }(),
		func() CreateUpload { value := base; value.DeclaredMIME = "audio/wav; codecs=pcm"; return value }(),
	}
	for index, attack := range attacks {
		if _, err := lifecycle.Create(context.Background(), validLifecycleTestScope(), attack); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("media lifecycle attack %d accepted: %v", index, err)
		}
	}
}

func TestScanWorkerRejectsMediaPathSwapBeforeScanner(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("media"))
	key, _ := BuildKey(lifecycleTenant, "documents", lifecycleObject)
	queue := &scanQueueFake{found: true, claim: ScanClaim{
		Object: Object{
			ID: lifecycleObject, TenantID: lifecycleTenant, Bucket: MediaAssetsBucket,
			Key: key, State: "quarantined", ScanStatus: "pending",
			DeclaredMIME: "audio/wav", DetectedMIME: "audio/wav",
			SizeBytes: 5, ContentHash: digest,
		},
		LeaseToken: "60000000-0000-4000-8000-000000000001", Attempt: 1,
	}}
	worker, err := NewScanWorker(queue, malwareScannerFake{}, ScanWorkerOptions{
		WorkerID: "media-scan-worker", ActorID: lifecycleActor,
	})
	if err != nil {
		t.Fatal(err)
	}
	processed, err := worker.RunOnce(context.Background())
	if !processed || !errors.Is(err, ErrInvalidWorker) || queue.completions != 0 {
		t.Fatalf("media path swap reached scanner completion: processed=%v err=%v completions=%d", processed, err, queue.completions)
	}
}
