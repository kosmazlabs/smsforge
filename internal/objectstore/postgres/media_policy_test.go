package postgres

import (
	"crypto/sha256"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

func TestRepositoryRowsBindMediaBucketToCanonicalCategory(t *testing.T) {
	t.Parallel()
	key, err := objectstore.BuildKey(tenantA, objectstore.MediaAssetCategory, objectA)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := objectstore.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("media"))
	object := objectstore.Object{
		ID: objectA, TenantID: tenantA, Bucket: objectstore.MediaAssetsBucket, Key: key,
		State: "quarantined", ScanStatus: "pending",
		DeclaredMIME: "audio/mpeg", DetectedMIME: "audio/mpeg", SizeBytes: 5,
	}
	if !validObjectRow(object, parsed, digest[:]) {
		t.Fatal("valid media repository row rejected")
	}
	object.Bucket = "tenant-documents"
	if validObjectRow(object, parsed, digest[:]) {
		t.Fatal("media category crossed into document repository row")
	}
	object.Bucket = objectstore.MediaAssetsBucket
	object.Key, _ = objectstore.BuildKey(tenantB, objectstore.MediaAssetCategory, objectA)
	if validObjectRow(object, parsed, digest[:]) {
		t.Fatal("cross-tenant media repository row accepted")
	}
}
