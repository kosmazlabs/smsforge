package clamav

import (
	"crypto/sha256"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

func TestClamAVObjectAllowlistBindsMediaBucketCategoryAndMIME(t *testing.T) {
	t.Parallel()
	payload := []byte("media")
	key, err := objectstore.BuildKey(testTenant, objectstore.MediaAssetCategory, testObject)
	if err != nil {
		t.Fatal(err)
	}
	object := objectstore.Object{
		ID: testObject, TenantID: testTenant, Bucket: objectstore.MediaAssetsBucket,
		Key: key, DeclaredMIME: "audio/mpeg", DetectedMIME: "audio/mpeg",
		SizeBytes: int64(len(payload)), ContentHash: sha256.Sum256(payload),
	}
	if !validObject(object, 1024) {
		t.Fatal("valid media object rejected by ClamAV boundary")
	}
	object.Key, _ = objectstore.BuildKey(testTenant, "documents", testObject)
	if validObject(object, 1024) {
		t.Fatal("media bucket/category swap reached ClamAV")
	}
	object.Key, _ = objectstore.BuildKey(testTenant, objectstore.MediaAssetCategory, testObject)
	object.TenantID = "40000000-0000-4000-8000-00000000000b"
	if validObject(object, 1024) {
		t.Fatal("cross-tenant media key reached ClamAV")
	}
}
