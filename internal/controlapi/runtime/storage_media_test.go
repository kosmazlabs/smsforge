package runtime

import "testing"

func TestLocalStorageRequiresMediaAssetsBucketExactlyOnce(t *testing.T) {
	t.Parallel()
	withoutMedia := make([]string, 0, len(requiredObjectBuckets)-1)
	mediaCount := 0
	for _, bucket := range requiredObjectBuckets {
		if bucket == "media-assets" {
			mediaCount++
			continue
		}
		withoutMedia = append(withoutMedia, bucket)
	}
	if mediaCount != 1 || !hasExactObjectBuckets(requiredObjectBuckets) {
		t.Fatalf("canonical bucket set has media-assets count %d", mediaCount)
	}
	if hasExactObjectBuckets(withoutMedia) {
		t.Fatal("local storage started without media-assets bucket")
	}
	duplicate := append(append([]string(nil), requiredObjectBuckets...), "media-assets")
	if hasExactObjectBuckets(duplicate) {
		t.Fatal("duplicate media-assets bucket accepted")
	}
}
