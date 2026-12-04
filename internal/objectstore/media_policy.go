package objectstore

import (
	"mime"
	"strings"
)

const (
	MediaAssetsBucket  = "media-assets"
	MediaAssetCategory = "media_asset"
	mediaAssetMaxMIME  = 255
)

var mediaAssetMIMEs = map[string]struct{}{
	"audio/wav":  {},
	"audio/mpeg": {},
	"audio/mp4":  {},
	"audio/ogg":  {},
	"video/mp4":  {},
	"video/webm": {},
}

// ValidBucketCategory preserves the existing objectstore bucket surface while
// making the 070 media namespace a closed pair. In particular, a media object
// cannot be smuggled through a document/import bucket and an arbitrary category
// cannot acquire media-assets storage authority.
func ValidBucketCategory(bucket, category string) bool {
	if bucket == MediaAssetsBucket || category == MediaAssetCategory {
		return bucket == MediaAssetsBucket && category == MediaAssetCategory
	}
	switch bucket {
	case "tenant-documents", "imports-quarantine", "exports",
		"kep-evidence", "audit-evidence", "branding":
		return true
	default:
		return false
	}
}

// NormalizeMediaAssetMIME is the exact SQL 070 storage profile. It intentionally
// admits only lower-case, parameter-free media types. Upload inspection still
// proves container magic from a bounded sample and ClamAV scans the complete
// quarantined object; neither step claims to validate codecs or playability.
func NormalizeMediaAssetMIME(value string) (string, bool) {
	if value == "" || len(value) > mediaAssetMaxMIME ||
		strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
		return "", false
	}
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || len(parameters) != 0 || mediaType != value || value != strings.ToLower(value) {
		return "", false
	}
	_, ok := mediaAssetMIMEs[mediaType]
	return mediaType, ok
}

// ValidMediaObjectMetadata applies media-only MIME rules without changing the
// legacy document/import MIME surface. detected may be empty before inspection.
func ValidMediaObjectMetadata(bucket, category, declared, detected string) bool {
	if !ValidBucketCategory(bucket, category) {
		return false
	}
	if bucket != MediaAssetsBucket {
		return true
	}
	normalized, ok := NormalizeMediaAssetMIME(declared)
	if !ok {
		return false
	}
	if detected == "" {
		return true
	}
	detectedMIME, detectedOK := NormalizeMediaAssetMIME(detected)
	return detectedOK && detectedMIME == normalized
}
