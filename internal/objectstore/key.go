package objectstore

import (
	"errors"
	"regexp"
	"strings"
)

var (
	ErrInvalidKey     = errors.New("objectstore: invalid object key")
	ErrTenantMismatch = errors.New("objectstore: tenant mismatch")
)

var (
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	categoryPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,62}$`)
)

type Key struct {
	TenantID string
	Category string
	ObjectID string
}

func BuildKey(tenantID, category, objectID string) (string, error) {
	if !uuidPattern.MatchString(tenantID) || !categoryPattern.MatchString(category) ||
		!uuidPattern.MatchString(objectID) {
		return "", ErrInvalidKey
	}
	return tenantID + "/" + category + "/" + objectID, nil
}

func ParseKey(raw string) (Key, error) {
	if raw == "" || strings.Contains(raw, "\\") || strings.Contains(raw, "..") ||
		strings.Contains(raw, "//") {
		return Key{}, ErrInvalidKey
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 3 {
		return Key{}, ErrInvalidKey
	}
	canonical, err := BuildKey(parts[0], parts[1], parts[2])
	if err != nil || canonical != raw {
		return Key{}, ErrInvalidKey
	}
	return Key{TenantID: parts[0], Category: parts[1], ObjectID: parts[2]}, nil
}
