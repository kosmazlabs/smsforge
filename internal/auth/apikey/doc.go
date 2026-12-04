// Package apikey issues and authenticates scoped service-account credentials.
// Plaintext credentials are reveal-once values; persistence receives only a
// visible prefix and a versioned HMAC-SHA256 digest.
package apikey
