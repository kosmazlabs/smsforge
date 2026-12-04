// Package session provides opaque BFF session and CSRF primitives. Persistence
// receives only domain-separated hashes; no session record carries tenant
// identity or browser-visible token plaintext.
package session
