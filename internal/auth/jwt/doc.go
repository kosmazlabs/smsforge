// Package jwt verifies Supabase-compatible ES256 access tokens against a
// bounded, rotating JWKS cache. It never derives tenant authorization from JWT
// custom claims; callers must use auth.Authorizer after verification.
package jwt
