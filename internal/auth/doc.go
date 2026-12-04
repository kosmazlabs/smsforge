// Package auth contains authentication-neutral principals and the mandatory
// server-side membership authorization boundary.
//
// A Principal intentionally does not contain a tenant identifier or a set of
// permissions. Tenant selection is request input, not identity. Every
// authorization decision must resolve the principal's current membership from
// the authoritative store through MembershipResolver.
package auth
