// Package fencing enforces the primary-site deployment epoch immediately
// before an irreversible external side effect.
//
// The package deliberately does not cache an allow decision. Callers claim a
// concrete epoch and activation stage; Guard compares that claim with a fresh,
// short-lived response from the independent HTTPS epoch authority. Any
// ambiguity, timeout, site mismatch, rollback, or stale response fails closed.
package fencing
