// Package campaign contains the deterministic segment, template, scheduling,
// recipient-snapshot, and campaign state-machine core. It has no SQL compiler:
// a validated rule AST is handed to a tenant-scoped repository implementation.
package campaign
