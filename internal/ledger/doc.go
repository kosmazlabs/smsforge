// Package ledger implements exact integer-minor-unit wallet and double-entry
// invariants. The in-memory repository is environment-fenced and exists only for
// local/CI/test; production must implement Repository atomically in PostgreSQL.
package ledger
