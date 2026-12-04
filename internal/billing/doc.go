// Package billing implements exact-minor-unit pricing, externally-approved tax
// decisions, and payment/invoice orchestration. PostgreSQL ledger RPCs remain
// the financial source of truth; reporting systems and Redis are never truth.
package billing
