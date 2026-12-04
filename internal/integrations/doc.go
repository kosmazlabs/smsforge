// Package integrations contains the shared, security-sensitive primitives used by
// outbound integration ports and their deterministic local/CI fake implementations.
//
// The package deliberately models only tokenised identifiers, hashes and encrypted
// object references. Call records never retain message bodies, full MSISDNs, identity
// numbers, document bytes, card data, one-time passwords or credentials.
package integrations
