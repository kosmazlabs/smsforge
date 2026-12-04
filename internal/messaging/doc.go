// Package messaging defines the pure message-domain state machines and the
// persistence/transport ports required by the API, workers, and provider gateway.
// Implementations in this package are deterministic local/CI/test fakes only;
// production must bind the ports to PostgreSQL and a durable event transport.
package messaging
