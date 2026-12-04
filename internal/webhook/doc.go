// Package webhook implements the customer webhook signature, replay, and retry
// domain contracts. It does not perform HTTP or DNS; production transports must
// provide SSRF-safe egress and persist ReplayStore/DeliveryRepository durably.
package webhook
