package integrationgateway

import (
	"context"

	"github.com/kosmazlabs/smsforge/internal/integrations/esign"
	"github.com/kosmazlabs/smsforge/internal/integrations/invoice"
	"github.com/kosmazlabs/smsforge/internal/integrations/iys"
	"github.com/kosmazlabs/smsforge/internal/integrations/kep"
	"github.com/kosmazlabs/smsforge/internal/integrations/payment"
	"github.com/kosmazlabs/smsforge/internal/integrations/registry"
	"github.com/kosmazlabs/smsforge/internal/platform/app"
)

// Integration is the closed identifier set used only by startup composition,
// readiness, and safe fixture response headers.
type Integration string

const (
	IntegrationIYS      Integration = "iys"
	IntegrationKEP      Integration = "kep"
	IntegrationESign    Integration = "esign"
	IntegrationPayment  Integration = "payment"
	IntegrationInvoice  Integration = "invoice"
	IntegrationRegistry Integration = "registry"
)

// AllIntegrations returns a fresh copy in stable order.
func AllIntegrations() []Integration {
	return []Integration{IntegrationIYS, IntegrationKEP, IntegrationESign, IntegrationPayment, IntegrationInvoice, IntegrationRegistry}
}

// LiveBinding attests which startup-selected client mode and exact HTTPS
// endpoint an injected live adapter uses. The endpoint is checked against the
// platform's exact egress allowlist before any listener is opened.
type LiveBinding struct {
	Mode     string
	Endpoint string
}

// CredentialBackend verifies that an approved Vault/KMS object is reachable.
// It must not return or cache plaintext material through this boundary and
// must be safe for bounded concurrent preflight calls.
type CredentialBackend interface {
	ProbeCredential(context.Context, string) error
}

// KMSBackend verifies the approved envelope-encryption key reference without
// exposing key bytes.
type KMSBackend interface {
	ProbeKey(context.Context, string) error
}

// TenantAuthorizer binds an internal credential to the asserted tenant. The
// byte slice is owned by the caller only for the duration of Authorize and must
// never be retained or logged.
type TenantAuthorizer interface {
	Authorize(context.Context, string, []byte) error
}

// LiveHealth is required whenever one or more real clients are selected and
// must be safe for concurrent, context-bounded checks.
type LiveHealth interface {
	Check(context.Context, Integration) error
}

// Ports are injected by the production distribution. The repository does not
// claim to contain live IYS/KEP/e-sign/payment/invoice/registry clients. Empty
// ports intentionally make a production startup fail closed.
type Ports struct {
	RuntimeIntegrity app.RuntimeIntegritySource

	IYS      iys.ConsentAdapter
	KEP      kep.KepAdapter
	ESign    esign.SignatureAdapter
	Payment  payment.PaymentAdapter
	Invoice  invoice.InvoiceAdapter
	Registry registry.RegistryAdapter

	LiveBindings      map[Integration]LiveBinding
	CredentialBackend CredentialBackend
	KMSBackend        KMSBackend
	Authorizer        TenantAuthorizer
	Health            LiveHealth
	Close             func(context.Context) error
}

type adapterSet struct {
	iys      iys.ConsentAdapter
	kep      kep.KepAdapter
	esign    esign.SignatureAdapter
	payment  payment.PaymentAdapter
	invoice  invoice.InvoiceAdapter
	registry registry.RegistryAdapter
}
