// Package phase2 exposes directly mountable HTTP boundaries for tenant-facing
// onboarding, contact-management, import, and object-access workflows.
package phase2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/contacts"
	contactspg "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	onboardingpg "github.com/kosmazlabs/smsforge/internal/onboarding/postgres"
	platformpg "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrInvalidConfig       = errors.New("phase2 http: invalid configuration")
	ErrInvalidRequest      = errors.New("phase2 http: invalid request")
	ErrIdempotencyConflict = errors.New("phase2 http: idempotency conflict")
	ErrIdempotencyCapacity = errors.New("phase2 http: idempotency capacity")
	ErrProtectionFailed    = errors.New("phase2 http: data protection failed")
)

const (
	PermissionOnboardingRead   = "onboarding.read"
	PermissionOnboardingManage = "onboarding.manage"
	PermissionHeaderRead       = "compliance.header.read"
	PermissionHeaderManage     = "compliance.header.manage"
	PermissionDomainRead       = "compliance.domain.read"
	PermissionDomainManage     = "compliance.domain.manage"
	PermissionContactsRead     = "contacts.read"
	PermissionContactsManage   = "contacts.manage"
	PermissionContactsImport   = "contacts.import"
	PermissionSuppression      = "contacts.suppression.manage"
	PermissionStorageRead      = "storage.read"
	PermissionStorageWrite     = "storage.write"
)

type OnboardingRepository interface {
	CreateApplication(context.Context, platformpg.Scope, onboardingpg.CreateApplication) (onboardingpg.Application, error)
	GetApplication(context.Context, platformpg.Scope, string) (onboardingpg.Application, error)
	ListApplications(context.Context, platformpg.Scope, onboardingpg.PageRequest) (onboardingpg.ApplicationPage, error)
	SubmitApplication(context.Context, platformpg.Scope, string) (onboardingpg.Application, error)
	AddApplicationDocument(context.Context, platformpg.Scope, string, string, string, string) (onboardingpg.Document, error)
	ListApplicationReviews(context.Context, platformpg.Scope, string) ([]onboardingpg.Review, error)
	CreateHeader(context.Context, platformpg.Scope, string, string) (onboardingpg.Header, error)
	ListHeaders(context.Context, platformpg.Scope, onboardingpg.PageRequest) (onboardingpg.HeaderPage, error)
	AttachHeaderEvidence(context.Context, platformpg.Scope, string, string) (onboardingpg.Header, error)
	SubmitHeader(context.Context, platformpg.Scope, string) (onboardingpg.Header, error)
	CreateDomain(context.Context, platformpg.Scope, string, string, string, [32]byte) (onboardingpg.Domain, error)
	ListDomains(context.Context, platformpg.Scope, onboardingpg.PageRequest) (onboardingpg.DomainPage, error)
	SubmitDomain(context.Context, platformpg.Scope, string) (onboardingpg.Domain, error)
}

type ContactsRepository interface {
	CreateContact(context.Context, platformpg.Scope, contactspg.ProtectedContact) (contactspg.Contact, error)
	ListContacts(context.Context, platformpg.Scope, contactspg.PageRequest) (contactspg.ContactPage, error)
	CreateList(context.Context, platformpg.Scope, string, string, string) (contactspg.NamedRecord, error)
	ListLists(context.Context, platformpg.Scope, contactspg.PageRequest) (contactspg.NamedPage, error)
	CreateTag(context.Context, platformpg.Scope, string, string, string) (contactspg.NamedRecord, error)
	ListTags(context.Context, platformpg.Scope, contactspg.PageRequest) (contactspg.NamedPage, error)
	CreateCustomField(context.Context, platformpg.Scope, contactspg.CustomField) (contactspg.CustomField, error)
	AddListMember(context.Context, platformpg.Scope, string, string, string) error
	AddContactTag(context.Context, platformpg.Scope, string, string, string) error
	RemoveListMember(context.Context, platformpg.Scope, string, string) error
	CreateSuppression(context.Context, platformpg.Scope, contactspg.CreateSuppression) (contactspg.Suppression, error)
	LiftSuppression(context.Context, platformpg.Scope, string, string) (contactspg.Suppression, error)
	ListSuppressions(context.Context, platformpg.Scope, contactspg.PageRequest) (contactspg.SuppressionPage, error)
	CreateImportJob(context.Context, platformpg.Scope, string, string, string) (contactspg.ImportJob, error)
	GetImportJob(context.Context, platformpg.Scope, string) (contactspg.ImportJob, error)
	CancelImportJob(context.Context, platformpg.Scope, string) (contactspg.ImportJob, error)
	ListImportErrors(context.Context, platformpg.Scope, string, contactspg.PageRequest) (contactspg.ImportErrorPage, error)
}

type ImportRunner interface {
	Run(context.Context, platformpg.Scope, string, objectstore.ImportFile, contacts.Mapping, contacts.DuplicatePolicy, bool) (contacts.Result, error)
}

type PIIInput struct {
	MSISDN     string
	FirstName  string
	LastName   string
	Attributes map[string]string
}

// Protector owns tenant-keyed tokenization and authenticated encryption.
// Implementations must not retain or log any plaintext input.
type Protector interface {
	CompanyIdentityToken(context.Context, string, string) ([32]byte, error)
	ProtectContact(context.Context, string, PIIInput) (contactspg.ProtectedContact, error)
	MSISDNToken(context.Context, string, string) ([32]byte, error)
}

type ObjectAccess interface {
	Issue(context.Context, s3.AccessRequest) (s3.SignedRequest, error)
}

type ObjectLifecycle interface {
	Create(context.Context, objectstore.LifecycleScope, objectstore.CreateUpload) (objectstore.Object, error)
	Complete(context.Context, objectstore.LifecycleScope, string) (objectstore.Object, error)
}

type PrincipalResolver interface {
	Resolve(*http.Request) (platformauth.Principal, bool)
}

type PrincipalResolverFunc func(*http.Request) (platformauth.Principal, bool)

func (resolver PrincipalResolverFunc) Resolve(request *http.Request) (platformauth.Principal, bool) {
	return resolver(request)
}

func IdentityPrincipal(request *http.Request) (platformauth.Principal, bool) {
	identity, ok := authhttp.IdentityFromContext(request.Context())
	return identity.Principal, ok
}

type StoredResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

type IdempotencyRequest struct {
	DeploymentID string
	TenantID     string
	ActorID      string
	Operation    string
	Key          string
	RequestHash  [32]byte
}

type IdempotencyStore interface {
	Execute(context.Context, IdempotencyRequest, func() (StoredResponse, error)) (StoredResponse, bool, error)
	Durable() bool
}

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type UUIDGenerator interface {
	New() (string, error)
}

type Config struct {
	DeploymentID string
	Authorizer   platformauth.Authorizer
	Principals   PrincipalResolver
	Onboarding   OnboardingRepository
	Contacts     ContactsRepository
	Imports      ImportRunner
	ImportSource objectstore.ImportSource
	Protector    Protector
	Objects      ObjectAccess
	Lifecycle    ObjectLifecycle
	Idempotency  IdempotencyStore
	Workbooks    contacts.WorkbookOpener
	Clock        Clock
	UUIDs        UUIDGenerator
	Production   bool
	MaxJSONBytes int64
	MaxFileBytes int64
}

type Handler struct {
	deploymentID string
	authorizer   platformauth.Authorizer
	principals   PrincipalResolver
	onboarding   OnboardingRepository
	contacts     ContactsRepository
	imports      ImportRunner
	importSource objectstore.ImportSource
	protector    Protector
	objects      ObjectAccess
	lifecycle    ObjectLifecycle
	idempotency  IdempotencyStore
	workbooks    contacts.WorkbookOpener
	clock        Clock
	uuids        UUIDGenerator
	maxJSONBytes int64
	maxFileBytes int64
	mux          *http.ServeMux
}

type importMetadata struct {
	Format          string                   `json:"format"`
	Mapping         contacts.Mapping         `json:"mapping"`
	DuplicatePolicy contacts.DuplicatePolicy `json:"duplicate_policy"`
	HasHeader       bool                     `json:"has_header"`
}

type errorEnvelope struct {
	Error struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		RequestID string         `json:"request_id"`
		Retryable bool           `json:"retryable"`
		Details   map[string]any `json:"details"`
	} `json:"error"`
}

func cloneStoredResponse(response StoredResponse) StoredResponse {
	return StoredResponse{
		Status: response.Status,
		Header: response.Header.Clone(),
		Body:   append([]byte(nil), response.Body...),
	}
}

func marshalResponse(status int, value any) (StoredResponse, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return StoredResponse{}, err
	}
	body = append(body, '\n')
	return StoredResponse{
		Status: status,
		Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body:   body,
	}, nil
}
