package smpp

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

var (
	ErrInvalidConfig      = errors.New("invalid SMPP configuration")
	ErrAuthentication     = errors.New("SMPP authentication failed")
	ErrAuthorization      = errors.New("SMPP submit is not authorized")
	ErrThrottle           = errors.New("SMPP throughput exceeded")
	ErrWindowFull         = errors.New("SMPP window is full")
	ErrRepository         = errors.New("SMPP repository unavailable")
	ErrServerClosed       = errors.New("SMPP server closed")
	ErrApplicationMissing = errors.New("SMPP message application is unavailable")
)

type BindMode string

const (
	BindTransmitter BindMode = "transmitter"
	BindTransceiver BindMode = "transceiver"
)

type BindRequest struct {
	DeploymentID string
	ConnectionID string
	SystemID     string
	Password     []byte
	RemoteIP     net.IP
	Mode         BindMode
}

// Principal contains only server-authoritative data returned after a successful
// bind. SystemID and credential material are intentionally absent.
type Principal struct {
	DeploymentID   string
	TenantID       string
	PrincipalID    string
	CredentialID   string
	BrandID        string
	ConnectionID   string
	Mode           BindMode
	TPS            uint32
	Window         uint32
	AllowedClasses []string
	LeaseUntil     time.Time
}

type SubmitAuthorization struct {
	HeaderID string
	BrandID  string
}

type DeliveryKind string

const (
	DeliveryReceipt DeliveryKind = "dlr"
	DeliveryInbound DeliveryKind = "mo"
)

type Delivery struct {
	Kind               DeliveryKind
	EventID            string
	MessageID          string
	SourceAddress      string
	CanonicalStatus    string
	ProviderOccurredAt time.Time
	EncryptedSourceRef string
	EncryptedBodyRef   string
	InboundAction      string
	Sequence           uint32
	AttemptCount       uint32
}

type InboundPayload struct {
	SourceAddress []byte
	Body          []byte
	DataCoding    byte
}

type InboundPayloadResolver interface {
	ResolveInbound(context.Context, Principal, Delivery) (InboundPayload, error)
}

type Repository interface {
	Bind(context.Context, BindRequest) (Principal, bool, error)
	RenewBind(context.Context, Principal) (bool, error)
	CloseBind(context.Context, Principal) error
	AuthorizeSubmit(context.Context, Principal, string, string) (SubmitAuthorization, bool, error)
	RecordSubmission(context.Context, Principal, string, bool) error
	ClaimDelivery(context.Context, Principal, uint32) (Delivery, bool, error)
	SettleDelivery(context.Context, Principal, Delivery, bool, uint32) error
}

type Submitter interface {
	Submit(context.Context, worker.SubmitCommand) (worker.Response, bool, error)
}

type Config struct {
	Environment      string
	DeploymentID     string
	Address          string
	TLSCertFile      string
	TLSKeyFile       string
	AllowPlaintext   bool
	MaxPDUBytes      uint32
	MaxConnections   int
	ReadTimeout      time.Duration
	WriteTimeout     time.Duration
	IdleTimeout      time.Duration
	EnquireInterval  time.Duration
	EnquireTimeout   time.Duration
	BindLeaseRefresh time.Duration
	DeliveryPoll     time.Duration
	OperationTimeout time.Duration
	DrainTimeout     time.Duration
}

func (config Config) Validate() error {
	if !validUUID(config.DeploymentID) || config.Address == "" || config.MaxPDUBytes < HeaderLength ||
		config.MaxPDUBytes > DefaultMaxPDUBytes || config.MaxConnections < 1 || config.MaxConnections > 100000 ||
		config.ReadTimeout < time.Second || config.ReadTimeout > 2*time.Minute ||
		config.WriteTimeout < time.Second || config.WriteTimeout > time.Minute ||
		config.IdleTimeout < config.EnquireInterval || config.IdleTimeout > 10*time.Minute ||
		config.EnquireInterval < 5*time.Second || config.EnquireTimeout < time.Second ||
		config.EnquireTimeout >= config.EnquireInterval ||
		config.BindLeaseRefresh < 5*time.Second || config.BindLeaseRefresh > time.Minute ||
		config.DeliveryPoll < 100*time.Millisecond || config.DeliveryPoll > time.Minute ||
		config.OperationTimeout < time.Second || config.OperationTimeout > time.Minute ||
		config.DrainTimeout < time.Second || config.DrainTimeout > 2*time.Minute {
		return ErrInvalidConfig
	}
	local := config.Environment == "local" || config.Environment == "ci"
	if config.AllowPlaintext && !local {
		return ErrInvalidConfig
	}
	if !config.AllowPlaintext && (config.TLSCertFile == "" || config.TLSKeyFile == "") {
		return ErrInvalidConfig
	}
	return nil
}

func DefaultConfig(environment, deploymentID string) Config {
	return Config{
		Environment: environment, DeploymentID: deploymentID, Address: ":2775",
		MaxPDUBytes: DefaultMaxPDUBytes, MaxConnections: 1000,
		ReadTimeout: 15 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, EnquireInterval: 30 * time.Second, EnquireTimeout: 10 * time.Second,
		BindLeaseRefresh: 30 * time.Second, DeliveryPoll: time.Second,
		OperationTimeout: 15 * time.Second, DrainTimeout: 15 * time.Second,
	}
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && (value[19] == '8' || value[19] == '9' || value[19] == 'a' || value[19] == 'b')
}

func safeOpaqueID(value string, max int) bool {
	if value == "" || len(value) > max {
		return false
	}
	for index := range value {
		character := value[index]
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' ||
			character == ':' || character == '-') {
			return false
		}
	}
	return true
}
