// Package localfixture provides a deliberately production-ineligible SMPP 3.4
// provider fixture. It exists only for hermetic local and CI adapter tests.
package localfixture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

var (
	ErrInvalidConfig = errors.New("local SMPP fixture: invalid configuration")
	ErrProtocol      = errors.New("local SMPP fixture: protocol rejected")
)

type DeliveryFault string

const (
	DeliveryValid          DeliveryFault = ""
	DeliveryUndelivered    DeliveryFault = "undelivered"
	DeliveryDuplicate      DeliveryFault = "duplicate"
	DeliveryStatusMismatch DeliveryFault = "status_mismatch"
	DeliveryWrongID        DeliveryFault = "wrong_id"
	DeliveryMalformed      DeliveryFault = "malformed"
)

// ExpectedSubmitContract is an exact, secret-safe description of the one
// submit_sm accepted by this fixture. Addresses and message bytes are supplied
// only as SHA-256 digests so the fixture never retains their plaintext.
type ExpectedSubmitContract struct {
	SourceAddressSHA256      [sha256.Size]byte
	DestinationAddressSHA256 [sha256.Size]byte
	PayloadSHA256            [sha256.Size]byte
	ServiceType              string
	SourceTON                byte
	SourceNPI                byte
	DestinationTON           byte
	DestinationNPI           byte
	ESMClass                 byte
	ProtocolID               byte
	PriorityFlag             byte
	ScheduleDeliveryTime     string
	ValidityPeriod           string
	RegisteredDelivery       byte
	ReplaceIfPresent         byte
	DataCoding               byte
	DefaultMessageID         byte
	UserMessageReference     uint16
}

type Config struct {
	Environment       core.Environment
	AllowLocalFixture bool
	SystemID          []byte
	Password          []byte
	ProviderMessageID string
	ExpectedSubmit    ExpectedSubmitContract
	MaxPDUBytes       uint32
	Timeout           time.Duration
	DeliveryFault     DeliveryFault
}

type Snapshot struct {
	BindCount                          uint32
	SubmitCount                        uint32
	DeliveryCount                      uint32
	DeliveryResponseCount              uint32
	EnquireCount                       uint32
	UnbindCount                        uint32
	RejectedCount                      uint32
	SubmitServiceTypeVerified          bool
	SubmitSourceAddressVerified        bool
	SubmitDestinationAddressVerified   bool
	SubmitSourceTONNPIVerified         bool
	SubmitDestinationTONNPIVerified    bool
	SubmitESMClassVerified             bool
	SubmitProtocolPriorityVerified     bool
	SubmitScheduleValidityVerified     bool
	SubmitDeliveryFlagsVerified        bool
	SubmitDataCodingVerified           bool
	SubmitPayloadSHA256Verified        bool
	SubmitUserMessageReferenceVerified bool
	SubmitContractVerified             bool
	ProviderIDNormalized               string
	DeliveryIDNormalized               string
	SubmitDeliveryIDBound              bool
	// DeliverSMRespOKObserved proves only an ESME_ROK wire response. It does
	// not claim durable DLR ingestion, restart deduplication, or CDR creation.
	DeliverSMRespOKObserved  bool
	ExpectedScenarioObserved bool
	// DuplicateWireObserved proves two deliver_sm frames and two wire responses;
	// it makes no durable-ingest or deduplication claim.
	DuplicateWireObserved bool
}

type Fixture struct {
	listener  net.Listener
	config    Config
	cancel    context.CancelFunc
	done      chan struct{}
	mu        sync.RWMutex
	conn      net.Conn
	snapshot  Snapshot
	closeOnce sync.Once
}

func New(config Config) (*Fixture, error) {
	if (config.Environment != core.EnvironmentLocal && config.Environment != core.EnvironmentCI) ||
		!config.AllowLocalFixture || len(config.SystemID) < 3 || len(config.SystemID) > 15 ||
		len(config.Password) != 8 || bytes.IndexByte(config.SystemID, 0) >= 0 ||
		bytes.IndexByte(config.Password, 0) >= 0 || !safeID(config.ProviderMessageID) ||
		!validSubmitContract(config.ExpectedSubmit) ||
		(config.DeliveryFault != DeliveryValid && config.DeliveryFault != DeliveryUndelivered &&
			config.DeliveryFault != DeliveryDuplicate && config.DeliveryFault != DeliveryStatusMismatch &&
			config.DeliveryFault != DeliveryWrongID && config.DeliveryFault != DeliveryMalformed) {
		return nil, ErrInvalidConfig
	}
	if config.MaxPDUBytes == 0 {
		config.MaxPDUBytes = 4096
	}
	if config.MaxPDUBytes < smpp.HeaderLength || config.MaxPDUBytes > 64*1024 {
		return nil, ErrInvalidConfig
	}
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	if config.Timeout < 50*time.Millisecond || config.Timeout > 10*time.Second {
		return nil, ErrInvalidConfig
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, ErrInvalidConfig
	}
	config.SystemID = append([]byte(nil), config.SystemID...)
	config.Password = append([]byte(nil), config.Password...)
	ctx, cancel := context.WithCancel(context.Background())
	fixture := &Fixture{listener: listener, config: config, cancel: cancel, done: make(chan struct{})}
	go fixture.serve(ctx)
	return fixture, nil
}

func (fixture *Fixture) Endpoint() string {
	if fixture == nil || fixture.listener == nil {
		return ""
	}
	return fixture.listener.Addr().String()
}

func (fixture *Fixture) Snapshot() Snapshot {
	if fixture == nil {
		return Snapshot{}
	}
	fixture.mu.RLock()
	defer fixture.mu.RUnlock()
	return fixture.snapshot
}

func (fixture *Fixture) Close() error {
	if fixture == nil {
		return nil
	}
	fixture.closeOnce.Do(func() {
		fixture.cancel()
		_ = fixture.listener.Close()
		fixture.mu.Lock()
		if fixture.conn != nil {
			_ = fixture.conn.Close()
		}
		fixture.mu.Unlock()
		<-fixture.done
		zero(fixture.config.SystemID)
		zero(fixture.config.Password)
	})
	return nil
}

func (fixture *Fixture) serve(ctx context.Context) {
	defer close(fixture.done)
	defer fixture.listener.Close()
	connection, err := fixture.listener.Accept()
	if err != nil {
		return
	}
	fixture.mu.Lock()
	fixture.conn = connection
	fixture.mu.Unlock()
	defer func() {
		_ = connection.Close()
		fixture.mu.Lock()
		if fixture.conn == connection {
			fixture.conn = nil
		}
		fixture.mu.Unlock()
	}()
	if err = fixture.run(ctx, connection); err != nil {
		fixture.mu.Lock()
		fixture.snapshot.RejectedCount++
		fixture.mu.Unlock()
	}
}

func (fixture *Fixture) run(ctx context.Context, connection net.Conn) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	_ = connection.SetDeadline(time.Now().Add(fixture.config.Timeout))
	bindPDU, err := smpp.ReadPDU(connection, fixture.config.MaxPDUBytes)
	if err != nil || bindPDU.CommandID != smpp.CommandBindTransceiver || bindPDU.CommandStatus != 0 || bindPDU.Sequence == 0 {
		return ErrProtocol
	}
	defer zero(bindPDU.Body)
	bind, err := smpp.ParseBind(bindPDU.Body)
	if err != nil || bind.SystemType != "" || bind.InterfaceVersion != 0x34 ||
		bind.AddressTON != 0 || bind.AddressNPI != 0 || bind.AddressRange != "" {
		return ErrProtocol
	}
	passwordOK := subtle.ConstantTimeCompare(bind.Password, fixture.config.Password) == 1
	systemOK := subtle.ConstantTimeCompare([]byte(bind.SystemID), fixture.config.SystemID) == 1
	zero(bind.Password)
	zero(bindPDU.Body)
	if !passwordOK || !systemOK {
		return ErrProtocol
	}
	response, _ := smpp.Response(smpp.CommandBindTransceiverResp, smpp.StatusOK, bindPDU.Sequence, "local")
	if err = smpp.WritePDU(connection, response, fixture.config.MaxPDUBytes); err != nil {
		return err
	}
	fixture.mu.Lock()
	fixture.snapshot.BindCount = 1
	fixture.mu.Unlock()

	for {
		_ = connection.SetDeadline(time.Now().Add(fixture.config.Timeout))
		pdu, readErr := smpp.ReadPDU(connection, fixture.config.MaxPDUBytes)
		if readErr != nil {
			return readErr
		}
		switch pdu.CommandID {
		case smpp.CommandEnquireLink:
			if len(pdu.Body) != 0 || pdu.CommandStatus != 0 {
				return ErrProtocol
			}
			fixture.mu.Lock()
			fixture.snapshot.EnquireCount++
			fixture.mu.Unlock()
			if err = smpp.WritePDU(connection, smpp.EmptyResponse(smpp.CommandEnquireLinkResp, 0, pdu.Sequence), fixture.config.MaxPDUBytes); err != nil {
				return err
			}
		case smpp.CommandUnbind:
			if len(pdu.Body) != 0 || pdu.CommandStatus != 0 {
				return ErrProtocol
			}
			fixture.mu.Lock()
			fixture.snapshot.UnbindCount++
			fixture.mu.Unlock()
			return smpp.WritePDU(connection, smpp.EmptyResponse(smpp.CommandUnbindResp, 0, pdu.Sequence), fixture.config.MaxPDUBytes)
		case smpp.CommandSubmitSM:
			return fixture.submit(connection, pdu)
		default:
			return ErrProtocol
		}
	}
}

func (fixture *Fixture) submit(connection net.Conn, pdu smpp.PDU) error {
	defer zero(pdu.Body)
	if pdu.CommandStatus != 0 || pdu.Sequence == 0 {
		return ErrProtocol
	}
	submit, err := smpp.ParseSubmit(pdu.Body)
	if err != nil {
		return ErrProtocol
	}
	expected := fixture.config.ExpectedSubmit
	sourceDigest := sha256.Sum256([]byte(submit.SourceAddress))
	destinationDigest := sha256.Sum256([]byte(submit.DestinationAddress))
	payloadDigest := sha256.Sum256(submit.ShortMessage)
	serviceTypeOK := submit.ServiceType == expected.ServiceType
	sourceAddressOK := subtle.ConstantTimeCompare(sourceDigest[:], expected.SourceAddressSHA256[:]) == 1
	destinationAddressOK := subtle.ConstantTimeCompare(destinationDigest[:], expected.DestinationAddressSHA256[:]) == 1
	sourceTONNPIOK := submit.SourceTON == expected.SourceTON && submit.SourceNPI == expected.SourceNPI
	destinationTONNPIOK := submit.DestinationTON == expected.DestinationTON && submit.DestinationNPI == expected.DestinationNPI
	esmClassOK := submit.ESMClass == expected.ESMClass
	protocolPriorityOK := submit.ProtocolID == expected.ProtocolID && submit.PriorityFlag == expected.PriorityFlag
	scheduleValidityOK := submit.ScheduleDeliveryTime == expected.ScheduleDeliveryTime && submit.ValidityPeriod == expected.ValidityPeriod
	deliveryFlagsOK := submit.RegisteredDelivery == expected.RegisteredDelivery &&
		submit.ReplaceIfPresent == expected.ReplaceIfPresent && submit.DefaultMessageID == expected.DefaultMessageID
	dataCodingOK := submit.DataCoding == expected.DataCoding
	payloadOK := subtle.ConstantTimeCompare(payloadDigest[:], expected.PayloadSHA256[:]) == 1
	referenceOK := submit.UserMessageReference != nil && *submit.UserMessageReference == expected.UserMessageReference
	contractOK := serviceTypeOK && sourceAddressOK && destinationAddressOK && sourceTONNPIOK &&
		destinationTONNPIOK && esmClassOK && protocolPriorityOK && scheduleValidityOK &&
		deliveryFlagsOK && dataCodingOK && payloadOK && referenceOK
	zero(submit.ShortMessage)
	zero(pdu.Body)
	fixture.mu.Lock()
	fixture.snapshot.SubmitServiceTypeVerified = serviceTypeOK
	fixture.snapshot.SubmitSourceAddressVerified = sourceAddressOK
	fixture.snapshot.SubmitDestinationAddressVerified = destinationAddressOK
	fixture.snapshot.SubmitSourceTONNPIVerified = sourceTONNPIOK
	fixture.snapshot.SubmitDestinationTONNPIVerified = destinationTONNPIOK
	fixture.snapshot.SubmitESMClassVerified = esmClassOK
	fixture.snapshot.SubmitProtocolPriorityVerified = protocolPriorityOK
	fixture.snapshot.SubmitScheduleValidityVerified = scheduleValidityOK
	fixture.snapshot.SubmitDeliveryFlagsVerified = deliveryFlagsOK
	fixture.snapshot.SubmitDataCodingVerified = dataCodingOK
	fixture.snapshot.SubmitPayloadSHA256Verified = payloadOK
	fixture.snapshot.SubmitUserMessageReferenceVerified = referenceOK
	fixture.snapshot.SubmitContractVerified = contractOK
	fixture.mu.Unlock()
	if !contractOK {
		return ErrProtocol
	}
	normalized, err := smppclient.NormalizeMessageID(fixture.config.ProviderMessageID)
	if err != nil {
		return ErrProtocol
	}
	fixture.mu.Lock()
	if fixture.snapshot.SubmitCount != 0 {
		fixture.mu.Unlock()
		return ErrProtocol
	}
	fixture.snapshot.SubmitCount = 1
	fixture.snapshot.ProviderIDNormalized = normalized
	fixture.mu.Unlock()
	response, _ := smpp.Response(smpp.CommandSubmitSMResp, 0, pdu.Sequence, fixture.config.ProviderMessageID)
	if err = smpp.WritePDU(connection, response, fixture.config.MaxPDUBytes); err != nil {
		return err
	}
	return fixture.delivery(connection)
}

func safeID(value string) bool { _, err := smppclient.NormalizeMessageID(value); return err == nil }
func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
func validSubmitContract(value ExpectedSubmitContract) bool {
	var zeroDigest [sha256.Size]byte
	return subtle.ConstantTimeCompare(value.SourceAddressSHA256[:], zeroDigest[:]) != 1 &&
		subtle.ConstantTimeCompare(value.DestinationAddressSHA256[:], zeroDigest[:]) != 1 &&
		subtle.ConstantTimeCompare(value.PayloadSHA256[:], zeroDigest[:]) != 1 &&
		len(value.ServiceType) <= 5 && bytes.IndexByte([]byte(value.ServiceType), 0) < 0 &&
		len(value.ScheduleDeliveryTime) <= 16 && bytes.IndexByte([]byte(value.ScheduleDeliveryTime), 0) < 0 &&
		len(value.ValidityPeriod) <= 16 && bytes.IndexByte([]byte(value.ValidityPeriod), 0) < 0 &&
		value.RegisteredDelivery == 1 && value.UserMessageReference != 0 &&
		(value.DataCoding == 0 || value.DataCoding == 1 || value.DataCoding == 8)
}
