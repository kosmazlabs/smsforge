package smpp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const (
	statusSubmitFailed uint32 = 0x00000045
	statusInvalidMsgID uint32 = 0x0000000c

	serverSystemID = "sms-platform"
)

var (
	errSessionClosed = errors.New("SMPP session closed")
	errUnbound       = errors.New("SMPP session unbound")
)

// Server owns the external SMPP listener and all connection lifecycles. The
// message application and database remain behind narrow ports, which keeps
// protocol parsing unable to bypass authorization or durable acceptance.
type Server struct {
	config     Config
	repository Repository
	submitter  Submitter
	inbound    InboundPayloadResolver
	logger     *slog.Logger

	listenerMu  sync.RWMutex
	listener    net.Listener
	ready       atomic.Bool
	draining    atomic.Bool
	active      sync.WaitGroup
	connections sync.Map
}

func NewServer(config Config, repository Repository, submitter Submitter, logger *slog.Logger) (*Server, error) {
	return newServer(config, repository, submitter, nil, logger)
}

func NewServerWithInboundResolver(config Config, repository Repository, submitter Submitter, inbound InboundPayloadResolver, logger *slog.Logger) (*Server, error) {
	return newServer(config, repository, submitter, inbound, logger)
}

func newServer(config Config, repository Repository, submitter Submitter, inbound InboundPayloadResolver, logger *slog.Logger) (*Server, error) {
	if err := config.Validate(); err != nil || repository == nil || submitter == nil {
		return nil, ErrInvalidConfig
	}
	if config.Environment != "local" && config.Environment != "ci" && inbound == nil {
		return nil, ErrInvalidConfig
	}
	if config.Environment != "local" && config.Environment != "ci" {
		if _, fixture := inbound.(*FixtureInboundPayloadResolver); fixture {
			return nil, ErrInvalidConfig
		}
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{config: config, repository: repository, submitter: submitter, inbound: inbound, logger: logger}, nil
}

// Address reports the bound address only after Run has opened the listener.
func (server *Server) Address() string {
	if server == nil {
		return ""
	}
	server.listenerMu.RLock()
	defer server.listenerMu.RUnlock()
	if server.listener == nil {
		return ""
	}
	return server.listener.Addr().String()
}

func (server *Server) Ready(ctx context.Context) error {
	if server == nil || ctx == nil || ctx.Err() != nil || !server.ready.Load() || server.draining.Load() {
		return ErrServerClosed
	}
	return nil
}

func (server *Server) Run(ctx context.Context) error {
	if server == nil || ctx == nil || ctx.Err() != nil {
		return ErrInvalidConfig
	}
	listener := server.preparedListener()
	if listener == nil {
		var err error
		listener, err = server.listen()
		if err != nil {
			return err
		}
	}
	server.listenerMu.Lock()
	server.listener = listener
	server.listenerMu.Unlock()
	server.ready.Store(true)

	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			server.draining.Store(true)
			server.ready.Store(false)
			_ = listener.Close()
		case <-stop:
		}
	}()
	defer close(stop)

	limit := make(chan struct{}, server.config.MaxConnections)
	var acceptErr error
	for {
		connection, currentErr := listener.Accept()
		if currentErr != nil {
			if ctx.Err() != nil || server.draining.Load() || errors.Is(currentErr, net.ErrClosed) {
				break
			}
			if temporary, ok := currentErr.(interface{ Temporary() bool }); ok && temporary.Temporary() {
				continue
			}
			acceptErr = currentErr
			break
		}
		select {
		case limit <- struct{}{}:
			server.active.Add(1)
			go func() {
				defer server.active.Done()
				defer func() { <-limit }()
				server.serveConnection(ctx, connection)
			}()
		default:
			_ = connection.Close()
		}
	}

	server.draining.Store(true)
	server.ready.Store(false)
	drained := make(chan struct{})
	go func() {
		server.active.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(server.config.DrainTimeout):
		server.closeConnections()
		<-drained
	}
	server.listenerMu.Lock()
	server.listener = nil
	server.listenerMu.Unlock()
	if acceptErr != nil {
		return acceptErr
	}
	return ctx.Err()
}

func (server *Server) listen() (net.Listener, error) {
	listener, err := net.Listen("tcp", server.config.Address)
	if err != nil {
		return nil, err
	}
	if server.config.AllowPlaintext {
		return listener, nil
	}
	certificate, err := tls.LoadX509KeyPair(server.config.TLSCertFile, server.config.TLSKeyFile)
	if err != nil {
		_ = listener.Close()
		return nil, ErrInvalidConfig
	}
	return tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}), nil
}

func (server *Server) closeConnections() {
	server.connections.Range(func(key, _ any) bool {
		if connection, ok := key.(net.Conn); ok {
			_ = connection.Close()
		}
		return true
	})
}

func (server *Server) serveConnection(ctx context.Context, connection net.Conn) {
	server.connections.Store(connection, struct{}{})
	defer server.connections.Delete(connection)
	connectionID, err := newUUID()
	if err != nil {
		_ = connection.Close()
		return
	}
	remoteIP := directRemoteIP(connection.RemoteAddr())
	if remoteIP == nil {
		_ = connection.Close()
		return
	}
	sessionContext, cancel := context.WithCancel(ctx)
	session := &session{
		server: server, connection: connection, connectionID: connectionID,
		remoteIP: append(net.IP(nil), remoteIP...), cancel: cancel,
		inFlight: make(map[uint32]struct{}), deliveries: make(map[uint32]Delivery),
		lastActivity: time.Now().UTC(), nextServerSequence: 1,
	}
	server.logger.Info("SMPP connection opened", "connection_id", connectionID)
	err = session.run(sessionContext)
	session.close()
	if err != nil && !errors.Is(err, errUnbound) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
		server.logger.Warn("SMPP connection closed", "connection_id", connectionID, "reason", canonicalLogReason(err))
	} else {
		server.logger.Info("SMPP connection closed", "connection_id", connectionID)
	}
}

type session struct {
	server       *Server
	connection   net.Conn
	connectionID string
	remoteIP     net.IP
	cancel       context.CancelFunc

	writeMu            sync.Mutex
	mu                 sync.Mutex
	bound              bool
	principal          Principal
	inFlight           map[uint32]struct{}
	deliveries         map[uint32]Delivery
	lastActivity       time.Time
	pendingEnquire     uint32
	enquireSentAt      time.Time
	nextServerSequence uint32
	tokens             float64
	lastRefill         time.Time

	work      sync.WaitGroup
	closeOnce sync.Once
}

func (current *session) run(ctx context.Context) error {
	for {
		initialWait := current.server.config.ReadTimeout
		current.mu.Lock()
		if current.bound {
			if current.pendingEnquire != 0 {
				initialWait = current.server.config.EnquireTimeout
			} else {
				initialWait = current.server.config.EnquireInterval
			}
		}
		current.mu.Unlock()
		reader := &deadlinePDUReader{connection: current.connection, initialWait: initialWait, partialWait: current.server.config.ReadTimeout}
		pdu, err := ReadPDU(reader, current.server.config.MaxPDUBytes)
		if err != nil {
			if timeoutError(err) && !reader.started && current.isBound() {
				if err := current.onIdle(); err != nil {
					return err
				}
				continue
			}
			return err
		}
		if pdu.Sequence == 0 {
			if err := current.write(EmptyResponse(CommandGenericNACK, StatusInvalidSequence, 1)); err != nil {
				return err
			}
			continue
		}
		current.mu.Lock()
		current.lastActivity = time.Now().UTC()
		current.mu.Unlock()
		switch pdu.CommandID {
		case CommandBindTransmitter, CommandBindTransceiver:
			if err := current.handleBind(ctx, pdu); err != nil {
				return err
			}
		case CommandSubmitSM:
			if err := current.handleSubmit(ctx, pdu); err != nil {
				return err
			}
		case CommandDeliverSMResp:
			if err := current.handleDeliveryResponse(ctx, pdu); err != nil {
				return err
			}
		case CommandEnquireLink:
			if err := current.write(EmptyResponse(CommandEnquireLinkResp, StatusOK, pdu.Sequence)); err != nil {
				return err
			}
		case CommandEnquireLinkResp:
			if !current.acceptEnquireResponse(pdu) {
				if err := current.write(EmptyResponse(CommandGenericNACK, StatusInvalidSequence, pdu.Sequence)); err != nil {
					return err
				}
			}
		case CommandUnbind:
			if err := current.write(EmptyResponse(CommandUnbindResp, StatusOK, pdu.Sequence)); err != nil {
				return err
			}
			return errUnbound
		default:
			if err := current.write(EmptyResponse(CommandGenericNACK, StatusInvalidCommandID, pdu.Sequence)); err != nil {
				return err
			}
		}
	}
}

func (current *session) handleBind(ctx context.Context, pdu PDU) error {
	responseID := CommandBindTransmitterResp
	mode := BindTransmitter
	if pdu.CommandID == CommandBindTransceiver {
		responseID = CommandBindTransceiverResp
		mode = BindTransceiver
	}
	if pdu.CommandStatus != StatusOK {
		return current.writeStatus(responseID, StatusBindFailed, pdu.Sequence, "")
	}
	current.mu.Lock()
	alreadyBound := current.bound
	current.mu.Unlock()
	if alreadyBound {
		return current.writeStatus(responseID, StatusAlreadyBound, pdu.Sequence, "")
	}
	bind, err := ParseBind(pdu.Body)
	zero(pdu.Body)
	if err != nil || bind.InterfaceVersion < 0x34 {
		zero(bind.Password)
		_ = current.writeStatus(responseID, StatusBindFailed, pdu.Sequence, "")
		return ErrAuthentication
	}
	password := append([]byte(nil), bind.Password...)
	zero(bind.Password)
	operationContext, cancel := context.WithTimeout(ctx, current.server.config.OperationTimeout)
	defer cancel()
	principal, authenticated, err := func() (Principal, bool, error) {
		defer zero(password)
		return current.server.repository.Bind(operationContext, BindRequest{
			DeploymentID: current.server.config.DeploymentID, ConnectionID: current.connectionID,
			SystemID: bind.SystemID, Password: password, RemoteIP: append(net.IP(nil), current.remoteIP...), Mode: mode,
		})
	}()
	if err != nil || !authenticated || !validPrincipal(principal, current.server.config.DeploymentID, current.connectionID, mode) {
		_ = current.writeStatus(responseID, StatusBindFailed, pdu.Sequence, "")
		if err != nil {
			return ErrRepository
		}
		return ErrAuthentication
	}
	current.mu.Lock()
	current.bound = true
	current.principal = principal
	current.tokens = math.Max(1, float64(principal.TPS))
	current.lastRefill = time.Now().UTC()
	current.lastActivity = current.lastRefill
	current.mu.Unlock()
	if err := current.writeStatus(responseID, StatusOK, pdu.Sequence, serverSystemID); err != nil {
		return err
	}
	current.work.Add(1)
	go func() {
		defer current.work.Done()
		current.renewLoop(ctx)
	}()
	if mode == BindTransceiver {
		current.work.Add(1)
		go func() {
			defer current.work.Done()
			current.deliveryLoop(ctx)
		}()
	}
	return nil
}

func (current *session) handleSubmit(ctx context.Context, pdu PDU) error {
	if pdu.CommandStatus != StatusOK || !current.isBound() {
		return current.writeStatus(CommandSubmitSMResp, StatusInvalidBindState, pdu.Sequence, "")
	}
	reservation := current.reserve(pdu.Sequence)
	if reservation != StatusOK {
		return current.writeStatus(CommandSubmitSMResp, reservation, pdu.Sequence, "")
	}
	current.work.Add(1)
	go func() {
		defer current.work.Done()
		defer current.release(pdu.Sequence)
		current.processSubmit(ctx, pdu)
	}()
	return nil
}

func (current *session) processSubmit(parent context.Context, pdu PDU) {
	parsed, err := ParseSubmit(pdu.Body)
	if err != nil {
		status := StatusInvalidCommandLen
		if errors.Is(err, ErrPDUTooLarge) {
			status = StatusMessageQueueFull
		}
		_ = current.writeStatus(CommandSubmitSMResp, status, pdu.Sequence, "")
		return
	}
	if parsed.ESMClass&0x40 != 0 || parsed.ScheduleDeliveryTime != "" || parsed.ReplaceIfPresent != 0 || parsed.SourceAddress == "" || parsed.DestinationAddress == "" {
		_ = current.writeStatus(CommandSubmitSMResp, StatusInvalidCommandLen, pdu.Sequence, "")
		return
	}
	class, ok := messageClass(parsed.ServiceType)
	if !ok {
		_ = current.writeStatus(CommandSubmitSMResp, StatusInvalidCommandLen, pdu.Sequence, "")
		return
	}
	principal, ok := current.currentPrincipal()
	if !ok {
		_ = current.writeStatus(CommandSubmitSMResp, StatusInvalidBindState, pdu.Sequence, "")
		return
	}
	operationContext, cancel := context.WithTimeout(context.WithoutCancel(parent), current.server.config.OperationTimeout)
	defer cancel()
	authorization, authorized, err := current.server.repository.AuthorizeSubmit(operationContext, principal, parsed.SourceAddress, class)
	if err != nil {
		_ = current.writeStatus(CommandSubmitSMResp, StatusSystemError, pdu.Sequence, "")
		return
	}
	if !authorized || !validUUID(authorization.HeaderID) || !validUUID(authorization.BrandID) {
		_ = current.writeStatus(CommandSubmitSMResp, StatusInvalidSource, pdu.Sequence, "")
		return
	}
	body, err := DecodeMessage(parsed.DataCoding, parsed.ShortMessage)
	if err != nil {
		status := StatusInvalidDataCoding
		if errors.Is(err, ErrMalformedPDU) {
			status = StatusInvalidCommandLen
		}
		_ = current.writeStatus(CommandSubmitSMResp, status, pdu.Sequence, "")
		return
	}
	requestID, err := newUUID()
	if err != nil {
		_ = current.writeStatus(CommandSubmitSMResp, StatusSystemError, pdu.Sequence, "")
		return
	}
	// SMPP v3.4 user_message_reference (TLV 0x0204) is a 16-bit value (0..65535)
	// that wraps rapidly on active ESMEs inside the 30+ day idempotency window.
	// Always scope idempotency to the bind connection and PDU sequence so
	// wrapped 16-bit references never collide with or reject newer traffic.
	idempotency := fmt.Sprintf("smpp:%s:%s:%d", principal.CredentialID, current.connectionID, pdu.Sequence)
	if parsed.UserMessageReference != nil {
		idempotency = fmt.Sprintf("smpp:%s:%s:%d:ref:%d", principal.CredentialID, current.connectionID, pdu.Sequence, *parsed.UserMessageReference)
	}
	externalID := idempotency
	response, _, err := current.server.submitter.Submit(operationContext, worker.SubmitCommand{
		Endpoint: "smpp",
		Identity: worker.Identity{DeploymentID: principal.DeploymentID, TenantID: principal.TenantID,
			PrincipalID: principal.PrincipalID, RequestID: requestID},
		IdempotencyKey: idempotency,
		Submission: worker.Submission{
			BrandID: authorization.BrandID, HeaderID: authorization.HeaderID, MessageClass: class,
			Body: body, Recipients: []worker.RecipientInput{{MSISDN: parsed.DestinationAddress, ExternalID: &externalID}},
		},
	})
	if err != nil {
		_ = current.writeStatus(CommandSubmitSMResp, applicationStatus(err), pdu.Sequence, "")
		return
	}
	messageID, ok := acceptedMessageID(response)
	if !ok {
		_ = current.writeStatus(CommandSubmitSMResp, StatusSystemError, pdu.Sequence, "")
		return
	}
	if err := current.server.repository.RecordSubmission(operationContext, principal, messageID, parsed.RegisteredDelivery&0x01 != 0); err != nil {
		_ = current.writeStatus(CommandSubmitSMResp, StatusSystemError, pdu.Sequence, "")
		return
	}
	_ = current.writeStatus(CommandSubmitSMResp, StatusOK, pdu.Sequence, messageID)
}

func (current *session) deliveryLoop(ctx context.Context) {
	ticker := time.NewTicker(current.server.config.DeliveryPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		principal, ok := current.currentPrincipal()
		if !ok || principal.Mode != BindTransceiver || !current.deliveryCapacity(principal.Window) {
			continue
		}
		sequence := current.serverSequence()
		operationContext, cancel := context.WithTimeout(ctx, current.server.config.OperationTimeout)
		delivery, found, err := current.server.repository.ClaimDelivery(operationContext, principal, sequence)
		cancel()
		if err != nil || !found {
			continue
		}
		if !validDelivery(delivery, sequence) {
			current.nackDelivery(principal, delivery, sequence)
			continue
		}
		current.mu.Lock()
		current.deliveries[sequence] = delivery
		current.mu.Unlock()
		pdu, encodeErr := current.encodeDelivery(ctx, principal, delivery, sequence)
		if encodeErr != nil || current.write(pdu) != nil {
			current.mu.Lock()
			delete(current.deliveries, sequence)
			current.mu.Unlock()
			current.nackDelivery(principal, delivery, sequence)
			if encodeErr == nil {
				zeroPDU(&pdu)
				return
			}
		}
		zeroPDU(&pdu)
	}
}

func (current *session) encodeDelivery(ctx context.Context, principal Principal, delivery Delivery, sequence uint32) (PDU, error) {
	if delivery.Kind == "" || delivery.Kind == DeliveryReceipt {
		state, textStatus := deliveryState(delivery.CanonicalStatus)
		return EncodeDelivery(DeliveryPDU{
			Sequence: sequence, MessageID: delivery.MessageID, DestinationAddr: delivery.SourceAddress,
			State: state, ReceiptText: "id:" + delivery.MessageID + " stat:" + textStatus + " err:000",
		})
	}
	if delivery.Kind != DeliveryInbound || current.server.inbound == nil {
		return PDU{}, ErrRepository
	}
	operationContext, cancel := context.WithTimeout(ctx, current.server.config.OperationTimeout)
	defer cancel()
	payload, err := current.server.inbound.ResolveInbound(operationContext, principal, delivery)
	if err != nil {
		zeroInboundPayload(&payload)
		return PDU{}, ErrRepository
	}
	pdu, err := EncodeInboundDelivery(InboundDeliveryPDU{
		Sequence: sequence, SourceAddress: payload.SourceAddress,
		DestinationAddr: delivery.SourceAddress, ShortMessage: payload.Body,
		DataCoding: payload.DataCoding,
	})
	zeroInboundPayload(&payload)
	return pdu, err
}

func (current *session) handleDeliveryResponse(ctx context.Context, pdu PDU) error {
	principal, ok := current.currentPrincipal()
	if !ok || principal.Mode != BindTransceiver {
		return current.write(EmptyResponse(CommandGenericNACK, StatusInvalidBindState, pdu.Sequence))
	}
	current.mu.Lock()
	delivery, found := current.deliveries[pdu.Sequence]
	if found {
		delete(current.deliveries, pdu.Sequence)
	}
	current.mu.Unlock()
	if !found {
		return current.write(EmptyResponse(CommandGenericNACK, StatusInvalidSequence, pdu.Sequence))
	}
	operationContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), current.server.config.OperationTimeout)
	defer cancel()
	if err := current.server.repository.SettleDelivery(operationContext, principal, delivery, pdu.CommandStatus == StatusOK, pdu.Sequence); err != nil {
		return ErrRepository
	}
	return nil
}

func (current *session) onIdle() error {
	now := time.Now().UTC()
	current.mu.Lock()
	if current.pendingEnquire != 0 {
		if now.Sub(current.enquireSentAt) >= current.server.config.EnquireTimeout {
			current.mu.Unlock()
			return errSessionClosed
		}
		current.mu.Unlock()
		return nil
	}
	if now.Sub(current.lastActivity) >= current.server.config.IdleTimeout {
		current.mu.Unlock()
		return errSessionClosed
	}
	sequence := current.nextSequenceLocked()
	current.pendingEnquire = sequence
	current.enquireSentAt = now
	current.mu.Unlock()
	return current.write(EmptyResponse(CommandEnquireLink, StatusOK, sequence))
}

func (current *session) acceptEnquireResponse(pdu PDU) bool {
	current.mu.Lock()
	defer current.mu.Unlock()
	if pdu.CommandStatus != StatusOK || current.pendingEnquire == 0 || current.pendingEnquire != pdu.Sequence {
		return false
	}
	current.pendingEnquire = 0
	current.enquireSentAt = time.Time{}
	return true
}

func (current *session) reserve(sequence uint32) uint32 {
	current.mu.Lock()
	defer current.mu.Unlock()
	if !current.bound {
		return StatusInvalidBindState
	}
	if _, duplicate := current.inFlight[sequence]; duplicate {
		return StatusInvalidSequence
	}
	if uint32(len(current.inFlight)) >= current.principal.Window {
		return StatusMessageQueueFull
	}
	now := time.Now().UTC()
	elapsed := now.Sub(current.lastRefill).Seconds()
	current.tokens = math.Min(float64(current.principal.TPS), current.tokens+elapsed*float64(current.principal.TPS))
	current.lastRefill = now
	if current.tokens < 1 {
		return StatusThrottled
	}
	current.tokens--
	current.inFlight[sequence] = struct{}{}
	return StatusOK
}

func (current *session) release(sequence uint32) {
	current.mu.Lock()
	delete(current.inFlight, sequence)
	current.mu.Unlock()
}

func (current *session) currentPrincipal() (Principal, bool) {
	current.mu.Lock()
	defer current.mu.Unlock()
	return current.principal, current.bound
}

func (current *session) isBound() bool {
	current.mu.Lock()
	defer current.mu.Unlock()
	return current.bound
}

func (current *session) deliveryCapacity(window uint32) bool {
	current.mu.Lock()
	defer current.mu.Unlock()
	return uint32(len(current.deliveries)) < window
}

func (current *session) serverSequence() uint32 {
	current.mu.Lock()
	defer current.mu.Unlock()
	return current.nextSequenceLocked()
}

func (current *session) nextSequenceLocked() uint32 {
	result := current.nextServerSequence
	current.nextServerSequence++
	if result == 0 {
		result = current.nextServerSequence
		current.nextServerSequence++
	}
	if current.nextServerSequence == 0 {
		current.nextServerSequence = 1
	}
	return result
}

func (current *session) writeStatus(command, status, sequence uint32, value string) error {
	pdu, err := Response(command, status, sequence, value)
	if err != nil {
		return err
	}
	return current.write(pdu)
}

func (current *session) write(pdu PDU) error {
	current.writeMu.Lock()
	defer current.writeMu.Unlock()
	if err := current.connection.SetWriteDeadline(time.Now().Add(current.server.config.WriteTimeout)); err != nil {
		return err
	}
	return WritePDU(current.connection, pdu, current.server.config.MaxPDUBytes)
}

func (current *session) close() {
	current.closeOnce.Do(func() {
		current.cancel()
		_ = current.connection.Close()
		current.work.Wait()
		principal, bound := current.currentPrincipal()
		if !bound {
			return
		}
		cleanupContext, cancel := context.WithTimeout(context.Background(), current.server.config.OperationTimeout)
		defer cancel()
		current.mu.Lock()
		pending := make([]struct {
			sequence uint32
			delivery Delivery
		}, 0, len(current.deliveries))
		for sequence, delivery := range current.deliveries {
			pending = append(pending, struct {
				sequence uint32
				delivery Delivery
			}{sequence, delivery})
		}
		current.deliveries = make(map[uint32]Delivery)
		current.mu.Unlock()
		for _, item := range pending {
			_ = current.server.repository.SettleDelivery(cleanupContext, principal, item.delivery, false, item.sequence)
		}
		_ = current.server.repository.CloseBind(cleanupContext, principal)
	})
}

func (current *session) nackDelivery(principal Principal, delivery Delivery, sequence uint32) {
	operationContext, cancel := context.WithTimeout(context.Background(), current.server.config.OperationTimeout)
	defer cancel()
	_ = current.server.repository.SettleDelivery(operationContext, principal, delivery, false, sequence)
}

type deadlinePDUReader struct {
	connection  net.Conn
	initialWait time.Duration
	partialWait time.Duration
	started     bool
	initialized bool
}

func (reader *deadlinePDUReader) Read(target []byte) (int, error) {
	if !reader.initialized {
		reader.initialized = true
		if err := reader.connection.SetReadDeadline(time.Now().Add(reader.initialWait)); err != nil {
			return 0, err
		}
	}
	count, err := reader.connection.Read(target)
	if count > 0 && !reader.started {
		reader.started = true
		if deadlineErr := reader.connection.SetReadDeadline(time.Now().Add(reader.partialWait)); deadlineErr != nil {
			return count, deadlineErr
		}
	}
	return count, err
}

func timeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func directRemoteIP(address net.Addr) net.IP {
	if address == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}

func validPrincipal(principal Principal, deploymentID, connectionID string, mode BindMode) bool {
	if principal.DeploymentID != deploymentID || principal.ConnectionID != connectionID || principal.Mode != mode ||
		!validUUID(principal.TenantID) || !validUUID(principal.PrincipalID) || !validUUID(principal.CredentialID) ||
		!validUUID(principal.BrandID) || principal.TPS < 1 || principal.TPS > 100000 ||
		principal.Window < 1 || principal.Window > 10000 || principal.LeaseUntil.Before(time.Now().UTC()) ||
		len(principal.AllowedClasses) < 1 || len(principal.AllowedClasses) > 3 {
		return false
	}
	seen := make(map[string]struct{}, len(principal.AllowedClasses))
	for _, class := range principal.AllowedClasses {
		if class != "commercial" && class != "transactional" && class != "otp" {
			return false
		}
		if _, duplicate := seen[class]; duplicate {
			return false
		}
		seen[class] = struct{}{}
	}
	return true
}

func validDelivery(delivery Delivery, sequence uint32) bool {
	if !validUUID(delivery.EventID) || delivery.Sequence != sequence || delivery.AttemptCount < 1 ||
		delivery.AttemptCount > 100 || !delivery.ProviderOccurredAt.After(time.Unix(0, 0)) ||
		len(delivery.SourceAddress) < 2 || len(delivery.SourceAddress) > 20 {
		return false
	}
	if delivery.Kind == "" || delivery.Kind == DeliveryReceipt {
		_, known := deliveryState(delivery.CanonicalStatus)
		return known != "UNKNOWN" && validUUID(delivery.MessageID) &&
			delivery.EncryptedSourceRef == "" && delivery.EncryptedBodyRef == "" && delivery.InboundAction == ""
	}
	return delivery.Kind == DeliveryInbound && delivery.MessageID == "" && delivery.CanonicalStatus == "" &&
		reference(delivery.EncryptedSourceRef) && reference(delivery.EncryptedBodyRef) &&
		(delivery.InboundAction == "message" || delivery.InboundAction == "ret")
}

func reference(value string) bool {
	return len(value) >= 9 && len(value) <= 512 &&
		(strings.HasPrefix(value, "enc://") || strings.HasPrefix(value, "vault://")) &&
		!strings.ContainsAny(value, " \t\r\n\x00")
}

func zeroInboundPayload(payload *InboundPayload) {
	if payload == nil {
		return
	}
	for index := range payload.SourceAddress {
		payload.SourceAddress[index] = 0
	}
	for index := range payload.Body {
		payload.Body[index] = 0
	}
	payload.SourceAddress = nil
	payload.Body = nil
}

func zeroPDU(pdu *PDU) {
	if pdu == nil {
		return
	}
	for index := range pdu.Body {
		pdu.Body[index] = 0
	}
	pdu.Body = nil
}

func deliveryState(canonical string) (byte, string) {
	switch canonical {
	case "DELIVERED":
		return 2, "DELIVRD"
	case "EXPIRED":
		return 3, "EXPIRED"
	case "UNDELIVERED":
		return 5, "UNDELIV"
	case "REJECTED_BY_PROVIDER":
		return 8, "REJECTD"
	default:
		return 0, "UNKNOWN"
	}
}

func messageClass(serviceType string) (string, bool) {
	switch strings.ToLower(serviceType) {
	case "", "commercial":
		return "commercial", true
	case "transactional", "trx":
		return "transactional", true
	case "otp":
		return "otp", true
	default:
		return "", false
	}
}

func acceptedMessageID(response worker.Response) (string, bool) {
	if response.AcceptedCount != 1 || response.RejectedCount != 0 || len(response.Items) != 1 ||
		response.Items[0].Status != "accepted" || response.Items[0].MessageID == nil || !validUUID(*response.Items[0].MessageID) {
		return "", false
	}
	return *response.Items[0].MessageID, true
}

func applicationStatus(err error) uint32 {
	switch {
	case worker.IsSendGateDenial(err):
		return StatusInvalidSource
	case errors.Is(err, worker.ErrSendGateUnavailable):
		return StatusSystemError
	case errors.Is(err, worker.ErrInvalidRequest), errors.Is(err, worker.ErrNoEligibleRecipient):
		return StatusInvalidDest
	case errors.Is(err, worker.ErrInsufficientBalance):
		return StatusMessageQueueFull
	case errors.Is(err, worker.ErrIdempotencyConflict):
		return statusInvalidMsgID
	case errors.Is(err, worker.ErrIdempotencyPending):
		return StatusThrottled
	case errors.Is(err, worker.ErrUnavailable):
		return StatusSystemError
	default:
		return statusSubmitFailed
	}
}

func newUUID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}

func canonicalLogReason(err error) string {
	switch {
	case errors.Is(err, ErrAuthentication):
		return "AUTHENTICATION_FAILED"
	case errors.Is(err, ErrRepository):
		return "REPOSITORY_UNAVAILABLE"
	case errors.Is(err, ErrPDUTooLarge):
		return "PDU_TOO_LARGE"
	case errors.Is(err, ErrMalformedPDU):
		return "MALFORMED_PDU"
	case timeoutError(err):
		return "TRANSPORT_TIMEOUT"
	default:
		return "CONNECTION_CLOSED"
	}
}
