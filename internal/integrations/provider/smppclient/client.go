package smppclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kosmazlabs/smsforge/internal/smpp"
)

var (
	ErrInvalidConfig  = errors.New("smpp client: invalid configuration")
	ErrInvalidRequest = errors.New("smpp client: invalid request")
)

type Failure string

const (
	FailureBeforeWrite Failure = "before_write"
	FailureAmbiguous   Failure = "ambiguous"
	FailureCredential  Failure = "credential"
	FailureAuth        Failure = "authentication"
	FailureThrottled   Failure = "throttled"
	FailureProtocol    Failure = "protocol"
)

// Error contains policy-relevant failure metadata only. Its Error string never
// wraps a network, TLS, provider, or secret error that could expose details.
type Error struct {
	Failure    Failure
	RetryAfter time.Duration
}

func (failure *Error) Error() string {
	if failure == nil {
		return ""
	}
	return "smpp client: " + string(failure.Failure)
}

// SecretProvider resolves logical Vault/projected-secret references. Returned
// slices must be fresh; the client zeroes them immediately after bind encoding.
type SecretProvider interface {
	ReadSecret(context.Context, string) ([]byte, error)
}

// InboundHandler must synchronously encrypt/persist the ephemeral deliver_sm
// body and must neither retain nor log it. The slice is zeroed after return.
type InboundHandler interface {
	HandleDelivery(context.Context, InboundPDU) error
}

// InboundSessionID is a non-secret, cryptographically random identifier scoped
// to one bound transport session. It lets MO consumers distinguish legitimate
// repeated payloads without treating the identifier as authentication material.
type InboundSessionID [16]byte

type InboundPDU struct {
	SessionID InboundSessionID
	Sequence  uint32
	Body      []byte
}

type Config struct {
	Endpoint          string
	AllowedEndpoints  []string
	Production        bool
	TLS               bool
	AllowLocalFixture bool
	ServerName        string
	RootCAs           *x509.CertPool

	SystemIDRef string
	PasswordRef string
	SystemType  string
	BindTON     byte
	BindNPI     byte

	MaxPDUBytes     uint32
	MaxPayloadBytes int
	InitialWindow   uint32
	MaxWindow       uint32
	MaxTPS          uint32

	DialTimeout      time.Duration
	OperationTimeout time.Duration
	EnquireInterval  time.Duration
	EnquireTimeout   time.Duration
	ReconnectMin     time.Duration
	ReconnectMax     time.Duration
	ThrottleDelay    time.Duration

	Secrets SecretProvider
	Inbound InboundHandler
	Now     func() time.Time
}

type Stats struct {
	Connected       bool
	CurrentWindow   uint32
	Inflight        uint32
	AvailableWindow uint32
	EffectiveTPS    uint32
	LastActivity    time.Time
	CircuitOpen     bool
}

type Client struct {
	config    Config
	lifecycle context.Context
	stop      context.CancelFunc

	connectMu sync.Mutex
	mu        sync.RWMutex
	session   *session
	closed    bool
	retryAt   time.Time
	backoff   time.Duration
	authOpen  bool

	sequence      atomic.Uint32
	currentWindow atomic.Uint32
	inflight      atomic.Uint32
	throttleUntil atomic.Int64

	rateMu       sync.Mutex
	nextSend     time.Time
	effectiveTPS *effectiveTPSLimiter
	rateNow      func() time.Time
	rateWait     func(context.Context, time.Duration) error

	reconnectWake   chan struct{}
	reconnectWG     sync.WaitGroup
	reconnectJitter func(time.Duration) time.Duration
}

type session struct {
	owner     *Client
	conn      net.Conn
	inboundID InboundSessionID

	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[uint32]chan pduResult
	closed  bool

	done      chan struct{}
	closeOnce sync.Once
	lastNanos atomic.Int64
}

type pduResult struct {
	pdu smpp.PDU
	err *Error
}

func New(config Config) (*Client, error) {
	config = withDefaults(config)
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	config.AllowedEndpoints = append([]string(nil), config.AllowedEndpoints...)
	if config.RootCAs != nil {
		config.RootCAs = config.RootCAs.Clone()
	}
	limiter := newEffectiveTPSLimiter(config.MaxTPS)
	if limiter == nil {
		return nil, ErrInvalidConfig
	}
	lifecycle, stop := context.WithCancel(context.Background())
	client := &Client{
		config: config, backoff: config.ReconnectMin,
		effectiveTPS: limiter, rateNow: time.Now, rateWait: waitRateDelay,
		lifecycle: lifecycle, stop: stop, reconnectWake: make(chan struct{}, 1),
		reconnectJitter: cryptoReconnectJitter,
	}
	client.currentWindow.Store(config.InitialWindow)
	client.reconnectWG.Add(1)
	go client.reconnectLoop()
	return client, nil
}

func withDefaults(config Config) Config {
	if config.MaxPDUBytes == 0 {
		config.MaxPDUBytes = smpp.DefaultMaxPDUBytes
	}
	if config.MaxPayloadBytes == 0 {
		config.MaxPayloadBytes = 4096
	}
	if config.InitialWindow == 0 {
		config.InitialWindow = 20
	}
	if config.MaxWindow == 0 {
		config.MaxWindow = 32
	}
	if config.MaxTPS == 0 {
		config.MaxTPS = 100
	}
	if config.DialTimeout == 0 {
		config.DialTimeout = 5 * time.Second
	}
	if config.OperationTimeout == 0 {
		config.OperationTimeout = 10 * time.Second
	}
	if config.EnquireInterval == 0 {
		config.EnquireInterval = 30 * time.Second
	}
	if config.EnquireTimeout == 0 {
		config.EnquireTimeout = 10 * time.Second
	}
	if config.ReconnectMin == 0 {
		config.ReconnectMin = time.Second
	}
	if config.ReconnectMax == 0 {
		config.ReconnectMax = 60 * time.Second
	}
	if config.ThrottleDelay == 0 {
		config.ThrottleDelay = time.Second
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return config
}

func validateConfig(config Config) error {
	endpoint, host, err := canonicalEndpoint(config.Endpoint)
	if err != nil || config.Secrets == nil || !safeSecretRef(config.SystemIDRef) ||
		!safeSecretRef(config.PasswordRef) || len(config.SystemType) > 12 || strings.IndexByte(config.SystemType, 0) >= 0 ||
		config.MaxPDUBytes < smpp.HeaderLength || config.MaxPDUBytes > smpp.DefaultMaxPDUBytes ||
		config.MaxPayloadBytes < 1 || config.MaxPayloadBytes > 32*1024 ||
		config.InitialWindow < 1 || config.MaxWindow < config.InitialWindow || config.MaxWindow > 4096 ||
		config.MaxTPS < 1 || config.MaxTPS > 100_000 ||
		!bounded(config.DialTimeout, 10*time.Millisecond, 30*time.Second) ||
		!bounded(config.OperationTimeout, 10*time.Millisecond, time.Minute) ||
		!bounded(config.EnquireInterval, 20*time.Millisecond, 10*time.Minute) ||
		!bounded(config.EnquireTimeout, 10*time.Millisecond, time.Minute) || config.EnquireTimeout >= config.EnquireInterval ||
		!bounded(config.ReconnectMin, 10*time.Millisecond, time.Minute) ||
		config.ReconnectMax < config.ReconnectMin || config.ReconnectMax > 5*time.Minute ||
		!bounded(config.ThrottleDelay, 10*time.Millisecond, time.Minute) {
		return ErrInvalidConfig
	}
	allowed := false
	seen := make(map[string]struct{}, len(config.AllowedEndpoints))
	for _, candidate := range config.AllowedEndpoints {
		canonical, _, candidateErr := canonicalEndpoint(candidate)
		if candidateErr != nil || canonical != candidate {
			return ErrInvalidConfig
		}
		if _, duplicate := seen[canonical]; duplicate {
			return ErrInvalidConfig
		}
		seen[canonical] = struct{}{}
		allowed = allowed || canonical == endpoint
	}
	if !allowed || endpoint != config.Endpoint {
		return ErrInvalidConfig
	}
	loopback := isLoopbackHost(host)
	if config.Production {
		if !config.TLS || config.AllowLocalFixture || loopback || config.EnquireInterval < 5*time.Second {
			return ErrInvalidConfig
		}
	} else if loopback {
		if !config.AllowLocalFixture {
			return ErrInvalidConfig
		}
	} else if !config.TLS {
		return ErrInvalidConfig
	}
	if config.TLS {
		serverName := config.ServerName
		if serverName == "" {
			serverName = host
		}
		if strings.TrimSpace(serverName) != serverName || serverName == "" || strings.ContainsAny(serverName, "\x00\r\n/") {
			return ErrInvalidConfig
		}
	} else if !config.AllowLocalFixture || !loopback || config.ServerName != "" || config.RootCAs != nil {
		return ErrInvalidConfig
	}
	return nil
}

func (client *Client) Submit(ctx context.Context, request SubmitRequest) (SubmitResponse, error) {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return SubmitResponse{}, ErrInvalidRequest
	}
	body, err := encodeSubmit(request, client.config.MaxPayloadBytes)
	if err != nil {
		return SubmitResponse{}, err
	}
	defer zero(body)
	if err := client.waitRate(ctx); err != nil {
		return SubmitResponse{}, err
	}
	if err := client.acquire(ctx); err != nil {
		return SubmitResponse{}, err
	}
	defer client.inflight.Add(^uint32(0))

	current, err := client.ensureSession(ctx)
	if err != nil {
		return SubmitResponse{}, err
	}
	requestContext, cancel := context.WithTimeout(ctx, client.config.OperationTimeout)
	defer cancel()
	pdu, failure := current.roundTrip(requestContext, smpp.PDU{
		CommandID: commandSubmitSM, Sequence: client.nextSequence(), Body: body,
	})
	if failure != nil {
		return SubmitResponse{}, failure
	}
	defer zero(pdu.Body)
	response, parseErr := parseSubmitResponse(pdu)
	if parseErr != nil {
		current.close(&Error{Failure: FailureProtocol})
		return SubmitResponse{}, &Error{Failure: FailureAmbiguous}
	}
	client.observeSubmitStatus(response.Status)
	return response, nil
}

func (client *Client) Ping(ctx context.Context) (time.Duration, error) {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return 0, ErrInvalidRequest
	}
	started := time.Now()
	current, err := client.ensureSession(ctx)
	if err != nil {
		return 0, err
	}
	requestContext, cancel := context.WithTimeout(ctx, client.config.EnquireTimeout)
	defer cancel()
	pdu, failure := current.roundTrip(requestContext, smpp.PDU{
		CommandID: commandEnquireLink, Sequence: client.nextSequence(),
	})
	if failure != nil {
		return 0, failure
	}
	defer zero(pdu.Body)
	if pdu.CommandID != commandEnquireLinkResp || pdu.CommandStatus != StatusOK || len(pdu.Body) != 0 {
		current.close(&Error{Failure: FailureProtocol})
		return 0, &Error{Failure: FailureProtocol}
	}
	return time.Since(started), nil
}

func (client *Client) Stats() Stats {
	if client == nil {
		return Stats{CircuitOpen: true}
	}
	client.mu.RLock()
	current, authOpen, closed := client.session, client.authOpen, client.closed
	client.mu.RUnlock()
	window, inflight := client.currentWindow.Load(), client.inflight.Load()
	available := uint32(0)
	if window > inflight {
		available = window - inflight
	}
	stats := Stats{
		CurrentWindow: window, Inflight: inflight, AvailableWindow: available,
		EffectiveTPS: client.effectiveTPS.Current(), CircuitOpen: authOpen || closed,
	}
	if current != nil && current.alive() {
		stats.Connected = true
		stats.LastActivity = time.Unix(0, current.lastNanos.Load()).UTC()
	}
	return stats
}

func (client *Client) Close() error {
	if client == nil {
		return nil
	}
	client.mu.Lock()
	if client.closed {
		client.mu.Unlock()
		return nil
	}
	client.closed = true
	current := client.session
	client.session = nil
	client.mu.Unlock()
	client.stop()
	if current != nil {
		current.bestEffortUnbind(client.nextSequence(), client.config.MaxPDUBytes, client.config.OperationTimeout)
		current.close(&Error{Failure: FailureBeforeWrite})
	}
	client.reconnectWG.Wait()
	return nil
}

func (client *Client) ensureSession(ctx context.Context) (*session, error) {
	client.mu.RLock()
	current, closed := client.session, client.closed
	client.mu.RUnlock()
	if closed {
		return nil, &Error{Failure: FailureBeforeWrite}
	}
	if current != nil && current.alive() {
		return current, nil
	}
	client.connectMu.Lock()
	defer client.connectMu.Unlock()
	client.mu.RLock()
	current, closed = client.session, client.closed
	retryAt := client.retryAt
	client.mu.RUnlock()
	if closed {
		return nil, &Error{Failure: FailureBeforeWrite}
	}
	if current != nil && current.alive() {
		return current, nil
	}
	if delay := time.Until(retryAt); delay > 0 {
		return nil, &Error{Failure: FailureBeforeWrite, RetryAfter: minDuration(delay, client.config.ReconnectMax)}
	}
	created, err := client.connect(ctx)
	if err != nil {
		client.recordConnectFailure(err)
		return nil, err
	}
	client.mu.Lock()
	if client.closed {
		client.mu.Unlock()
		created.close(&Error{Failure: FailureBeforeWrite})
		return nil, &Error{Failure: FailureBeforeWrite}
	}
	client.session = created
	client.retryAt = time.Time{}
	client.backoff = client.config.ReconnectMin
	client.authOpen = false
	client.mu.Unlock()
	go created.readLoop()
	go created.enquireLoop()
	return created, nil
}

func (client *Client) connect(ctx context.Context) (*session, error) {
	dialContext, cancel := context.WithTimeout(ctx, client.config.DialTimeout)
	defer cancel()
	raw, err := (&net.Dialer{Timeout: client.config.DialTimeout, KeepAlive: 30 * time.Second}).DialContext(dialContext, "tcp", client.config.Endpoint)
	if err != nil {
		return nil, &Error{Failure: FailureBeforeWrite}
	}
	connection := raw
	if client.config.TLS {
		host, _, _ := net.SplitHostPort(client.config.Endpoint)
		serverName := client.config.ServerName
		if serverName == "" {
			serverName = strings.Trim(host, "[]")
		}
		tlsConnection := tls.Client(raw, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
			RootCAs:    client.config.RootCAs,
		})
		handshakeContext, handshakeCancel := context.WithTimeout(ctx, client.config.DialTimeout)
		defer handshakeCancel()
		if err := tlsConnection.HandshakeContext(handshakeContext); err != nil {
			_ = raw.Close()
			return nil, &Error{Failure: FailureBeforeWrite}
		}
		connection = tlsConnection
	}
	inboundID, randomErr := newInboundSessionID()
	if randomErr != nil {
		_ = connection.Close()
		return nil, &Error{Failure: FailureBeforeWrite}
	}
	created := &session{
		owner: client, conn: connection, inboundID: inboundID,
		pending: make(map[uint32]chan pduResult), done: make(chan struct{}),
	}
	created.lastNanos.Store(time.Now().UnixNano())
	if err := client.bind(ctx, created); err != nil {
		created.close(err)
		return nil, err
	}
	return created, nil
}

func (client *Client) bind(ctx context.Context, current *session) *Error {
	credentialContext, cancel := context.WithTimeout(ctx, client.config.OperationTimeout)
	defer cancel()
	systemID, err := client.config.Secrets.ReadSecret(credentialContext, client.config.SystemIDRef)
	if err != nil {
		zero(systemID)
		return &Error{Failure: FailureCredential}
	}
	defer zero(systemID)
	password, err := client.config.Secrets.ReadSecret(credentialContext, client.config.PasswordRef)
	if err != nil {
		zero(password)
		return &Error{Failure: FailureCredential}
	}
	defer zero(password)
	body, encodeErr := encodeBind(systemID, password, client.config.SystemType, client.config.BindTON, client.config.BindNPI)
	if encodeErr != nil {
		return &Error{Failure: FailureCredential}
	}
	defer zero(body)
	sequence := client.nextSequence()
	_ = current.conn.SetDeadline(time.Now().Add(client.config.OperationTimeout))
	if writePDU(current.conn, smpp.PDU{CommandID: commandBindTransceiver, Sequence: sequence, Body: body}, client.config.MaxPDUBytes) != nil {
		_ = current.conn.SetDeadline(time.Time{})
		return &Error{Failure: FailureBeforeWrite}
	}
	response, readErr := smpp.ReadPDU(current.conn, client.config.MaxPDUBytes)
	_ = current.conn.SetDeadline(time.Time{})
	if readErr != nil {
		return &Error{Failure: FailureBeforeWrite}
	}
	defer zero(response.Body)
	if response.CommandID != commandBindTransceiverResp || response.Sequence != sequence || len(response.Body) > 65 {
		return &Error{Failure: FailureProtocol}
	}
	if response.CommandStatus != StatusOK {
		return &Error{Failure: FailureAuth}
	}
	return nil
}

func (client *Client) recordConnectFailure(failure error) {
	client.mu.Lock()
	if typed, ok := failure.(*Error); ok && (typed.Failure == FailureAuth || typed.Failure == FailureCredential) {
		client.authOpen = true
	}
	client.retryAt = time.Now().Add(client.reconnectDelay(client.backoff))
	client.backoff = minDuration(client.backoff*2, client.config.ReconnectMax)
	closed, authOpen := client.closed, client.authOpen
	client.mu.Unlock()
	if !closed && !authOpen {
		client.wakeReconnect()
	}
}

func (client *Client) drop(current *session) {
	client.mu.Lock()
	shouldReconnect := false
	if client.session == current {
		client.session = nil
		client.retryAt = time.Now().Add(client.reconnectDelay(client.backoff))
		client.backoff = minDuration(client.backoff*2, client.config.ReconnectMax)
		shouldReconnect = !client.closed && !client.authOpen
	}
	client.mu.Unlock()
	if shouldReconnect {
		client.wakeReconnect()
	}
}
func (client *Client) reconnectDelay(base time.Duration) time.Duration {
	if client.reconnectJitter == nil {
		return minDuration(base, client.config.ReconnectMax)
	}
	delay := client.reconnectJitter(base)
	if delay < client.config.ReconnectMin {
		delay = client.config.ReconnectMin
	}
	return minDuration(delay, client.config.ReconnectMax)
}

// cryptoReconnectJitter adds up to 25 percent positive jitter. Positive-only
// jitter preserves the configured minimum outage delay and avoids a reconnect
// herd without widening the hard ReconnectMax ceiling.
func cryptoReconnectJitter(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	span := base / 4
	if span <= 0 {
		return base
	}
	var material [8]byte
	if _, err := rand.Read(material[:]); err != nil {
		return base
	}
	extra := time.Duration(binary.LittleEndian.Uint64(material[:]) % (uint64(span) + 1))
	return base + extra
}

func newInboundSessionID() (InboundSessionID, error) {
	for attempt := 0; attempt < 2; attempt++ {
		var identifier InboundSessionID
		if _, err := rand.Read(identifier[:]); err != nil {
			return InboundSessionID{}, ErrInvalidRequest
		}
		if identifier != (InboundSessionID{}) {
			return identifier, nil
		}
	}
	return InboundSessionID{}, ErrInvalidRequest
}

func (client *Client) wakeReconnect() {
	select {
	case client.reconnectWake <- struct{}{}:
	default:
	}
}

// reconnectLoop restores the bind independently of new submissions. It never
// retains or replays an SMPP request: every request that lost its response has
// already returned FailureAmbiguous to the durable dispatch state machine.
func (client *Client) reconnectLoop() {
	defer client.reconnectWG.Done()
	for {
		select {
		case <-client.lifecycle.Done():
			return
		case <-client.reconnectWake:
		}
		for {
			client.mu.RLock()
			current, closed, authOpen, retryAt := client.session, client.closed, client.authOpen, client.retryAt
			client.mu.RUnlock()
			if closed || authOpen || (current != nil && current.alive()) {
				break
			}
			if delay := time.Until(retryAt); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-client.lifecycle.Done():
					if !timer.Stop() {
						<-timer.C
					}
					return
				case <-timer.C:
				}
			}
			if _, err := client.ensureSession(client.lifecycle); err == nil {
				break
			}
			if client.lifecycle.Err() != nil {
				return
			}
		}
	}
}

func (client *Client) acquire(ctx context.Context) error {
	for {
		if until := time.Unix(0, client.throttleUntil.Load()); time.Until(until) > 0 {
			return &Error{Failure: FailureThrottled, RetryAfter: minDuration(time.Until(until), client.config.ThrottleDelay)}
		}
		window := client.currentWindow.Load()
		current := client.inflight.Load()
		if current < window && client.inflight.CompareAndSwap(current, current+1) {
			return nil
		}
		timer := time.NewTimer(2 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return &Error{Failure: FailureBeforeWrite}
		case <-timer.C:
		}
	}
}

func (client *Client) waitRate(ctx context.Context) error {
	if client == nil || ctx == nil || ctx.Err() != nil || client.effectiveTPS == nil ||
		client.rateNow == nil || client.rateWait == nil {
		return &Error{Failure: FailureBeforeWrite}
	}
	client.rateMu.Lock()
	effective := client.effectiveTPS.Current()
	now := client.rateNow()
	if effective < effectiveTPSMinimum || now.IsZero() {
		client.rateMu.Unlock()
		return &Error{Failure: FailureBeforeWrite}
	}
	slot := now
	if client.nextSend.After(slot) {
		slot = client.nextSend
	}
	client.nextSend = slot.Add(rateInterval(effective))
	delay := slot.Sub(now)
	client.rateMu.Unlock()
	if delay <= 0 {
		return nil
	}
	if err := client.rateWait(ctx, delay); err != nil {
		return &Error{Failure: FailureBeforeWrite}
	}
	return nil
}

func waitRateDelay(ctx context.Context, delay time.Duration) error {
	if ctx == nil || delay <= 0 {
		return ErrInvalidRequest
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func rateInterval(tps uint32) time.Duration {
	return time.Second / time.Duration(tps)
}

func (client *Client) observeSubmitStatus(status uint32) {
	switch status {
	case StatusThrottled, StatusQueueFull:
		client.decreaseEffectiveTPS()
		client.decreaseWindow()
	case StatusOK:
		client.increaseWindow()
		client.increaseEffectiveTPS()
	}
}

func (client *Client) decreaseEffectiveTPS() {
	client.rateMu.Lock()
	effective := client.effectiveTPS.Throttled()
	now := client.rateNow()
	if effective >= effectiveTPSMinimum && !now.IsZero() {
		earliest := now.Add(rateInterval(effective))
		if client.nextSend.Before(earliest) {
			client.nextSend = earliest
		}
	}
	client.rateMu.Unlock()
}

func (client *Client) increaseEffectiveTPS() {
	client.rateMu.Lock()
	client.effectiveTPS.Succeeded()
	client.rateMu.Unlock()
}

func (client *Client) increaseWindow() {
	for {
		current := client.currentWindow.Load()
		if current >= client.config.MaxWindow || client.currentWindow.CompareAndSwap(current, current+1) {
			return
		}
	}
}

func (client *Client) decreaseWindow() {
	for {
		current := client.currentWindow.Load()
		next := current / 2
		if next < 1 {
			next = 1
		}
		if client.currentWindow.CompareAndSwap(current, next) {
			client.throttleUntil.Store(time.Now().Add(client.config.ThrottleDelay).UnixNano())
			return
		}
	}
}

func (client *Client) nextSequence() uint32 {
	for {
		value := client.sequence.Add(1)
		if value != 0 {
			return value
		}
	}
}

func (current *session) roundTrip(ctx context.Context, request smpp.PDU) (smpp.PDU, *Error) {
	return current.roundTripWithTimeoutPolicy(ctx, request, true)
}

func (current *session) roundTripWithTimeoutPolicy(ctx context.Context, request smpp.PDU, closeOnTimeout bool) (smpp.PDU, *Error) {
	response := make(chan pduResult, 1)
	current.mu.Lock()
	if current.closed {
		current.mu.Unlock()
		return smpp.PDU{}, &Error{Failure: FailureBeforeWrite}
	}
	if _, collision := current.pending[request.Sequence]; collision {
		current.mu.Unlock()
		return smpp.PDU{}, &Error{Failure: FailureProtocol}
	}
	current.pending[request.Sequence] = response
	current.mu.Unlock()

	current.writeMu.Lock()
	_ = current.conn.SetWriteDeadline(time.Now().Add(current.owner.config.OperationTimeout))
	writeErr := writePDU(current.conn, request, current.owner.config.MaxPDUBytes)
	_ = current.conn.SetWriteDeadline(time.Time{})
	current.writeMu.Unlock()
	if writeErr != nil {
		current.removePending(request.Sequence)
		failure := &Error{Failure: FailureAmbiguous}
		current.close(failure)
		return smpp.PDU{}, failure
	}
	current.lastNanos.Store(time.Now().UnixNano())
	select {
	case result := <-response:
		return result.pdu, result.err
	case <-ctx.Done():
		current.removePending(request.Sequence)
		failure := &Error{Failure: FailureAmbiguous}
		if closeOnTimeout {
			current.close(failure)
		}
		return smpp.PDU{}, failure
	case <-current.done:
		select {
		case result := <-response:
			return result.pdu, result.err
		default:
			return smpp.PDU{}, &Error{Failure: FailureAmbiguous}
		}
	}
}

func (current *session) readLoop() {
	for {
		pdu, err := smpp.ReadPDU(current.conn, current.owner.config.MaxPDUBytes)
		if err != nil {
			current.close(&Error{Failure: FailureAmbiguous})
			return
		}
		current.lastNanos.Store(time.Now().UnixNano())
		switch pdu.CommandID {
		case commandEnquireLink:
			zero(pdu.Body)
			current.writeResponse(smpp.PDU{CommandID: commandEnquireLinkResp, Sequence: pdu.Sequence})
		case commandDeliverSM:
			current.handleDelivery(pdu)
		case commandUnbind:
			zero(pdu.Body)
			current.writeResponse(smpp.PDU{CommandID: commandUnbindResp, Sequence: pdu.Sequence})
			current.close(&Error{Failure: FailureAmbiguous})
			return
		default:
			current.deliverResponse(pdu)
		}
	}
}

func (current *session) enquireLoop() {
	ticker := time.NewTicker(current.owner.config.EnquireInterval)
	defer ticker.Stop()
	missed := 0
	var missedActivity int64
	for {
		select {
		case <-current.done:
			return
		case <-ticker.C:
			lastActivity := current.lastNanos.Load()
			if missed > 0 && lastActivity != missedActivity {
				missed = 0
				missedActivity = 0
			}
			if missed == 0 && time.Since(time.Unix(0, lastActivity)) < current.owner.config.EnquireInterval {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), current.owner.config.EnquireTimeout)
			pdu, failure := current.roundTripWithTimeoutPolicy(ctx, smpp.PDU{
				CommandID: commandEnquireLink, Sequence: current.owner.nextSequence(),
			}, false)
			cancel()
			if failure != nil {
				missed++
				missedActivity = current.lastNanos.Load()
				if missed >= 2 || !current.alive() {
					current.close(failure)
					return
				}
				continue
			}
			valid := pdu.CommandID == commandEnquireLinkResp && pdu.CommandStatus == StatusOK && len(pdu.Body) == 0
			zero(pdu.Body)
			if !valid {
				current.close(&Error{Failure: FailureProtocol})
				return
			}
			missed = 0
			missedActivity = 0
		}
	}
}

func (current *session) handleDelivery(pdu smpp.PDU) {
	status := StatusSystemError
	if current.persistDelivery(pdu) {
		status = StatusOK
	}
	current.writeResponse(smpp.PDU{CommandID: commandDeliverSMResp, CommandStatus: status, Sequence: pdu.Sequence})
}

func (current *session) persistDelivery(pdu smpp.PDU) (persisted bool) {
	defer zero(pdu.Body)
	defer func() {
		if recover() != nil {
			persisted = false
		}
	}()
	if current.owner.config.Inbound != nil {
		ctx, cancel := context.WithTimeout(context.Background(), current.owner.config.OperationTimeout)
		err := current.owner.config.Inbound.HandleDelivery(ctx, InboundPDU{
			SessionID: current.inboundID, Sequence: pdu.Sequence, Body: pdu.Body,
		})
		cancel()
		return err == nil
	}
	return false
}

func (current *session) writeResponse(pdu smpp.PDU) {
	current.writeMu.Lock()
	_ = current.conn.SetWriteDeadline(time.Now().Add(current.owner.config.OperationTimeout))
	err := writePDU(current.conn, pdu, current.owner.config.MaxPDUBytes)
	_ = current.conn.SetWriteDeadline(time.Time{})
	current.writeMu.Unlock()
	if err != nil {
		current.close(&Error{Failure: FailureAmbiguous})
	}
}

func (current *session) deliverResponse(pdu smpp.PDU) {
	current.mu.Lock()
	response, exists := current.pending[pdu.Sequence]
	if exists {
		delete(current.pending, pdu.Sequence)
	}
	current.mu.Unlock()
	if !exists {
		zero(pdu.Body)
		return
	}
	response <- pduResult{pdu: pdu}
}

func (current *session) removePending(sequence uint32) {
	current.mu.Lock()
	delete(current.pending, sequence)
	current.mu.Unlock()
}

func (current *session) alive() bool {
	current.mu.Lock()
	defer current.mu.Unlock()
	return !current.closed
}

func (current *session) close(failure *Error) {
	current.closeOnce.Do(func() {
		current.mu.Lock()
		current.closed = true
		pending := current.pending
		current.pending = make(map[uint32]chan pduResult)
		current.mu.Unlock()
		_ = current.conn.Close()
		for _, response := range pending {
			response <- pduResult{err: failure}
		}
		close(current.done)
		current.owner.drop(current)
	})
}

func (current *session) bestEffortUnbind(sequence, maxPDU uint32, timeout time.Duration) {
	current.writeMu.Lock()
	defer current.writeMu.Unlock()
	_ = current.conn.SetWriteDeadline(time.Now().Add(minDuration(timeout, time.Second)))
	_ = writePDU(current.conn, smpp.PDU{CommandID: commandUnbind, Sequence: sequence}, maxPDU)
	_ = current.conn.SetWriteDeadline(time.Time{})
}

func canonicalEndpoint(value string) (string, string, error) {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n\t/\\") {
		return "", "", ErrInvalidConfig
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", "", ErrInvalidConfig
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || host == "" {
		return "", "", ErrInvalidConfig
	}
	if parsed := net.ParseIP(host); parsed != nil {
		host = parsed.String()
	} else {
		for _, character := range host {
			if !((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '.' || character == '-') {
				return "", "", ErrInvalidConfig
			}
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), host, nil
}

func safeSecretRef(value string) bool {
	if len(value) < 1 || len(value) > 128 || strings.TrimSpace(value) != value ||
		value == "." || value == ".." || strings.Contains(value, "..") || strings.ContainsAny(value, "/\\\x00\r\n\t") {
		return false
	}
	for _, character := range value {
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character)) {
			return false
		}
	}
	return true
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func bounded(value, minimum, maximum time.Duration) bool {
	return value >= minimum && value <= maximum
}

func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}
