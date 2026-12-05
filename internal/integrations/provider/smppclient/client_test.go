package smppclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/smpp"
)

type testSecrets map[string][]byte

func (secrets testSecrets) ReadSecret(_ context.Context, reference string) ([]byte, error) {
	value, ok := secrets[reference]
	if !ok {
		return nil, errors.New("secret absent")
	}
	return append([]byte(nil), value...), nil
}

type fixtureMode int

const (
	fixtureSuccess fixtureMode = iota
	fixtureWindow
	fixtureDropSubmit
	fixtureThrottle
	fixtureQueueFull
	fixtureSilentEnquire
	fixtureDropWindow
)

type tcpFixture struct {
	t        *testing.T
	listener net.Listener
	mode     fixtureMode

	mu          sync.Mutex
	connections map[net.Conn]struct{}
	writes      map[net.Conn]*sync.Mutex
	maxInflight int
	inflight    int
	submits     int
	binds       int
	enquires    int
	firstBatch  chan struct{}
	batchOnce   sync.Once
	closed      chan struct{}
}

func newTCPFixture(t *testing.T, tlsConfig *tls.Config, mode fixtureMode) *tcpFixture {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	fixture := &tcpFixture{
		t: t, listener: listener, mode: mode,
		connections: make(map[net.Conn]struct{}), writes: make(map[net.Conn]*sync.Mutex),
		firstBatch: make(chan struct{}), closed: make(chan struct{}),
	}
	go fixture.acceptLoop()
	t.Cleanup(fixture.close)
	return fixture
}

func (fixture *tcpFixture) endpoint() string { return fixture.listener.Addr().String() }

func (fixture *tcpFixture) acceptLoop() {
	defer close(fixture.closed)
	for {
		connection, err := fixture.listener.Accept()
		if err != nil {
			return
		}
		fixture.mu.Lock()
		fixture.connections[connection] = struct{}{}
		fixture.writes[connection] = &sync.Mutex{}
		fixture.mu.Unlock()
		go fixture.serve(connection)
	}
}

func (fixture *tcpFixture) serve(connection net.Conn) {
	defer func() {
		fixture.mu.Lock()
		delete(fixture.connections, connection)
		delete(fixture.writes, connection)
		fixture.mu.Unlock()
		_ = connection.Close()
	}()
	bind, err := smpp.ReadPDU(connection, smpp.DefaultMaxPDUBytes)
	if err != nil || bind.CommandID != commandBindTransceiver || len(bind.Body) < 20 {
		return
	}
	zero(bind.Body)
	fixture.mu.Lock()
	fixture.binds++
	fixture.mu.Unlock()
	fixture.write(connection, smpp.PDU{
		CommandID: commandBindTransceiverResp, Sequence: bind.Sequence, Body: []byte("fixture\x00"),
	})
	for {
		request, readErr := smpp.ReadPDU(connection, smpp.DefaultMaxPDUBytes)
		if readErr != nil {
			return
		}
		switch request.CommandID {
		case commandSubmitSM:
			zero(request.Body)
			fixture.mu.Lock()
			fixture.submits++
			fixture.inflight++
			if fixture.inflight > fixture.maxInflight {
				fixture.maxInflight = fixture.inflight
			}
			submitNumber := fixture.submits
			if fixture.mode == fixtureWindow && fixture.inflight >= 2 {
				fixture.batchOnce.Do(func() { close(fixture.firstBatch) })
			}
			fixture.mu.Unlock()
			if fixture.mode == fixtureDropSubmit {
				return
			}
			if fixture.mode == fixtureDropWindow {
				if submitNumber >= 500 {
					return
				}
				continue
			}
			if fixture.mode == fixtureThrottle || fixture.mode == fixtureQueueFull {
				status := StatusThrottled
				if fixture.mode == fixtureQueueFull {
					status = StatusQueueFull
				}
				fixture.write(connection, smpp.PDU{CommandID: commandSubmitSMResp, CommandStatus: status, Sequence: request.Sequence})
				fixture.finishSubmit()
				continue
			}
			go func(sequence uint32, number int) {
				if fixture.mode == fixtureWindow {
					select {
					case <-fixture.firstBatch:
					case <-time.After(time.Second):
					}
				}
				fixture.write(connection, smpp.PDU{
					CommandID: commandSubmitSMResp, Sequence: sequence,
					Body: []byte("000" + big.NewInt(int64(number)).String() + "\x00"),
				})
				fixture.finishSubmit()
			}(request.Sequence, submitNumber)
		case commandEnquireLink:
			zero(request.Body)
			fixture.mu.Lock()
			fixture.enquires++
			fixture.mu.Unlock()
			if fixture.mode == fixtureSilentEnquire {
				continue
			}
			fixture.write(connection, smpp.PDU{CommandID: commandEnquireLinkResp, Sequence: request.Sequence})
		case commandUnbind:
			zero(request.Body)
			fixture.write(connection, smpp.PDU{CommandID: commandUnbindResp, Sequence: request.Sequence})
			return
		default:
			zero(request.Body)
			return
		}
	}
}

func (fixture *tcpFixture) finishSubmit() {
	fixture.mu.Lock()
	fixture.inflight--
	fixture.mu.Unlock()
}

func (fixture *tcpFixture) write(connection net.Conn, pdu smpp.PDU) {
	fixture.mu.Lock()
	writeMu := fixture.writes[connection]
	fixture.mu.Unlock()
	if writeMu == nil {
		return
	}
	writeMu.Lock()
	_ = smpp.WritePDU(connection, pdu, smpp.DefaultMaxPDUBytes)
	writeMu.Unlock()
}

func (fixture *tcpFixture) counts() (binds, submits, maxInflight, enquires int) {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.binds, fixture.submits, fixture.maxInflight, fixture.enquires
}

func (fixture *tcpFixture) closeConnections() {
	fixture.mu.Lock()
	connections := make([]net.Conn, 0, len(fixture.connections))
	for connection := range fixture.connections {
		connections = append(connections, connection)
	}
	fixture.mu.Unlock()
	for _, connection := range connections {
		_ = connection.Close()
	}
}

func (fixture *tcpFixture) close() {
	_ = fixture.listener.Close()
	fixture.closeConnections()
	select {
	case <-fixture.closed:
	case <-time.After(time.Second):
	}
}

func testClientConfig(endpoint string) Config {
	return Config{
		Endpoint: endpoint, AllowedEndpoints: []string{endpoint}, AllowLocalFixture: true,
		SystemIDRef: "smpp-system-id", PasswordRef: "smpp-password",
		Secrets:       testSecrets{"smpp-system-id": []byte("system01"), "smpp-password": []byte("pass1234")},
		InitialWindow: 2, MaxWindow: 2, MaxTPS: 100_000,
		DialTimeout: 200 * time.Millisecond, OperationTimeout: 300 * time.Millisecond,
		EnquireInterval: 200 * time.Millisecond, EnquireTimeout: 50 * time.Millisecond,
		ReconnectMin: 10 * time.Millisecond, ReconnectMax: 20 * time.Millisecond,
		ThrottleDelay: 100 * time.Millisecond,
	}
}

func TestCanonicalLifecycleDefaults(t *testing.T) {
	defaults := withDefaults(Config{})
	if defaults.InitialWindow != 20 || defaults.MaxWindow != 32 ||
		defaults.EnquireInterval != 30*time.Second || defaults.EnquireTimeout != 10*time.Second ||
		defaults.ReconnectMin != time.Second || defaults.ReconnectMax != 60*time.Second {
		t.Fatalf("canonical lifecycle defaults = %#v", defaults)
	}
	client := &Client{
		config:          Config{ReconnectMin: time.Second, ReconnectMax: 60 * time.Second},
		reconnectJitter: func(base time.Duration) time.Duration { return base + base/4 },
	}
	if first := client.reconnectDelay(time.Second); first != 1250*time.Millisecond {
		t.Fatalf("first jittered delay = %v", first)
	}
	if maximum := client.reconnectDelay(60 * time.Second); maximum != 60*time.Second {
		t.Fatalf("maximum jittered delay = %v", maximum)
	}
}

func testSubmitRequest(body byte) SubmitRequest {
	return SubmitRequest{
		SourceAddress: []byte("SENDER"), DestinationAddress: []byte("+905551112233"),
		RegisteredDelivery: 1, Reference: 7,
		Part: SubmitPart{Body: []byte{body}, DataCoding: 0},
	}
}

func TestConcurrentWindowAndSequenceDemultiplexing(t *testing.T) {
	fixture := newTCPFixture(t, nil, fixtureWindow)
	client, err := New(testClientConfig(fixture.endpoint()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	const total = 12
	var wait sync.WaitGroup
	errorsSeen := make(chan error, total)
	identifiers := make(chan string, total)
	for index := 0; index < total; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			response, submitErr := client.Submit(context.Background(), testSubmitRequest(byte(index+1)))
			if submitErr != nil {
				errorsSeen <- submitErr
				return
			}
			identifiers <- response.MessageID
		}(index)
	}
	wait.Wait()
	close(errorsSeen)
	close(identifiers)
	for submitErr := range errorsSeen {
		t.Fatalf("submit failed: %v", submitErr)
	}
	seen := make(map[string]struct{})
	for identifier := range identifiers {
		seen[identifier] = struct{}{}
	}
	if len(seen) != total {
		t.Fatalf("response demultiplexing lost identifiers: %d", len(seen))
	}
	_, submits, maximum, _ := fixture.counts()
	if submits != total || maximum != 2 {
		t.Fatalf("window bound mismatch: submits=%d maximum=%d", submits, maximum)
	}
}

func TestConnectionDropAfterSubmitIsAmbiguousAndNeverRetried(t *testing.T) {
	fixture := newTCPFixture(t, nil, fixtureDropSubmit)
	client, err := New(testClientConfig(fixture.endpoint()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	_, submitErr := client.Submit(context.Background(), testSubmitRequest(1))
	var failure *Error
	if !errors.As(submitErr, &failure) || failure.Failure != FailureAmbiguous {
		t.Fatalf("expected ambiguous failure, got %#v", submitErr)
	}
	_, submits, _, _ := fixture.counts()
	if submits != 1 {
		t.Fatalf("ambiguous submit was retried: %d effects", submits)
	}
}

func TestThrottleAndQueueFullApplyMultiplicativeDecreaseAndCooldown(t *testing.T) {
	for _, test := range []struct {
		name   string
		mode   fixtureMode
		status uint32
	}{
		{name: "throttled", mode: fixtureThrottle, status: StatusThrottled},
		{name: "queue full", mode: fixtureQueueFull, status: StatusQueueFull},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newTCPFixture(t, nil, test.mode)
			config := testClientConfig(fixture.endpoint())
			config.InitialWindow, config.MaxWindow = 8, 8
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			response, submitErr := client.Submit(context.Background(), testSubmitRequest(1))
			if submitErr != nil || response.Status != test.status {
				t.Fatalf("unexpected throttle response: %#v %v", response, submitErr)
			}
			if stats := client.Stats(); stats.CurrentWindow != 4 || stats.EffectiveTPS != config.MaxTPS/2 {
				t.Fatalf("AIMD multiplicative decrease missing: %#v", stats)
			}
			_, submitErr = client.Submit(context.Background(), testSubmitRequest(2))
			var failure *Error
			if !errors.As(submitErr, &failure) || failure.Failure != FailureThrottled || failure.RetryAfter <= 0 {
				t.Fatalf("cooldown did not fail closed: %#v", submitErr)
			}
			_, submits, _, _ := fixture.counts()
			if submits != 1 {
				t.Fatalf("cooldown leaked a provider request: %d", submits)
			}
		})
	}
}

func TestReconnectAndEnquireLinkLifecycle(t *testing.T) {
	fixture := newTCPFixture(t, nil, fixtureSuccess)
	config := testClientConfig(fixture.endpoint())
	config.EnquireInterval = 150 * time.Millisecond
	config.EnquireTimeout = 75 * time.Millisecond
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	client.reconnectJitter = func(base time.Duration) time.Duration { return base }
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Submit(context.Background(), testSubmitRequest(1)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, _, _, enquires := fixture.counts()
		if enquires > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("enquire_link was not emitted")
		}
		time.Sleep(time.Millisecond)
	}
	fixture.closeConnections()
	deadline = time.Now().Add(3 * time.Second)
	for {
		binds, submits, _, _ := fixture.counts()
		if binds >= 2 {
			if submits != 1 {
				t.Fatalf("reconnect replayed a submit: binds=%d submits=%d", binds, submits)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client did not proactively reconnect within bounded backoff")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := client.Submit(context.Background(), testSubmitRequest(2)); err != nil {
		t.Fatalf("submit after proactive reconnect failed: %v", err)
	}
	binds, submits, _, _ := fixture.counts()
	if binds < 2 || submits != 2 {
		t.Fatalf("unexpected lifecycle counts: binds=%d submits=%d", binds, submits)
	}
}
func TestTwoConsecutiveSilentEnquireLinksTriggerReconnect(t *testing.T) {
	fixture := newTCPFixture(t, nil, fixtureSilentEnquire)
	config := testClientConfig(fixture.endpoint())
	config.EnquireInterval = 350 * time.Millisecond
	config.EnquireTimeout = 60 * time.Millisecond
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	client.reconnectJitter = func(base time.Duration) time.Duration { return base }
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Submit(context.Background(), testSubmitRequest(1)); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		_, _, _, enquires := fixture.counts()
		if enquires >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first enquire_link was not emitted")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	binds, submits, _, enquires := fixture.counts()
	if binds != 1 || submits != 1 || enquires != 1 || !client.Stats().Connected {
		t.Fatalf("first silent heartbeat closed the session: binds=%d submits=%d enquires=%d stats=%#v",
			binds, submits, enquires, client.Stats())
	}

	deadline = time.Now().Add(3 * time.Second)
	for {
		binds, submits, _, enquires = fixture.counts()
		if binds >= 2 {
			if submits != 1 || enquires < 2 {
				t.Fatalf("heartbeat reconnect replayed submit or skipped second miss: binds=%d submits=%d enquires=%d",
					binds, submits, enquires)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second silent heartbeat did not trigger bounded reconnect")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFiveHundredInflightDropIsAmbiguousAndNeverResubmitted(t *testing.T) {
	fixture := newTCPFixture(t, nil, fixtureDropWindow)
	config := testClientConfig(fixture.endpoint())
	config.InitialWindow = 500
	config.MaxWindow = 500
	config.OperationTimeout = 3 * time.Second
	config.ReconnectMin = 150 * time.Millisecond
	config.ReconnectMax = 200 * time.Millisecond
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	client.reconnectJitter = func(base time.Duration) time.Duration { return base }
	t.Cleanup(func() { _ = client.Close() })

	const total = 500
	start := make(chan struct{})
	failures := make(chan error, total)
	var wait sync.WaitGroup
	for index := 0; index < total; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			<-start
			_, submitErr := client.Submit(context.Background(), testSubmitRequest(byte(index%255+1)))
			failures <- submitErr
		}(index)
	}
	close(start)
	wait.Wait()
	close(failures)

	seen := 0
	for submitErr := range failures {
		seen++
		var failure *Error
		if !errors.As(submitErr, &failure) || failure.Failure != FailureAmbiguous {
			t.Fatalf("in-flight submit was not ambiguous: %#v", submitErr)
		}
	}
	if seen != total {
		t.Fatalf("failure count=%d want=%d", seen, total)
	}
	binds, submits, maximum, _ := fixture.counts()
	if binds != 1 || submits != total || maximum != total {
		t.Fatalf("drop fixture counts: binds=%d submits=%d max_inflight=%d", binds, submits, maximum)
	}
	if stats := client.Stats(); stats.Inflight != 0 {
		t.Fatalf("client retained in-flight slots after drop: %#v", stats)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		binds, submits, _, _ = fixture.counts()
		if binds >= 2 {
			if submits != total {
				t.Fatalf("reconnect resubmitted ambiguous requests: %d", submits)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client did not rebind after bulk in-flight loss")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestCloseCancelsPendingReconnectWithoutLateBind(t *testing.T) {
	fixture := newTCPFixture(t, nil, fixtureSuccess)
	config := testClientConfig(fixture.endpoint())
	config.ReconnectMin = 5 * time.Second
	config.ReconnectMax = 5 * time.Second
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	client.reconnectJitter = func(base time.Duration) time.Duration { return base }
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Submit(context.Background(), testSubmitRequest(1)); err != nil {
		t.Fatal(err)
	}

	fixture.close()
	deadline := time.Now().Add(time.Second)
	var retryAt time.Time
	for {
		client.mu.RLock()
		retryAt = client.retryAt
		dropped := client.session == nil
		client.mu.RUnlock()
		if dropped && retryAt.After(time.Now().Add(4*time.Second)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session drop did not arm reconnect timer: %v", retryAt)
		}
		time.Sleep(time.Millisecond)
	}

	closed := make(chan error, 1)
	started := time.Now()
	go func() { closed <- client.Close() }()
	select {
	case closeErr := <-closed:
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if elapsed := time.Since(started); elapsed >= time.Second {
			t.Fatalf("Close waited for reconnect timer: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel the pending reconnect supervisor")
	}
	binds, submits, _, _ := fixture.counts()
	if binds != 1 || submits != 1 {
		t.Fatalf("Close allowed a late bind or submit: binds=%d submits=%d", binds, submits)
	}
}

type retainingInbound struct {
	called    atomic.Bool
	body      []byte
	sessionID InboundSessionID
}

func (handler *retainingInbound) HandleDelivery(_ context.Context, input InboundPDU) error {
	handler.body = input.Body
	handler.sessionID = input.SessionID
	handler.called.Store(true)
	return nil
}

func TestInboundSessionIDsAreNonzeroAndDistinct(t *testing.T) {
	seen := make(map[InboundSessionID]struct{}, 128)
	for index := 0; index < 128; index++ {
		identifier, err := newInboundSessionID()
		if err != nil || identifier == (InboundSessionID{}) {
			t.Fatalf("identifier=%x error=%v", identifier, err)
		}
		if _, duplicate := seen[identifier]; duplicate {
			t.Fatalf("duplicate identifier=%x", identifier)
		}
		seen[identifier] = struct{}{}
	}
}

func TestDeliverSMIsAcknowledgedOnlyAfterSynchronousPersistence(t *testing.T) {
	for _, test := range []struct {
		name     string
		handler  *retainingInbound
		expected uint32
	}{
		{name: "persisted", handler: &retainingInbound{}, expected: StatusOK},
		{name: "missing handler", expected: StatusSystemError},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			status := make(chan uint32, 1)
			go func() {
				connection, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer connection.Close()
				bind, readErr := smpp.ReadPDU(connection, smpp.DefaultMaxPDUBytes)
				if readErr != nil {
					return
				}
				zero(bind.Body)
				_ = smpp.WritePDU(connection, smpp.PDU{
					CommandID: commandBindTransceiverResp, Sequence: bind.Sequence, Body: []byte("fixture\x00"),
				}, smpp.DefaultMaxPDUBytes)
				_ = smpp.WritePDU(connection, smpp.PDU{
					CommandID: commandDeliverSM, Sequence: 77, Body: []byte("ephemeral plaintext"),
				}, smpp.DefaultMaxPDUBytes)
				for {
					pdu, pduErr := smpp.ReadPDU(connection, smpp.DefaultMaxPDUBytes)
					if pduErr != nil {
						return
					}
					zero(pdu.Body)
					switch pdu.CommandID {
					case commandDeliverSMResp:
						status <- pdu.CommandStatus
					case commandEnquireLink:
						_ = smpp.WritePDU(connection, smpp.PDU{CommandID: commandEnquireLinkResp, Sequence: pdu.Sequence}, smpp.DefaultMaxPDUBytes)
					case commandUnbind:
						return
					}
				}
			}()
			config := testClientConfig(listener.Addr().String())
			if test.handler != nil {
				config.Inbound = test.handler
			}
			client, err := New(config)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.Ping(context.Background()); err != nil {
				t.Fatal(err)
			}
			select {
			case actual := <-status:
				if actual != test.expected {
					t.Fatalf("deliver_sm_resp status=%#x expected=%#x", actual, test.expected)
				}
			case <-time.After(time.Second):
				t.Fatal("deliver_sm was not acknowledged")
			}
			if test.handler != nil {
				if !test.handler.called.Load() || !allBytesZero(test.handler.body) ||
					test.handler.sessionID == (InboundSessionID{}) {
					t.Fatalf("ephemeral inbound body retained: called=%v body=%v", test.handler.called.Load(), test.handler.body)
				}
			}
		})
	}
}

func TestTLSVerificationAndProductionPlaintextFence(t *testing.T) {
	serverTLS, roots := fixtureCertificate(t)
	fixture := newTCPFixture(t, serverTLS, fixtureSuccess)
	config := testClientConfig(fixture.endpoint())
	config.TLS, config.ServerName, config.RootCAs = true, "localhost", roots
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(context.Background(), testSubmitRequest(1)); err != nil {
		t.Fatalf("verified TLS submit failed: %v", err)
	}
	_ = client.Close()

	wrongRoots := x509.NewCertPool()
	config.RootCAs = wrongRoots
	badClient, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	_, submitErr := badClient.Submit(context.Background(), testSubmitRequest(2))
	var failure *Error
	if !errors.As(submitErr, &failure) || failure.Failure != FailureBeforeWrite {
		t.Fatalf("untrusted certificate was not rejected before submit: %#v", submitErr)
	}
	_ = badClient.Close()

	production := testClientConfig("provider.example:2775")
	production.AllowedEndpoints = []string{"provider.example:2775"}
	production.Production = true
	production.AllowLocalFixture = false
	if _, err := New(production); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("production plaintext accepted: %v", err)
	}
	production.TLS = true
	production.AllowedEndpoints = []string{"*.example:2775"}
	if _, err := New(production); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("wildcard endpoint accepted: %v", err)
	}
}

func fixtureCertificate(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, roots
}

func TestMessageIDNormalization(t *testing.T) {
	for raw, expected := range map[string]string{"00042": "42", "0x0000002A": "42", "AbC-9": "abc-9"} {
		actual, err := NormalizeMessageID(raw)
		if err != nil || actual != expected {
			t.Fatalf("normalize %q: %q %v", raw, actual, err)
		}
	}
	if _, err := NormalizeMessageID("secret id"); err == nil {
		t.Fatal("unsafe message id accepted")
	}
}

func allBytesZero(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, character := range value {
		if character != 0 {
			return false
		}
	}
	return true
}
