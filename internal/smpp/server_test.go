package smpp

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const (
	testDeployment = "10000000-0000-4000-8000-000000000001"
	testTenant     = "20000000-0000-4000-8000-000000000001"
	testPrincipal  = "30000000-0000-4000-8000-000000000001"
	testCredential = "40000000-0000-4000-8000-000000000001"
	testBrand      = "50000000-0000-4000-8000-000000000001"
	testHeader     = "60000000-0000-4000-8000-000000000001"
	testMessage    = "70000000-0000-4000-8000-000000000001"
	testEvent      = "80000000-0000-4000-8000-000000000001"
)

func TestServerRealTCPBindSubmitAndNoCredentialRetention(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	submitter := &fakeSubmitter{}
	server, address, stop := startTestServer(t, repository, submitter, nil)
	defer stop()
	connection := dialTestServer(t, address)
	defer connection.Close()

	writeTestPDU(t, connection, bindPDU(CommandBindTransceiver, 1, "customer-a", "correct-horse-battery"))
	bound := readTestPDU(t, connection)
	if bound.CommandID != CommandBindTransceiverResp || bound.CommandStatus != StatusOK || server.Ready(context.Background()) != nil {
		t.Fatalf("bind response=%+v", bound)
	}
	repository.mu.Lock()
	passwordSnapshot := append([]byte(nil), repository.passwordView...)
	repository.mu.Unlock()
	for _, character := range passwordSnapshot {
		if character != 0 {
			t.Fatal("server retained plaintext bind password after authentication")
		}
	}

	writeTestPDU(t, connection, PDU{CommandID: CommandSubmitSM, Sequence: 2, Body: submitBody("otp", "HEADER", "905551112233", 0, []byte("code 1234"))})
	response := readTestPDU(t, connection)
	if response.CommandID != CommandSubmitSMResp || response.CommandStatus != StatusOK || cstringValue(response.Body) != testMessage {
		t.Fatalf("submit response=%+v value=%q", response, cstringValue(response.Body))
	}
	submitter.mu.Lock()
	command := submitter.command
	submitter.mu.Unlock()
	if command.Endpoint != "smpp" || command.Identity.TenantID != testTenant || command.Identity.PrincipalID != testPrincipal ||
		command.Submission.MessageClass != "otp" || command.Submission.HeaderID != testHeader || command.Submission.BrandID != testBrand ||
		command.Submission.Recipients[0].MSISDN != "905551112233" {
		t.Fatalf("application command=%+v", command)
	}
	repository.mu.Lock()
	recorded := repository.recordedMessage
	repository.mu.Unlock()
	if recorded != testMessage {
		t.Fatalf("recorded message=%q", recorded)
	}
}

func TestServerGenericAuthenticationFailureAndTenantSourceIsolation(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	server, address, stop := startTestServer(t, repository, &fakeSubmitter{}, nil)
	defer stop()
	_ = server

	bad := dialTestServer(t, address)
	writeTestPDU(t, bad, bindPDU(CommandBindTransmitter, 1, "unknown-tenant", "wrong-password-value"))
	response := readTestPDU(t, bad)
	if response.CommandStatus != StatusBindFailed || cstringValue(response.Body) != "" {
		t.Fatalf("authentication leaked detail: %+v %q", response, cstringValue(response.Body))
	}
	_ = bad.Close()

	connection := dialTestServer(t, address)
	defer connection.Close()
	writeTestPDU(t, connection, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if response = readTestPDU(t, connection); response.CommandStatus != StatusOK {
		t.Fatalf("bind=%+v", response)
	}
	writeTestPDU(t, connection, PDU{CommandID: CommandSubmitSM, Sequence: 2,
		Body: submitBody("", "OTHER", "905551112233", 0, []byte("campaign"))})
	response = readTestPDU(t, connection)
	if response.CommandStatus != StatusInvalidSource || cstringValue(response.Body) != "" {
		t.Fatalf("cross-tenant header response=%+v", response)
	}
}

func TestSendGateDenialIsSafeSMPPSourceRejection(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	_, address, stop := startTestServer(t, repository, &fakeSubmitter{err: worker.ErrHeaderNotApproved}, nil)
	defer stop()
	connection := dialTestServer(t, address)
	defer connection.Close()
	writeTestPDU(t, connection, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if response := readTestPDU(t, connection); response.CommandStatus != StatusOK {
		t.Fatalf("bind=%+v", response)
	}
	writeTestPDU(t, connection, PDU{CommandID: CommandSubmitSM, Sequence: 2,
		Body: submitBody("trx", "HEADER", "905551112233", 0, []byte("notice"))})
	response := readTestPDU(t, connection)
	if response.CommandStatus != StatusInvalidSource || cstringValue(response.Body) != "" {
		t.Fatalf("gate rejection=%+v body=%q", response, cstringValue(response.Body))
	}
}

func TestServerWindowAndThrottleAreEnforcedBeforeApplication(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	repository.window = 1
	repository.tps = 1
	blocked := make(chan struct{})
	submitter := &fakeSubmitter{block: blocked}
	_, address, stop := startTestServer(t, repository, submitter, nil)
	defer stop()
	connection := dialTestServer(t, address)
	defer connection.Close()
	writeTestPDU(t, connection, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if response := readTestPDU(t, connection); response.CommandStatus != StatusOK {
		t.Fatalf("bind=%+v", response)
	}
	body := submitBody("trx", "HEADER", "905551112233", 0, []byte("notice"))
	writeTestPDU(t, connection, PDU{CommandID: CommandSubmitSM, Sequence: 2, Body: body})
	writeTestPDU(t, connection, PDU{CommandID: CommandSubmitSM, Sequence: 3, Body: body})
	if response := readTestPDU(t, connection); response.Sequence != 3 || response.CommandStatus != StatusMessageQueueFull {
		t.Fatalf("window response=%+v", response)
	}
	close(blocked)
	if response := readTestPDU(t, connection); response.Sequence != 2 || response.CommandStatus != StatusOK {
		t.Fatalf("first response=%+v", response)
	}
	writeTestPDU(t, connection, PDU{CommandID: CommandSubmitSM, Sequence: 4, Body: body})
	if response := readTestPDU(t, connection); response.Sequence != 4 || response.CommandStatus != StatusThrottled {
		t.Fatalf("throttle response=%+v", response)
	}
}

func TestServerDeliveryReceiptRetryAndDedupAcknowledgement(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	repository.delivery = &Delivery{EventID: testEvent, MessageID: testMessage, SourceAddress: "HEADER",
		CanonicalStatus: "DELIVERED", ProviderOccurredAt: time.Now().UTC(), AttemptCount: 1}
	_, address, stop := startTestServer(t, repository, &fakeSubmitter{}, nil)
	defer stop()
	connection := dialTestServer(t, address)
	defer connection.Close()
	writeTestPDU(t, connection, bindPDU(CommandBindTransceiver, 1, "customer-a", "correct-horse-battery"))
	if response := readTestPDU(t, connection); response.CommandStatus != StatusOK {
		t.Fatalf("bind=%+v", response)
	}
	delivery := readTestPDU(t, connection)
	if delivery.CommandID != CommandDeliverSM || delivery.CommandStatus != StatusOK || delivery.Sequence == 0 ||
		containsBytes(delivery.Body, []byte("905551112233")) {
		t.Fatalf("delivery=%+v", delivery)
	}
	writeTestPDU(t, connection, PDU{CommandID: CommandDeliverSMResp, CommandStatus: StatusOK, Sequence: delivery.Sequence, Body: []byte{0}})
	deadline := time.Now().Add(2 * time.Second)
	for {
		repository.mu.Lock()
		settled, ack := repository.settleCount, repository.settleAck
		repository.mu.Unlock()
		if settled == 1 && ack {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("settled=%d ack=%v", settled, ack)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServerInboundMORealTCPUsesResolverAndDurableAck(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	repository.delivery = &Delivery{Kind: DeliveryInbound, EventID: testEvent,
		SourceAddress: "12345", EncryptedSourceRef: "enc://fixture/source/one",
		EncryptedBodyRef: "enc://fixture/body/one", InboundAction: "ret",
		ProviderOccurredAt: time.Now().UTC(), AttemptCount: 1}
	_, address, stop := startTestServer(t, repository, &fakeSubmitter{}, nil)
	defer stop()
	connection := dialTestServer(t, address)
	defer connection.Close()
	writeTestPDU(t, connection, bindPDU(CommandBindTransceiver, 1, "customer-a", "correct-horse-battery"))
	if response := readTestPDU(t, connection); response.CommandStatus != StatusOK {
		t.Fatalf("bind=%+v", response)
	}
	delivery := readTestPDU(t, connection)
	if delivery.CommandID != CommandDeliverSM || delivery.Sequence == 0 ||
		!containsBytes(delivery.Body, []byte("905550000000")) ||
		!containsBytes(delivery.Body, []byte("12345")) || !containsBytes(delivery.Body, []byte("RET")) ||
		containsBytes(delivery.Body, []byte("enc://")) {
		t.Fatalf("MO delivery=%+v", delivery)
	}
	writeTestPDU(t, connection, PDU{CommandID: CommandDeliverSMResp, CommandStatus: StatusOK, Sequence: delivery.Sequence, Body: []byte{0}})
	deadline := time.Now().Add(2 * time.Second)
	for {
		repository.mu.Lock()
		settled, ack := repository.settleCount, repository.settleAck
		repository.mu.Unlock()
		if settled == 1 && ack {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("MO acknowledgement was not durably settled")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestServerRejectsOversizeAndSlowloris(t *testing.T) {
	t.Parallel()
	_, address, stop := startTestServer(t, newFakeRepository(), &fakeSubmitter{}, nil)
	defer stop()

	oversize := dialTestServer(t, address)
	header := make([]byte, HeaderLength)
	binary.BigEndian.PutUint32(header[:4], 4097)
	binary.BigEndian.PutUint32(header[4:8], CommandBindTransmitter)
	binary.BigEndian.PutUint32(header[12:16], 1)
	if _, err := oversize.Write(header); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPDU(oversize, DefaultMaxPDUBytes); err == nil {
		t.Fatal("oversized PDU connection remained readable")
	}
	_ = oversize.Close()

	slow := dialTestServer(t, address)
	if _, err := slow.Write([]byte{0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	_ = slow.SetReadDeadline(time.Now().Add(3 * time.Second))
	one := make([]byte, 1)
	if _, err := slow.Read(one); err == nil {
		t.Fatal("slowloris connection was not closed")
	}
	_ = slow.Close()
}

func TestServerUserMessageReferenceWraparoundDoesNotCollide(t *testing.T) {
	t.Parallel()
	repository := newFakeRepository()
	submitter := &fakeSubmitter{}
	_, address, stop := startTestServer(t, repository, submitter, nil)
	defer stop()

	withRef := func(ref uint16) []byte {
		body := submitBody("trx", "HEADER", "905551112233", 0, []byte("wrapped-ref"))
		tlv := make([]byte, 6)
		binary.BigEndian.PutUint16(tlv[0:2], 0x0204) // user_message_reference TLV
		binary.BigEndian.PutUint16(tlv[2:4], 2)
		binary.BigEndian.PutUint16(tlv[4:6], ref)
		return append(body, tlv...)
	}

	conn1 := dialTestServer(t, address)
	defer conn1.Close()
	writeTestPDU(t, conn1, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if resp := readTestPDU(t, conn1); resp.CommandStatus != StatusOK {
		t.Fatalf("bind1=%+v", resp)
	}
	writeTestPDU(t, conn1, PDU{CommandID: CommandSubmitSM, Sequence: 2, Body: withRef(42)})
	if resp := readTestPDU(t, conn1); resp.CommandStatus != StatusOK {
		t.Fatalf("submit1=%+v", resp)
	}
	writeTestPDU(t, conn1, PDU{CommandID: CommandSubmitSM, Sequence: 3, Body: withRef(42)})
	if resp := readTestPDU(t, conn1); resp.CommandStatus != StatusOK {
		t.Fatalf("submit2=%+v", resp)
	}

	conn2 := dialTestServer(t, address)
	defer conn2.Close()
	writeTestPDU(t, conn2, bindPDU(CommandBindTransmitter, 1, "customer-a", "correct-horse-battery"))
	if resp := readTestPDU(t, conn2); resp.CommandStatus != StatusOK {
		t.Fatalf("bind2=%+v", resp)
	}
	writeTestPDU(t, conn2, PDU{CommandID: CommandSubmitSM, Sequence: 2, Body: withRef(42)})
	if resp := readTestPDU(t, conn2); resp.CommandStatus != StatusOK {
		t.Fatalf("submit3=%+v", resp)
	}

	submitter.mu.Lock()
	keys := append([]string(nil), submitter.keys...)
	submitter.mu.Unlock()
	if len(keys) != 3 {
		t.Fatalf("expected 3 submits, got %d (%v)", len(keys), keys)
	}
	if keys[0] == keys[1] || keys[0] == keys[2] || keys[1] == keys[2] {
		t.Fatalf("wrapped 16-bit user_message_reference collided across submits/binds: %v", keys)
	}
}

func TestServerConfigurationFailsClosedOutsideLocalCI(t *testing.T) {
	t.Parallel()
	config := testServerConfig()
	config.Environment = "production-primary"
	if err := config.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("production plaintext error=%v", err)
	}
	config.AllowPlaintext = false
	if err := config.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing TLS material error=%v", err)
	}
}

type fakeRepository struct {
	mu              sync.Mutex
	passwordView    []byte
	window          uint32
	tps             uint32
	recordedMessage string
	delivery        *Delivery
	claimed         bool
	settleCount     int
	settleAck       bool
}

func newFakeRepository() *fakeRepository { return &fakeRepository{window: 8, tps: 100} }

func (repository *fakeRepository) Bind(_ context.Context, request BindRequest) (Principal, bool, error) {
	repository.mu.Lock()
	repository.passwordView = request.Password
	repository.mu.Unlock()
	if request.SystemID != "customer-a" || string(request.Password) != "correct-horse-battery" || request.DeploymentID != testDeployment {
		return Principal{}, false, nil
	}
	return Principal{DeploymentID: testDeployment, TenantID: testTenant, PrincipalID: testPrincipal,
		CredentialID: testCredential, BrandID: testBrand, ConnectionID: request.ConnectionID, Mode: request.Mode,
		TPS: repository.tps, Window: repository.window, AllowedClasses: []string{"commercial", "transactional", "otp"},
		LeaseUntil: time.Now().Add(time.Minute)}, true, nil
}

func (repository *fakeRepository) RenewBind(context.Context, Principal) (bool, error) {
	return true, nil
}

func (repository *fakeRepository) CloseBind(context.Context, Principal) error { return nil }

func (repository *fakeRepository) AuthorizeSubmit(_ context.Context, _ Principal, source, class string) (SubmitAuthorization, bool, error) {
	if source != "HEADER" || (class != "commercial" && class != "transactional" && class != "otp") {
		return SubmitAuthorization{}, false, nil
	}
	return SubmitAuthorization{HeaderID: testHeader, BrandID: testBrand}, true, nil
}

func (repository *fakeRepository) RecordSubmission(_ context.Context, _ Principal, messageID string, _ bool) error {
	repository.mu.Lock()
	repository.recordedMessage = messageID
	repository.mu.Unlock()
	return nil
}

func (repository *fakeRepository) ClaimDelivery(_ context.Context, _ Principal, sequence uint32) (Delivery, bool, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.delivery == nil || repository.claimed {
		return Delivery{}, false, nil
	}
	repository.claimed = true
	delivery := *repository.delivery
	delivery.Sequence = sequence
	return delivery, true, nil
}

func (repository *fakeRepository) SettleDelivery(_ context.Context, _ Principal, _ Delivery, acknowledged bool, _ uint32) error {
	repository.mu.Lock()
	repository.settleCount++
	repository.settleAck = acknowledged
	repository.mu.Unlock()
	return nil
}

type fakeSubmitter struct {
	mu      sync.Mutex
	command worker.SubmitCommand
	keys    []string
	block   <-chan struct{}
	err     error
}

func (submitter *fakeSubmitter) Submit(ctx context.Context, command worker.SubmitCommand) (worker.Response, bool, error) {
	submitter.mu.Lock()
	submitter.command = command
	submitter.keys = append(submitter.keys, command.IdempotencyKey)
	submitter.mu.Unlock()
	if submitter.block != nil {
		select {
		case <-ctx.Done():
			return worker.Response{}, false, ctx.Err()
		case <-submitter.block:
		}
	}
	if submitter.err != nil {
		return worker.Response{}, false, submitter.err
	}
	messageID := testMessage
	return worker.Response{BatchID: "90000000-0000-4000-8000-000000000001", AcceptedCount: 1,
		Items: []worker.ResponseItem{{Index: 0, Status: "accepted", MessageID: &messageID}}}, false, nil
}

func startTestServer(t *testing.T, repository Repository, submitter Submitter, mutate func(*Config)) (*Server, string, func()) {
	t.Helper()
	config := testServerConfig()
	if mutate != nil {
		mutate(&config)
	}
	resolver, err := NewFixtureInboundPayloadResolver(config.Environment)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServerWithInboundResolver(config, repository, submitter, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for server.Address() == "" {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("SMPP listener did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(4 * time.Second):
			t.Error("server did not drain")
		}
	}
	return server, server.Address(), stop
}

func testServerConfig() Config {
	return Config{Environment: "ci", DeploymentID: testDeployment, Address: "127.0.0.1:0", AllowPlaintext: true,
		MaxPDUBytes: 4096, MaxConnections: 32, ReadTimeout: time.Second, WriteTimeout: time.Second,
		IdleTimeout: 5 * time.Second, EnquireInterval: 5 * time.Second, EnquireTimeout: time.Second,
		BindLeaseRefresh: 5 * time.Second, DeliveryPoll: 100 * time.Millisecond,
		OperationTimeout: time.Second, DrainTimeout: time.Second}
}

func dialTestServer(t *testing.T, address string) net.Conn {
	t.Helper()
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	return connection
}

func bindPDU(command, sequence uint32, systemID, password string) PDU {
	body := appendCString(nil, systemID)
	body = appendCString(body, password)
	body = appendCString(body, "")
	body = append(body, 0x34, 0, 0)
	body = appendCString(body, "")
	return PDU{CommandID: command, Sequence: sequence, Body: body}
}

func writeTestPDU(t *testing.T, connection net.Conn, pdu PDU) {
	t.Helper()
	if err := WritePDU(connection, pdu, DefaultMaxPDUBytes); err != nil {
		t.Fatal(err)
	}
}

func readTestPDU(t *testing.T, connection net.Conn) PDU {
	t.Helper()
	pdu, err := ReadPDU(connection, DefaultMaxPDUBytes)
	if err != nil {
		t.Fatal(err)
	}
	return pdu
}

func cstringValue(body []byte) string {
	for index, character := range body {
		if character == 0 {
			return string(body[:index])
		}
	}
	return string(body)
}

func containsBytes(input, pattern []byte) bool {
	if len(pattern) == 0 || len(input) < len(pattern) {
		return false
	}
	for index := 0; index <= len(input)-len(pattern); index++ {
		match := true
		for offset := range pattern {
			if input[index+offset] != pattern[offset] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
