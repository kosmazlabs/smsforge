package localfixture_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/genericsmpp/localfixture"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/smpp"
)

const providerID = "dialogic-local-candidate"
const messageID = "50000000-0000-4000-8000-000000000001"
const attemptID = "60000000-0000-4000-8000-000000000001"

type secrets map[string][]byte

func (values secrets) ReadSecret(_ context.Context, key string) ([]byte, error) {
	value, ok := values[key]
	if !ok {
		return nil, errors.New("missing")
	}
	return append([]byte(nil), value...), nil
}

type payloads struct{}

func (payloads) Resolve(context.Context, provider.DispatchAttempt) (genericsmpp.Payload, error) {
	return genericsmpp.Payload{SourceAddress: []byte("BRAND"), DestinationAddress: []byte("+905551112233"), Parts: []genericsmpp.Part{{Body: []byte("hello")}}}, nil
}

type inbound struct {
	mu       sync.Mutex
	count    int
	valid    bool
	adapter  *genericsmpp.Adapter
	expected provider.DeliveryStatus
	statuses []provider.DeliveryStatus
}

func (handler *inbound) HandleDelivery(ctx context.Context, pdu smppclient.InboundPDU) error {
	messageID, status, err := strictDelivery(pdu.Body)
	normalizedStatus := provider.DeliveryStatus("")
	if err == nil && handler.adapter != nil {
		now := time.Unix(2, 0).UTC()
		var delivery provider.NormalizedDelivery
		delivery, err = handler.adapter.ParseDeliveryReport(ctx, provider.RawDelivery{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: messageID, RequestHash: core.HashCanonical("dlr", messageID), IdempotencyKey: "fixture-dlr-00000001"}, EventID: "70000000-0000-4000-8000-000000000001", ProviderID: providerID, ProviderMessageIDRaw: messageID, RawStatus: status, ProviderOccurredAt: now, ReceivedAt: now, EvidenceRef: "local-fixture"})
		if err == nil && (delivery.ProviderMessageIDNormalized != "1" || delivery.Status != handler.expected) {
			err = errors.New("unexpected normalized delivery")
		}
		if err == nil {
			normalizedStatus = delivery.Status
		}
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	first := handler.count == 0
	handler.count++
	if err == nil {
		handler.statuses = append(handler.statuses, normalizedStatus)
	}
	handler.valid = (first || handler.valid) && err == nil
	return err
}

func strictDelivery(body []byte) (string, string, error) {
	if len(body) < 20 || len(body) > 4096 {
		return "", "", errors.New("invalid delivery length")
	}
	offset := 0
	readCString := func(max int) (string, bool) {
		start := offset
		for offset < len(body) && offset-start <= max {
			if body[offset] == 0 {
				value := string(body[start:offset])
				offset++
				return value, true
			}
			offset++
		}
		return "", false
	}
	service, ok := readCString(6)
	if !ok || service != "" {
		return "", "", errors.New("service")
	}
	if offset+2 > len(body) || body[offset] != 0 || body[offset+1] != 0 {
		return "", "", errors.New("source ton npi")
	}
	offset += 2
	source, ok := readCString(21)
	if !ok || source != "fixture" {
		return "", "", errors.New("source")
	}
	if offset+2 > len(body) || body[offset] != 0 || body[offset+1] != 0 {
		return "", "", errors.New("destination ton npi")
	}
	offset += 2
	destination, ok := readCString(21)
	if !ok || destination != "client" {
		return "", "", errors.New("destination")
	}
	if offset+3 > len(body) || body[offset] != 0x04 || body[offset+1] != 0 || body[offset+2] != 0 {
		return "", "", errors.New("esm protocol priority")
	}
	offset += 3
	schedule, ok := readCString(17)
	if !ok || schedule != "" {
		return "", "", errors.New("schedule")
	}
	validity, ok := readCString(17)
	if !ok || validity != "" {
		return "", "", errors.New("validity")
	}
	if offset+5 > len(body) || body[offset] != 0 || body[offset+1] != 0 ||
		body[offset+2] != 0 || body[offset+3] != 0 {
		return "", "", errors.New("delivery flags")
	}
	offset += 4
	length := int(body[offset])
	offset++
	if length == 0 || offset+length > len(body) {
		return "", "", errors.New("receipt")
	}
	receipt := string(body[offset : offset+length])
	offset += length
	fields := strings.Fields(receipt)
	if len(fields) != 3 || !strings.HasPrefix(fields[0], "id:") || !strings.HasPrefix(fields[1], "stat:") || !strings.HasPrefix(fields[2], "err:") {
		return "", "", errors.New("receipt fields")
	}
	messageID, status := strings.TrimPrefix(fields[0], "id:"), strings.TrimPrefix(fields[1], "stat:")
	receiptError := strings.TrimPrefix(fields[2], "err:")
	if messageID == "" || status == "" || receiptError == "" {
		return "", "", errors.New("empty receipt value")
	}
	var tlvID string
	var state byte
	seenID := false
	seenState := false
	for offset < len(body) {
		if offset+4 > len(body) {
			return "", "", errors.New("tlv header")
		}
		tag, size := binary.BigEndian.Uint16(body[offset:offset+2]), int(binary.BigEndian.Uint16(body[offset+2:offset+4]))
		offset += 4
		if size < 1 || offset+size > len(body) {
			return "", "", errors.New("tlv size")
		}
		value := body[offset : offset+size]
		offset += size
		switch tag {
		case 0x001e:
			if seenID || size < 2 || value[size-1] != 0 || bytes.IndexByte(value[:size-1], 0) >= 0 {
				return "", "", errors.New("id tlv")
			}
			seenID = true
			tlvID = string(value[:size-1])
		case 0x0427:
			if seenState || size != 1 {
				return "", "", errors.New("state tlv")
			}
			seenState = true
			state = value[0]
		default:
			return "", "", errors.New("unexpected tlv")
		}
	}
	if !seenID || !seenState || tlvID != messageID {
		return "", "", errors.New("delivery mismatch")
	}
	expectedState, expectedError := byte(0), ""
	switch status {
	case "DELIVRD":
		expectedState = 2
		expectedError = "000"
	case "UNDELIV":
		expectedState = 5
		expectedError = "001"
	default:
		return "", "", errors.New("unsupported delivery status")
	}
	if state != expectedState || receiptError != expectedError {
		return "", "", errors.New("delivery status mismatch")
	}
	return messageID, status, nil
}

func independentAttemptReference(value string) uint16 {
	digest := sha256.Sum256([]byte(value))
	reference := binary.BigEndian.Uint16(digest[:2])
	if reference == 0 {
		return 1
	}
	return reference
}

func fixtureConfig(fault localfixture.DeliveryFault) localfixture.Config {
	sourceDigest := sha256.Sum256([]byte("BRAND"))
	destinationDigest := sha256.Sum256([]byte("+905551112233"))
	payloadDigest := sha256.Sum256([]byte("hello"))
	return localfixture.Config{
		Environment: core.EnvironmentLocal, AllowLocalFixture: true,
		SystemID: []byte("system01"), Password: []byte("pass1234"), ProviderMessageID: "0001",
		ExpectedSubmit: localfixture.ExpectedSubmitContract{
			SourceAddressSHA256: sourceDigest, DestinationAddressSHA256: destinationDigest,
			PayloadSHA256: payloadDigest, RegisteredDelivery: 1, DataCoding: 0,
			UserMessageReference: independentAttemptReference(attemptID),
		},
		MaxPDUBytes: 4096, Timeout: time.Second, DeliveryFault: fault,
	}
}
func adapterConfig(endpoint string, handler smppclient.InboundHandler) genericsmpp.Config {
	return genericsmpp.Config{ProviderID: providerID, Payloads: payloads{}, Capabilities: provider.Capabilities{SupportsAlphaSender: true, SupportsUCS2: true, SupportsDLR: true, MaxTPS: 100, SupportedCountries: []string{"TR"}, SupportedMessageClasses: []provider.MessageClass{provider.ClassTransactional}}, Transport: smppclient.Config{Endpoint: endpoint, AllowedEndpoints: []string{endpoint}, AllowLocalFixture: true, SystemIDRef: "system", PasswordRef: "password", Secrets: secrets{"system": []byte("system01"), "password": []byte("pass1234")}, Inbound: handler, MaxPDUBytes: 4096, MaxPayloadBytes: 512, InitialWindow: 1, MaxWindow: 2, MaxTPS: 1000, DialTimeout: 200 * time.Millisecond, OperationTimeout: 500 * time.Millisecond, EnquireInterval: time.Second, EnquireTimeout: 100 * time.Millisecond, ReconnectMin: 20 * time.Millisecond, ReconnectMax: 40 * time.Millisecond, ThrottleDelay: 100 * time.Millisecond}, ReconciliationIn: time.Minute, FinalizeTimeout: time.Second, Now: func() time.Time { return time.Unix(1, 0).UTC() }}
}
func attempt() provider.DispatchAttempt {
	return provider.DispatchAttempt{Meta: core.RequestMeta{TenantID: "tenant_synthetic", AggregateID: messageID, RequestHash: core.HashCanonical("fixture", messageID), IdempotencyKey: "fixture-fixture-00000001"}, DeploymentID: "deployment-primary", DeploymentEpoch: 1, MessageID: messageID, AttemptID: attemptID, RouteID: "route-dialogic", ProviderID: providerID, DuplicatePolicy: provider.PreferNoDuplicate, Message: provider.NormalizedMessage{MessageID: messageID, Class: provider.ClassTransactional, DestinationToken: "destination_token", EncryptedDestinationRef: "encrypted_destination", EncryptedBodyRef: "encrypted_body", Encoding: provider.EncodingGSM7, EncodedUnits: 5}}
}
func waitSnapshot(t *testing.T, fixture *localfixture.Fixture, predicate func(localfixture.Snapshot) bool) localfixture.Snapshot {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		snapshot := fixture.Snapshot()
		if predicate(snapshot) {
			return snapshot
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fixture observation deadline exceeded")
	return localfixture.Snapshot{}
}

func assertSubmitContractVerified(t *testing.T, snapshot localfixture.Snapshot) {
	t.Helper()
	if !snapshot.SubmitServiceTypeVerified || !snapshot.SubmitSourceAddressVerified ||
		!snapshot.SubmitDestinationAddressVerified || !snapshot.SubmitSourceTONNPIVerified ||
		!snapshot.SubmitDestinationTONNPIVerified || !snapshot.SubmitESMClassVerified ||
		!snapshot.SubmitProtocolPriorityVerified || !snapshot.SubmitScheduleValidityVerified ||
		!snapshot.SubmitDeliveryFlagsVerified || !snapshot.SubmitDataCodingVerified ||
		!snapshot.SubmitPayloadSHA256Verified || !snapshot.SubmitUserMessageReferenceVerified || !snapshot.SubmitContractVerified {
		t.Fatalf("submit contract not fully verified: %#v", snapshot)
	}
}
func TestRealAdapterSubmitAndWireDeliveryIDNormalize(t *testing.T) {
	config := fixtureConfig(localfixture.DeliveryValid)
	if got := fmt.Sprintf("%x", config.ExpectedSubmit.PayloadSHA256); got != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" {
		t.Fatalf("independent payload digest=%s", got)
	}
	fixture, err := localfixture.New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.Close() })
	handler := &inbound{expected: provider.DeliveryDelivered}
	adapter, err := genericsmpp.New(adapterConfig(fixture.Endpoint(), handler))
	if err != nil {
		t.Fatal(err)
	}
	handler.adapter = adapter
	t.Cleanup(func() { _ = adapter.Close() })
	result, err := adapter.Submit(context.Background(), attempt())
	if err != nil || result.Outcome != provider.SubmitAccepted || result.ProviderMessageIDRaw != "0001" || result.ProviderMessageIDNormalized != "1" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	snapshot := waitSnapshot(t, fixture, func(value localfixture.Snapshot) bool { return value.DeliverSMRespOKObserved })
	assertSubmitContractVerified(t, snapshot)
	if snapshot.BindCount != 1 || snapshot.SubmitCount != 1 || snapshot.DeliveryCount != 1 || snapshot.DeliveryResponseCount != 1 || !snapshot.SubmitDeliveryIDBound || snapshot.ProviderIDNormalized != "1" || snapshot.DeliveryIDNormalized != "1" {
		t.Fatalf("snapshot=%#v", snapshot)
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if handler.count != 1 || !handler.valid || len(handler.statuses) != 1 || handler.statuses[0] != provider.DeliveryDelivered {
		t.Fatalf("handler count=%d valid=%v statuses=%v", handler.count, handler.valid, handler.statuses)
	}
}

func TestRealAdapterUndeliveredIsAcknowledgedAndNormalized(t *testing.T) {
	fixture, err := localfixture.New(fixtureConfig(localfixture.DeliveryUndelivered))
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	handler := &inbound{expected: provider.DeliveryUndelivered}
	adapter, err := genericsmpp.New(adapterConfig(fixture.Endpoint(), handler))
	if err != nil {
		t.Fatal(err)
	}
	handler.adapter = adapter
	defer adapter.Close()
	result, err := adapter.Submit(context.Background(), attempt())
	if err != nil || result.Outcome != provider.SubmitAccepted {
		t.Fatalf("submit=%#v err=%v", result, err)
	}
	snapshot := waitSnapshot(t, fixture, func(value localfixture.Snapshot) bool { return value.DeliverSMRespOKObserved })
	assertSubmitContractVerified(t, snapshot)
	if snapshot.DeliveryResponseCount != 1 || !snapshot.SubmitDeliveryIDBound || !snapshot.ExpectedScenarioObserved {
		t.Fatalf("undelivered snapshot=%#v", snapshot)
	}
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if handler.count != 1 || !handler.valid || len(handler.statuses) != 1 || handler.statuses[0] != provider.DeliveryUndelivered {
		t.Fatalf("handler count=%d valid=%v statuses=%v", handler.count, handler.valid, handler.statuses)
	}
}

func TestStrictDeliveryRejectsDuplicateRequiredTLV(t *testing.T) {
	pdu, err := smpp.EncodeDelivery(smpp.DeliveryPDU{Sequence: 1, MessageID: "0001", SourceAddress: "fixture", DestinationAddr: "client", State: 2, ReceiptText: "id:0001 stat:DELIVRD err:000"})
	if err != nil {
		t.Fatal(err)
	}
	duplicateID := []byte{0, 0x1e, 0, 5, '0', '0', '0', '1', 0}
	pdu.Body = append(pdu.Body, duplicateID...)
	if _, _, err = strictDelivery(pdu.Body); err == nil {
		t.Fatal("duplicate receipted_message_id TLV accepted")
	}
}

func TestDeliveryFaultResponsesAndDuplicateWireBehavior(t *testing.T) {
	for _, fault := range []localfixture.DeliveryFault{localfixture.DeliveryDuplicate, localfixture.DeliveryStatusMismatch, localfixture.DeliveryWrongID, localfixture.DeliveryMalformed} {
		t.Run(string(fault), func(t *testing.T) {
			fixture, err := localfixture.New(fixtureConfig(fault))
			if err != nil {
				t.Fatal(err)
			}
			defer fixture.Close()
			handler := &inbound{expected: provider.DeliveryDelivered}
			adapter, err := genericsmpp.New(adapterConfig(fixture.Endpoint(), handler))
			if err != nil {
				t.Fatal(err)
			}
			handler.adapter = adapter
			defer adapter.Close()
			result, err := adapter.Submit(context.Background(), attempt())
			if err != nil || result.Outcome != provider.SubmitAccepted {
				t.Fatalf("submit=%#v err=%v", result, err)
			}
			snapshot := waitSnapshot(t, fixture, func(value localfixture.Snapshot) bool { return value.ExpectedScenarioObserved })
			assertSubmitContractVerified(t, snapshot)
			handler.mu.Lock()
			count := handler.count
			valid := handler.valid
			statuses := append([]provider.DeliveryStatus(nil), handler.statuses...)
			handler.mu.Unlock()
			if fault == localfixture.DeliveryDuplicate {
				if count != 2 || !valid || len(statuses) != 2 || snapshot.DeliveryCount != 2 || snapshot.DeliveryResponseCount != 2 || !snapshot.DuplicateWireObserved || !snapshot.DeliverSMRespOKObserved || !snapshot.SubmitDeliveryIDBound {
					t.Fatalf("duplicate wire observation: count=%d valid=%v statuses=%v snapshot=%#v", count, valid, statuses, snapshot)
				}
			} else if count != 1 || valid || len(statuses) != 0 || snapshot.DeliveryResponseCount != 1 || snapshot.DeliverSMRespOKObserved || snapshot.SubmitDeliveryIDBound {
				t.Fatalf("fault response observation: count=%d valid=%v statuses=%v snapshot=%#v", count, valid, statuses, snapshot)
			}
		})
	}
}

func TestProductionAndOptInAreRejectedBeforeListener(t *testing.T) {
	for _, mutate := range []func(*localfixture.Config){func(config *localfixture.Config) { config.Environment = core.EnvironmentProductionPrimary }, func(config *localfixture.Config) { config.AllowLocalFixture = false }} {
		config := fixtureConfig(localfixture.DeliveryValid)
		mutate(&config)
		fixture, err := localfixture.New(config)
		if !errors.Is(err, localfixture.ErrInvalidConfig) || fixture != nil {
			t.Fatalf("fixture=%v err=%v", fixture, err)
		}
	}
}

func TestSubmitContractRejectsDestinationMismatch(t *testing.T) {
	config := fixtureConfig(localfixture.DeliveryValid)
	config.ExpectedSubmit.DestinationAddressSHA256 = sha256.Sum256([]byte("+905550000000"))
	fixture, err := localfixture.New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	handler := &inbound{expected: provider.DeliveryDelivered}
	adapter, err := genericsmpp.New(adapterConfig(fixture.Endpoint(), handler))
	if err != nil {
		t.Fatal(err)
	}
	handler.adapter = adapter
	defer adapter.Close()
	result, submitErr := adapter.Submit(context.Background(), attempt())
	if submitErr == nil && result.Outcome == provider.SubmitAccepted {
		t.Fatalf("mismatched destination accepted: %#v", result)
	}
	snapshot := waitSnapshot(t, fixture, func(value localfixture.Snapshot) bool { return value.RejectedCount == 1 })
	if snapshot.SubmitCount != 0 || snapshot.SubmitContractVerified || snapshot.SubmitDestinationAddressVerified ||
		!snapshot.SubmitSourceAddressVerified || !snapshot.SubmitPayloadSHA256Verified || !snapshot.SubmitUserMessageReferenceVerified {
		t.Fatalf("destination mismatch snapshot=%#v", snapshot)
	}
}

func TestCloseWithoutConnectionAndCanceledSubmit(t *testing.T) {
	fixture, err := localfixture.New(fixtureConfig(localfixture.DeliveryValid))
	if err != nil {
		t.Fatal(err)
	}
	if err = fixture.Close(); err != nil {
		t.Fatal(err)
	}
	fixture, err = localfixture.New(fixtureConfig(localfixture.DeliveryValid))
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	adapter, err := genericsmpp.New(adapterConfig(fixture.Endpoint(), &inbound{}))
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = adapter.Submit(ctx, attempt()); err == nil {
		t.Fatal("canceled submit succeeded")
	}
	if snapshot := fixture.Snapshot(); snapshot.SubmitCount != 0 {
		t.Fatalf("canceled submit reached fixture: %#v", snapshot)
	}
}

func writeRawBindAndSubmit(t *testing.T, endpoint string) (net.Conn, smpp.PDU) {
	t.Helper()
	connection, err := net.DialTimeout("tcp4", endpoint, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	writeCString := func(buffer *bytes.Buffer, value string) { buffer.WriteString(value); buffer.WriteByte(0) }
	var bind bytes.Buffer
	writeCString(&bind, "system01")
	writeCString(&bind, "pass1234")
	writeCString(&bind, "")
	bind.Write([]byte{0x34, 0, 0})
	writeCString(&bind, "")
	if err = smpp.WritePDU(connection, smpp.PDU{CommandID: smpp.CommandBindTransceiver, Sequence: 1, Body: bind.Bytes()}, 4096); err != nil {
		t.Fatal(err)
	}
	if response, readErr := smpp.ReadPDU(connection, 4096); readErr != nil || response.CommandID != smpp.CommandBindTransceiverResp || response.Sequence != 1 || response.CommandStatus != smpp.StatusOK {
		t.Fatalf("bind response=%#v err=%v", response, readErr)
	}
	var submit bytes.Buffer
	writeCString(&submit, "")
	submit.Write([]byte{0, 0})
	writeCString(&submit, "BRAND")
	submit.Write([]byte{0, 0})
	writeCString(&submit, "+905551112233")
	submit.Write([]byte{0, 0, 0})
	writeCString(&submit, "")
	writeCString(&submit, "")
	submit.Write([]byte{1, 0, 0, 0, 5})
	submit.WriteString("hello")
	var reference [2]byte
	binary.BigEndian.PutUint16(reference[:], independentAttemptReference(attemptID))
	submit.Write([]byte{0x02, 0x04, 0, 2})
	submit.Write(reference[:])
	if err = smpp.WritePDU(connection, smpp.PDU{CommandID: smpp.CommandSubmitSM, Sequence: 2, Body: submit.Bytes()}, 4096); err != nil {
		t.Fatal(err)
	}
	if response, readErr := smpp.ReadPDU(connection, 4096); readErr != nil || response.CommandID != smpp.CommandSubmitSMResp || response.Sequence != 2 || response.CommandStatus != smpp.StatusOK {
		t.Fatalf("submit response=%#v err=%v", response, readErr)
	}
	delivery, err := smpp.ReadPDU(connection, 4096)
	if err != nil || delivery.CommandID != smpp.CommandDeliverSM || delivery.Sequence == 0 {
		t.Fatalf("delivery=%#v err=%v", delivery, err)
	}
	return connection, delivery
}

func TestFixtureRejectsWrongDeliverSMResponseSequence(t *testing.T) {
	fixture, err := localfixture.New(fixtureConfig(localfixture.DeliveryValid))
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	connection, delivery := writeRawBindAndSubmit(t, fixture.Endpoint())
	defer connection.Close()
	if err = smpp.WritePDU(connection, smpp.EmptyResponse(smpp.CommandDeliverSMResp, smpp.StatusOK, delivery.Sequence+1), 4096); err != nil {
		t.Fatal(err)
	}
	snapshot := waitSnapshot(t, fixture, func(value localfixture.Snapshot) bool { return value.RejectedCount == 1 })
	if snapshot.DeliveryResponseCount != 0 || snapshot.DeliverSMRespOKObserved {
		t.Fatalf("wrong sequence accepted: %#v", snapshot)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		retry, dialErr := net.DialTimeout("tcp4", fixture.Endpoint(), 20*time.Millisecond)
		if dialErr != nil {
			break
		}
		_ = retry.Close()
		if time.Now().After(deadline) {
			t.Fatal("terminal fixture listener remained open")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestInvalidConfigurationAndOversizeHeaderFailClosed(t *testing.T) {
	cases := []func(*localfixture.Config){
		func(c *localfixture.Config) { c.Environment = core.EnvironmentProductionDR }, func(c *localfixture.Config) { c.Environment = core.EnvironmentRestore },
		func(c *localfixture.Config) { c.Environment = core.EnvironmentStaging }, func(c *localfixture.Config) { c.Environment = "unknown" },
		func(c *localfixture.Config) { c.SystemID = []byte("x") }, func(c *localfixture.Config) { c.Password = []byte("short") },
		func(c *localfixture.Config) { c.ProviderMessageID = "unsafe id" }, func(c *localfixture.Config) { c.MaxPDUBytes = 15 },
		func(c *localfixture.Config) { c.Timeout = 49 * time.Millisecond }, func(c *localfixture.Config) { c.DeliveryFault = "unknown" },
		func(c *localfixture.Config) { c.SystemID = []byte("sys\x00tem") },
		func(c *localfixture.Config) { c.Password = []byte("pas\x001234") },
		func(c *localfixture.Config) { c.ExpectedSubmit.SourceAddressSHA256 = [sha256.Size]byte{} },
		func(c *localfixture.Config) { c.ExpectedSubmit.UserMessageReference = 0 },
		func(c *localfixture.Config) { c.ExpectedSubmit.RegisteredDelivery = 0 },
		func(c *localfixture.Config) { c.ExpectedSubmit.DataCoding = 3 },
		func(c *localfixture.Config) { c.ExpectedSubmit.ValidityPeriod = "\x00" },
	}
	for index, mutate := range cases {
		config := fixtureConfig(localfixture.DeliveryValid)
		mutate(&config)
		fixture, err := localfixture.New(config)
		if !errors.Is(err, localfixture.ErrInvalidConfig) || fixture != nil {
			t.Fatalf("case=%d fixture=%v err=%v", index, fixture, err)
		}
	}
	fixture, err := localfixture.New(fixtureConfig(localfixture.DeliveryValid))
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	connection, err := net.DialTimeout("tcp4", fixture.Endpoint(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	header := make([]byte, smpp.HeaderLength)
	binary.BigEndian.PutUint32(header[:4], 4097)
	binary.BigEndian.PutUint32(header[4:8], smpp.CommandBindTransceiver)
	binary.BigEndian.PutUint32(header[12:16], 1)
	if _, err = connection.Write(header); err != nil {
		t.Fatal(err)
	}
	waitSnapshot(t, fixture, func(value localfixture.Snapshot) bool { return value.RejectedCount == 1 })
}

func TestConcurrentCloseIsIdempotentAndSnapshotDoesNotExposePayload(t *testing.T) {
	fixture, err := localfixture.New(fixtureConfig(localfixture.DeliveryValid))
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := writeRawBindAndSubmit(t, fixture.Endpoint())
	defer connection.Close()
	var group sync.WaitGroup
	for index := 0; index < 16; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if closeErr := fixture.Close(); closeErr != nil {
				t.Errorf("close: %v", closeErr)
			}
		}()
	}
	group.Wait()
	snapshotText := fmt.Sprintf("%#v", fixture.Snapshot())
	for _, secret := range []string{"system01", "pass1234", "BRAND", "+905551112233", "hello"} {
		if strings.Contains(snapshotText, secret) {
			t.Fatalf("snapshot leaked %q: %s", secret, snapshotText)
		}
	}
	if strings.Contains(snapshotText, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") {
		t.Fatalf("snapshot leaked low-entropy payload digest: %s", snapshotText)
	}
}
