package providergateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	"github.com/kosmazlabs/smsforge/internal/integrations/provider/smppclient"
	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

var (
	ErrSMPPInbound               = errors.New("provider gateway: SMPP inbound unavailable")
	errSMPPUnsupportedDataCoding = errors.Join(ErrSMPPInbound, errors.New("unsupported SMPP data coding"))
)

const (
	smppBindingWaitTimeout  = 1500 * time.Millisecond
	smppBindingPollInterval = 100 * time.Millisecond
)

type smppInboundStore interface {
	provideringest.Repository
	StoreSecureBlobObserved(context.Context, provideringest.SecureBlobInput) (provideringest.SecureBlobObservation, error)
	LookupSecureBlobObservation(context.Context, provideringest.SecureBlobIdentity) (provideringest.SecureBlobObservation, bool, error)
	StoreQuarantine(context.Context, provideringest.QuarantineInput) (provideringest.QuarantineObservation, error)
	ProviderMessageBindingExists(context.Context, string, string, string) (bool, error)
}

type smppBindingWaitPolicy struct {
	timeout  time.Duration
	interval time.Duration
	wait     func(context.Context, time.Duration) error
}

type smppInboundBridge struct {
	mu           sync.RWMutex
	deploymentID string
	tenantID     string
	actorID      string
	providerID   string
	keyRef       string
	supportsDLR  bool
	supportsMO   bool
	credentials  CredentialBackend
	repository   smppInboundStore
	clock        systemClockPort
	bindingWait  smppBindingWaitPolicy
	service      *provideringest.Service
}

func newSMPPInboundBridge(
	deploymentID string,
	runtime RuntimeConfig,
	credentials CredentialBackend,
	repository smppInboundStore,
	clock systemClockPort,
) (*smppInboundBridge, error) {
	if !validUUID(deploymentID) || !validUUID(runtime.CallbackTenantID) || !validUUID(runtime.ActorID) ||
		!safeIdentifier(runtime.ProviderID, 128) || !approvedSecretReference(runtime.ProviderCredentialRef) ||
		(!runtime.SupportsDLR && !runtime.SupportsMO) || credentials == nil || repository == nil || clock == nil {
		return nil, ErrSMPPInbound
	}
	return &smppInboundBridge{
		deploymentID: deploymentID, tenantID: runtime.CallbackTenantID, actorID: runtime.ActorID,
		providerID: runtime.ProviderID, keyRef: runtime.ProviderCredentialRef,
		supportsDLR: runtime.SupportsDLR, supportsMO: runtime.SupportsMO,
		credentials: credentials, repository: repository, clock: clock,
		bindingWait: smppBindingWaitPolicy{
			timeout: smppBindingWaitTimeout, interval: smppBindingPollInterval, wait: waitSMPPBindingInterval,
		},
	}, nil
}

func (bridge *smppInboundBridge) Bind(adapter provider.ProviderAdapter) error {
	if bridge == nil || adapter == nil {
		return ErrSMPPInbound
	}
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if bridge.service != nil {
		return ErrSMPPInbound
	}
	service, err := provideringest.NewService(bridge.deploymentID, bridge.providerID, adapter, bridge.repository, bridge.clock)
	if err != nil {
		return ErrSMPPInbound
	}
	bridge.service = service
	return nil
}

func (bridge *smppInboundBridge) HandleDelivery(ctx context.Context, input smppclient.InboundPDU) error {
	if bridge == nil || ctx == nil || ctx.Err() != nil || input.Sequence == 0 || len(input.Body) < 10 || len(input.Body) > 4096 {
		return ErrSMPPInbound
	}
	bridge.mu.RLock()
	service := bridge.service
	bridge.mu.RUnlock()
	if service == nil {
		return ErrSMPPInbound
	}
	parsed, err := parseDeliverSM(input.Body)
	if err != nil {
		return ErrSMPPInbound
	}
	if parsed.delivery {
		if !bridge.supportsDLR {
			return ErrSMPPInbound
		}
	} else if !bridge.supportsMO {
		return ErrSMPPInbound
	}
	eventKey, err := smppInboundEventKey(input, parsed.delivery)
	if err != nil {
		return ErrSMPPInbound
	}
	blobID := provideringest.StableUUID(bridge.deploymentID, bridge.tenantID, bridge.providerID, "smpp-blob", eventKey)
	requestID := provideringest.StableUUID(bridge.deploymentID, bridge.tenantID, bridge.providerID, "smpp-request", eventKey)
	scoped, err := provideringest.WithRequestScope(ctx, provideringest.RequestScope{
		TenantID: bridge.tenantID, ActorID: bridge.actorID, RequestID: requestID,
	})
	if err != nil {
		return ErrSMPPInbound
	}
	observation, err := bridge.observeSecureBlob(scoped, blobID, eventKey, input.Body)
	if err != nil {
		return ErrSMPPInbound
	}
	reference := "enc://provider-ingest/" + blobID
	principal := provideringest.Principal{TenantID: bridge.tenantID, ProviderID: bridge.providerID}
	observedAt := observation.ObservedAt.UTC()
	var result provideringest.ApplyResult
	if parsed.delivery {
		normalizedMessageID, normalizeErr := smppclient.NormalizeMessageID(parsed.receiptedID)
		if normalizeErr != nil {
			return bridge.storeSemanticQuarantine(
				scoped, blobID, eventKey, "delivery",
				provideringest.QuarantineReasonInvalidProviderSemantics,
				observedAt, input.Body,
			)
		}
		if bridge.waitForProviderMessageBinding(scoped, normalizedMessageID) != nil {
			return ErrSMPPInbound
		}
		result, err = service.ApplyDelivery(scoped, principal, provideringest.DeliveryCallback{
			ProviderEventID: eventKey, ProviderMessageIDRaw: parsed.receiptedID, RawStatus: parsed.status,
			ProviderOccurredAt: observedAt, ReceivedAt: observedAt, EvidenceRef: reference,
		})
		if err != nil {
			switch {
			case errors.Is(err, provideringest.ErrUnknownOutcome):
				return bridge.storeSemanticQuarantine(
					scoped, blobID, eventKey, "delivery",
					provideringest.QuarantineReasonUnknownDLRStatus,
					observedAt, input.Body,
				)
			case errors.Is(err, provideringest.ErrInvalidProviderSemantics):
				return bridge.storeSemanticQuarantine(
					scoped, blobID, eventKey, "delivery",
					provideringest.QuarantineReasonInvalidProviderSemantics,
					observedAt, input.Body,
				)
			default:
				return ErrSMPPInbound
			}
		}
	} else {
		action, decodeErr := inboundAction(parsed.dataCoding, parsed.message)
		if decodeErr != nil {
			reason := provideringest.QuarantineReasonInvalidProviderSemantics
			if errors.Is(decodeErr, errSMPPUnsupportedDataCoding) {
				reason = provideringest.QuarantineReasonUnsupportedMODataCoding
			}
			return bridge.storeSemanticQuarantine(
				scoped, blobID, eventKey, "inbound", reason, observedAt, input.Body,
			)
		}
		sourceToken, tokenErr := bridge.sourceToken(scoped, parsed.source)
		if tokenErr != nil {
			return ErrSMPPInbound
		}
		result, err = service.ApplyInbound(scoped, principal, provideringest.InboundCallback{
			ProviderInboundID: eventKey, ShortCode: canonicalShortCode(parsed.destination), SourceToken: sourceToken,
			EncryptedSourceRef: reference + "/source", EncryptedBodyRef: reference + "/body",
			RawAction: action, ReceivedAt: observedAt,
		})
		if err != nil {
			if errors.Is(err, provideringest.ErrUnknownOutcome) ||
				errors.Is(err, provideringest.ErrInvalidProviderSemantics) {
				return bridge.storeSemanticQuarantine(
					scoped, blobID, eventKey, "inbound",
					provideringest.QuarantineReasonInvalidProviderSemantics,
					observedAt, input.Body,
				)
			}
			return ErrSMPPInbound
		}
	}
	switch result.Outcome {
	case provideringest.OutcomeApplied, provideringest.OutcomeReplay, provideringest.OutcomeStale:
		return nil
	default:
		return ErrSMPPInbound
	}
}

func smppInboundEventKey(input smppclient.InboundPDU, delivery bool) (string, error) {
	if input.Sequence == 0 || len(input.Body) == 0 {
		return "", ErrSMPPInbound
	}
	bodyDigest := sha256.Sum256(input.Body)
	if delivery {
		return "smpp-" + hex.EncodeToString(bodyDigest[:]), nil
	}
	if input.SessionID == (smppclient.InboundSessionID{}) {
		return "", ErrSMPPInbound
	}
	domainDigest := sha256.Sum256([]byte("sms-platform/smpp-mo-event/v1"))
	var material [sha256.Size + len(smppclient.InboundSessionID{}) + 4 + sha256.Size]byte
	copy(material[:sha256.Size], domainDigest[:])
	copy(material[sha256.Size:], input.SessionID[:])
	binary.BigEndian.PutUint32(material[sha256.Size+len(smppclient.InboundSessionID{}):], input.Sequence)
	copy(material[sha256.Size+len(smppclient.InboundSessionID{})+4:], bodyDigest[:])
	eventDigest := sha256.Sum256(material[:])
	zero(material[:])
	return "smpp-mo-" + hex.EncodeToString(eventDigest[:]), nil
}

func (bridge *smppInboundBridge) observeSecureBlob(
	ctx context.Context,
	blobID, eventKey string,
	plaintext []byte,
) (provideringest.SecureBlobObservation, error) {
	if bridge == nil || bridge.repository == nil || ctx == nil || ctx.Err() != nil ||
		!validUUID(blobID) || eventKey == "" || len(plaintext) == 0 {
		return provideringest.SecureBlobObservation{}, ErrSMPPInbound
	}
	identity := provideringest.SecureBlobIdentity{
		TenantID: bridge.tenantID, ID: blobID, ProviderID: bridge.providerID, ProviderEventKey: eventKey,
	}
	observation, found, err := bridge.repository.LookupSecureBlobObservation(ctx, identity)
	if err != nil {
		return provideringest.SecureBlobObservation{}, ErrSMPPInbound
	}
	if found {
		if !validSMPPLookupObservation(observation) {
			return provideringest.SecureBlobObservation{}, ErrSMPPInbound
		}
		return observation, nil
	}

	nonce, ciphertext, err := bridge.seal(ctx, blobID, eventKey, plaintext)
	if err != nil {
		zero(nonce)
		zero(ciphertext)
		return provideringest.SecureBlobObservation{}, ErrSMPPInbound
	}
	defer zero(nonce)
	defer zero(ciphertext)
	ciphertextHash := sha256.Sum256(ciphertext)
	observation, err = bridge.repository.StoreSecureBlobObserved(ctx, provideringest.SecureBlobInput{
		TenantID: bridge.tenantID, ID: blobID, ProviderID: bridge.providerID, ProviderEventKey: eventKey,
		KeyRef: bridge.keyRef, Nonce: nonce, Ciphertext: ciphertext, CiphertextHash: ciphertextHash,
	})
	if err == nil {
		if !validSMPPStoredObservation(observation) {
			return provideringest.SecureBlobObservation{}, ErrSMPPInbound
		}
		return observation, nil
	}

	observation, found, err = bridge.repository.LookupSecureBlobObservation(ctx, identity)
	if err != nil || !found || !validSMPPLookupObservation(observation) {
		return provideringest.SecureBlobObservation{}, ErrSMPPInbound
	}
	return observation, nil
}

func (bridge *smppInboundBridge) storeSemanticQuarantine(
	ctx context.Context,
	blobID, eventKey, callbackKind, reasonCode string,
	observedAt time.Time,
	rawPDU []byte,
) error {
	validReasonKind := (callbackKind == "delivery" &&
		(reasonCode == provideringest.QuarantineReasonUnknownDLRStatus ||
			reasonCode == provideringest.QuarantineReasonInvalidProviderSemantics)) ||
		(callbackKind == "inbound" &&
			(reasonCode == provideringest.QuarantineReasonUnsupportedMODataCoding ||
				reasonCode == provideringest.QuarantineReasonInvalidProviderSemantics))
	if bridge == nil || bridge.repository == nil || ctx == nil || ctx.Err() != nil ||
		!validUUID(blobID) || eventKey == "" || !validReasonKind ||
		observedAt.IsZero() || len(rawPDU) == 0 {
		return ErrSMPPInbound
	}
	quarantineID := provideringest.StableUUID(
		bridge.deploymentID, bridge.tenantID, bridge.providerID,
		"smpp-quarantine", callbackKind, eventKey,
	)
	outboxID := provideringest.StableUUID(
		quarantineID, "provider-ingest-quarantine-outbox",
	)
	requestHash := sha256.Sum256(rawPDU)
	observation, err := bridge.repository.StoreQuarantine(ctx, provideringest.QuarantineInput{
		TenantID: bridge.tenantID, ID: quarantineID, ProviderID: bridge.providerID,
		CallbackKind: callbackKind, ProviderEventKey: eventKey, BlobID: blobID,
		ReasonCode: reasonCode, ObservedAt: observedAt.UTC(),
		RequestHash: requestHash, OutboxID: outboxID,
	})
	if err != nil ||
		(observation.Decision != "stored" && observation.Decision != "replay") ||
		observation.ResourceID != quarantineID ||
		!observation.ObservedAt.Equal(observedAt) ||
		observation.QuarantinedAt.IsZero() ||
		observation.QuarantinedAt.Before(observation.ObservedAt) {
		return ErrSMPPInbound
	}
	return nil
}

func validSMPPStoredObservation(observation provideringest.SecureBlobObservation) bool {
	return (observation.Decision == "stored" || observation.Decision == "replay") &&
		!observation.ObservedAt.IsZero()
}

func validSMPPLookupObservation(observation provideringest.SecureBlobObservation) bool {
	return observation.Decision == "replay" && !observation.ObservedAt.IsZero()
}

func (bridge *smppInboundBridge) waitForProviderMessageBinding(ctx context.Context, normalizedMessageID string) error {
	if bridge == nil || bridge.repository == nil || ctx == nil || ctx.Err() != nil || normalizedMessageID == "" ||
		bridge.bindingWait.timeout <= 0 || bridge.bindingWait.interval <= 0 ||
		bridge.bindingWait.interval > bridge.bindingWait.timeout || bridge.bindingWait.wait == nil {
		return ErrSMPPInbound
	}
	waitContext, cancel := context.WithTimeout(ctx, bridge.bindingWait.timeout)
	defer cancel()
	maximumChecks := int(bridge.bindingWait.timeout/bridge.bindingWait.interval) + 1
	for check := 0; check < maximumChecks; check++ {
		if waitContext.Err() != nil {
			return ErrSMPPInbound
		}
		exists, err := bridge.repository.ProviderMessageBindingExists(
			waitContext, bridge.tenantID, bridge.providerID, normalizedMessageID,
		)
		if err != nil {
			return ErrSMPPInbound
		}
		if exists {
			return nil
		}
		if check == maximumChecks-1 || bridge.bindingWait.wait(waitContext, bridge.bindingWait.interval) != nil {
			return ErrSMPPInbound
		}
	}
	return ErrSMPPInbound
}

func waitSMPPBindingInterval(ctx context.Context, interval time.Duration) error {
	if ctx == nil || ctx.Err() != nil || interval <= 0 {
		return ErrSMPPInbound
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (bridge *smppInboundBridge) seal(ctx context.Context, blobID, eventKey string, plaintext []byte) ([]byte, []byte, error) {
	nonce, ciphertext, err := sealProviderBlob(
		ctx, bridge.credentials, bridge.keyRef, bridge.deploymentID, bridge.tenantID, bridge.providerID,
		"smpp-inbound-v1", blobID, eventKey, plaintext,
	)
	if err != nil {
		return nil, nil, ErrSMPPInbound
	}
	return nonce, ciphertext, nil
}

func (bridge *smppInboundBridge) sourceToken(ctx context.Context, source []byte) (string, error) {
	if bridge == nil || len(source) == 0 || len(source) > 20 {
		return "", ErrSMPPInbound
	}
	token, err := providerSourceToken(ctx, bridge.credentials, bridge.keyRef, bridge.tenantID, source)
	if err != nil {
		return "", ErrSMPPInbound
	}
	return hex.EncodeToString(token[:]), nil
}

type deliverSM struct {
	source, destination, message []byte
	dataCoding                   byte
	delivery                     bool
	receiptedID, status          string
}

type smppCursor struct {
	raw    []byte
	offset int
}

func (cursor *smppCursor) cstring(maximum int) ([]byte, error) {
	if cursor == nil || maximum < 0 || cursor.offset >= len(cursor.raw) {
		return nil, ErrSMPPInbound
	}
	end := bytes.IndexByte(cursor.raw[cursor.offset:], 0)
	if end < 0 || end > maximum {
		return nil, ErrSMPPInbound
	}
	value := cursor.raw[cursor.offset : cursor.offset+end]
	cursor.offset += end + 1
	return value, nil
}

func (cursor *smppCursor) byteValue() (byte, error) {
	if cursor == nil || cursor.offset >= len(cursor.raw) {
		return 0, ErrSMPPInbound
	}
	value := cursor.raw[cursor.offset]
	cursor.offset++
	return value, nil
}

func parseDeliverSM(raw []byte) (deliverSM, error) {
	cursor := smppCursor{raw: raw}
	if _, err := cursor.cstring(6); err != nil {
		return deliverSM{}, err
	}
	if _, err := cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	if _, err := cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	source, err := cursor.cstring(20)
	if err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	destination, err := cursor.cstring(20)
	if err != nil {
		return deliverSM{}, err
	}
	esm, err := cursor.byteValue()
	if err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.cstring(16); err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.cstring(16); err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	coding, err := cursor.byteValue()
	if err != nil {
		return deliverSM{}, err
	}
	if _, err = cursor.byteValue(); err != nil {
		return deliverSM{}, err
	}
	length, err := cursor.byteValue()
	if err != nil || cursor.offset+int(length) > len(raw) {
		return deliverSM{}, ErrSMPPInbound
	}
	message := raw[cursor.offset : cursor.offset+int(length)]
	cursor.offset += int(length)
	tlvs := map[uint16][]byte{}
	for cursor.offset < len(raw) {
		if len(raw)-cursor.offset < 4 {
			return deliverSM{}, ErrSMPPInbound
		}
		tag := binary.BigEndian.Uint16(raw[cursor.offset:])
		size := int(binary.BigEndian.Uint16(raw[cursor.offset+2:]))
		cursor.offset += 4
		if size < 0 || cursor.offset+size > len(raw) {
			return deliverSM{}, ErrSMPPInbound
		}
		if _, exists := tlvs[tag]; exists {
			return deliverSM{}, ErrSMPPInbound
		}
		tlvs[tag] = raw[cursor.offset : cursor.offset+size]
		cursor.offset += size
	}
	if payload, ok := tlvs[0x0424]; ok {
		if len(message) != 0 || len(payload) == 0 || len(payload) > 4096 {
			return deliverSM{}, ErrSMPPInbound
		}
		message = payload
	}
	id, status, receiptErr := receiptFields(message)
	if receiptErr != nil {
		return deliverSM{}, ErrSMPPInbound
	}
	if value, ok := tlvs[0x001e]; ok {
		for len(value) > 0 && value[len(value)-1] == 0 {
			value = value[:len(value)-1]
		}
		if len(value) == 0 || len(value) > 128 {
			return deliverSM{}, ErrSMPPInbound
		}
		id = string(value)
	}
	if value, ok := tlvs[0x0427]; ok {
		if len(value) != 1 {
			return deliverSM{}, ErrSMPPInbound
		}
		status = messageState(value[0])
	}
	delivery := esm&0x04 != 0 || id != "" || status != ""
	if delivery && (!safeIdentifier(id, 128) || status == "") {
		return deliverSM{}, ErrSMPPInbound
	}
	if !delivery && (len(source) == 0 || len(destination) == 0 || len(message) == 0) {
		return deliverSM{}, ErrSMPPInbound
	}
	return deliverSM{
		source: source, destination: destination, message: message, dataCoding: coding,
		delivery: delivery, receiptedID: id, status: status,
	}, nil
}

func receiptFields(message []byte) (string, string, error) {
	var id, status string
	for _, field := range bytes.Fields(message) {
		if len(field) >= 3 && bytes.EqualFold(field[:3], []byte("id:")) {
			value := field[3:]
			if len(value) == 0 || len(value) > 128 {
				return "", "", ErrSMPPInbound
			}
			id = string(value)
		}
		if len(field) >= 5 && bytes.EqualFold(field[:5], []byte("stat:")) {
			value := field[5:]
			if len(value) == 0 || len(value) > 16 {
				return "", "", ErrSMPPInbound
			}
			status = string(value)
		}
	}
	return id, status, nil
}

func messageState(value byte) string {
	switch value {
	case 2:
		return "DELIVRD"
	case 3:
		return "EXPIRED"
	case 5:
		return "UNDELIV"
	case 8:
		return "REJECTD"
	case 1, 4, 6, 7:
		return "UNKNOWN"
	default:
		return ""
	}
}

func canonicalShortCode(raw []byte) string {
	if len(raw) > 0 && raw[0] == '+' {
		raw = raw[1:]
	}
	return string(raw)
}

func inboundAction(coding byte, body []byte) (string, error) {
	switch coding {
	case 0, 1:
		return canonicalInboundAction(body), nil
	case 8:
		if len(body)%2 != 0 {
			return "", ErrSMPPInbound
		}
		values := make([]uint16, len(body)/2)
		for index := range values {
			values[index] = binary.BigEndian.Uint16(body[index*2:])
		}
		runes := utf16.Decode(values)
		for index := range values {
			values[index] = 0
		}
		encoded := make([]byte, 0, len(body))
		for _, value := range runes {
			encoded = utf8.AppendRune(encoded, value)
		}
		for index := range runes {
			runes[index] = 0
		}
		action := canonicalInboundAction(encoded)
		zero(encoded)
		return action, nil
	default:
		return "", errSMPPUnsupportedDataCoding
	}
}

func canonicalInboundAction(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	switch {
	case matchesCanonicalAction(trimmed, "RET"):
		return "RET"
	case matchesCanonicalAction(trimmed, "STOP"):
		return "STOP"
	case matchesCanonicalAction(trimmed, "IPTAL"):
		return "IPTAL"
	case matchesCanonicalAction(trimmed, "İPTAL"):
		return "İPTAL"
	case matchesCanonicalAction(trimmed, "CIKIS"):
		return "CIKIS"
	case matchesCanonicalAction(trimmed, "ÇIKIŞ"):
		return "ÇIKIŞ"
	default:
		return "MESSAGE"
	}
}

func matchesCanonicalAction(body []byte, canonical string) bool {
	for _, expected := range canonical {
		actual, size := utf8.DecodeRune(body)
		if size == 0 || (actual == utf8.RuneError && size == 1) ||
			unicode.ToUpper(actual) != expected {
			return false
		}
		body = body[size:]
	}
	return len(body) == 0
}

var _ smppclient.InboundHandler = (*smppInboundBridge)(nil)
