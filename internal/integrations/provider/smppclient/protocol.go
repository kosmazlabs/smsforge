// Package smppclient owns the bounded SMPP 3.4 client transport shared by
// provider adapters. It deliberately exposes provider-neutral results only and
// never logs protocol bodies, addresses, or credentials.
package smppclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/smpp"
)

const (
	commandBindTransceiver     uint32 = 0x00000009
	commandBindTransceiverResp uint32 = 0x80000009
	commandSubmitSM            uint32 = 0x00000004
	commandSubmitSMResp        uint32 = 0x80000004
	commandDeliverSM           uint32 = 0x00000005
	commandDeliverSMResp       uint32 = 0x80000005
	commandUnbind              uint32 = 0x00000006
	commandUnbindResp          uint32 = 0x80000006
	commandEnquireLink         uint32 = 0x00000015
	commandEnquireLinkResp     uint32 = 0x80000015
	commandGenericNACK         uint32 = 0x80000000

	StatusOK                uint32 = 0x00000000
	StatusInvalidMessageLen uint32 = 0x00000001
	StatusInvalidSource     uint32 = 0x0000000a
	StatusInvalidDest       uint32 = 0x0000000b
	StatusBindFailed        uint32 = 0x0000000d
	StatusInvalidPassword   uint32 = 0x0000000e
	StatusInvalidSystemID   uint32 = 0x0000000f
	StatusQueueFull         uint32 = 0x00000014
	StatusThrottled         uint32 = 0x00000058
	StatusInvalidDataCoding uint32 = 0x00000103
	StatusSystemError       uint32 = 0x00000008

	tagUserMessageReference uint16 = 0x0204
	tagSARMessageReference  uint16 = 0x020c
	tagSARTotalSegments     uint16 = 0x020e
	tagSARSegmentSequence   uint16 = 0x020f
	tagMessagePayload       uint16 = 0x0424
)

var errMalformedProtocol = errors.New("smpp client: malformed provider response")

// SubmitPart is one already encoded SMS part. Body is owned by the caller and
// must be zeroed after Submit returns. For UDH mode, Body includes the UDH and
// ESMClass has bit 0x40. For SAR mode, all three SAR fields are required.
type SubmitPart struct {
	Body         []byte
	DataCoding   byte
	ESMClass     byte
	SARReference uint16
	SARTotal     byte
	SARSequence  byte
}

type SubmitRequest struct {
	SourceAddress      []byte
	DestinationAddress []byte
	SourceTON          byte
	SourceNPI          byte
	DestinationTON     byte
	DestinationNPI     byte
	RegisteredDelivery byte
	ValidityPeriod     []byte
	Reference          uint16
	Part               SubmitPart
}

type SubmitResponse struct {
	Status    uint32
	MessageID string
}

func encodeBind(systemID, password []byte, systemType string, ton, npi byte) ([]byte, error) {
	if !validCStringBytes(systemID, 15, 1) || !validCStringBytes(password, 8, 1) ||
		len(systemType) > 12 || strings.IndexByte(systemType, 0) >= 0 {
		return nil, ErrInvalidConfig
	}
	var body bytes.Buffer
	writeCStringBytes(&body, systemID)
	writeCStringBytes(&body, password)
	writeCStringBytes(&body, []byte(systemType))
	body.WriteByte(0x34)
	body.WriteByte(ton)
	body.WriteByte(npi)
	body.WriteByte(0)
	return body.Bytes(), nil
}

func encodeSubmit(request SubmitRequest, maxPayload int) ([]byte, error) {
	if !validAddress(request.SourceAddress) || !validAddress(request.DestinationAddress) ||
		len(request.Part.Body) == 0 || len(request.Part.Body) > maxPayload ||
		len(request.ValidityPeriod) > 16 || bytes.IndexByte(request.ValidityPeriod, 0) >= 0 {
		return nil, ErrInvalidRequest
	}
	if request.Part.SARTotal != 0 {
		if request.Part.SARTotal < 2 || request.Part.SARSequence == 0 ||
			request.Part.SARSequence > request.Part.SARTotal || request.Part.SARReference == 0 {
			return nil, ErrInvalidRequest
		}
	} else if request.Part.SARReference != 0 || request.Part.SARSequence != 0 {
		return nil, ErrInvalidRequest
	}

	var body bytes.Buffer
	body.WriteByte(0) // service_type
	body.WriteByte(request.SourceTON)
	body.WriteByte(request.SourceNPI)
	writeCStringBytes(&body, request.SourceAddress)
	body.WriteByte(request.DestinationTON)
	body.WriteByte(request.DestinationNPI)
	writeCStringBytes(&body, request.DestinationAddress)
	body.WriteByte(request.Part.ESMClass)
	body.WriteByte(0) // protocol_id
	body.WriteByte(0) // priority_flag
	body.WriteByte(0) // schedule_delivery_time
	writeCStringBytes(&body, request.ValidityPeriod)
	body.WriteByte(request.RegisteredDelivery)
	body.WriteByte(0) // replace_if_present_flag
	body.WriteByte(request.Part.DataCoding)
	body.WriteByte(0) // sm_default_msg_id
	if len(request.Part.Body) <= 254 {
		body.WriteByte(byte(len(request.Part.Body)))
		body.Write(request.Part.Body)
	} else {
		body.WriteByte(0)
		writeTLV(&body, tagMessagePayload, request.Part.Body)
	}
	if request.Reference != 0 {
		var value [2]byte
		binary.BigEndian.PutUint16(value[:], request.Reference)
		writeTLV(&body, tagUserMessageReference, value[:])
	}
	if request.Part.SARTotal != 0 {
		var reference [2]byte
		binary.BigEndian.PutUint16(reference[:], request.Part.SARReference)
		writeTLV(&body, tagSARMessageReference, reference[:])
		writeTLV(&body, tagSARTotalSegments, []byte{request.Part.SARTotal})
		writeTLV(&body, tagSARSegmentSequence, []byte{request.Part.SARSequence})
	}
	return body.Bytes(), nil
}

func parseSubmitResponse(pdu smpp.PDU) (SubmitResponse, error) {
	if pdu.CommandID != commandSubmitSMResp {
		return SubmitResponse{}, errMalformedProtocol
	}
	if pdu.CommandStatus != StatusOK {
		if len(pdu.Body) > 65 {
			return SubmitResponse{}, errMalformedProtocol
		}
		return SubmitResponse{Status: pdu.CommandStatus}, nil
	}
	messageID, ok := readCString(pdu.Body, 64)
	if !ok || !safeMessageID(messageID) {
		return SubmitResponse{}, errMalformedProtocol
	}
	return SubmitResponse{Status: StatusOK, MessageID: messageID}, nil
}

// writePDU owns its encoded frame so credential/address/message bytes can be
// zeroed immediately. It also handles legal short writes instead of silently
// accepting a truncated frame.
func writePDU(writer io.Writer, pdu smpp.PDU, maxBytes uint32) error {
	if writer == nil || pdu.Sequence == 0 {
		return errMalformedProtocol
	}
	if maxBytes < smpp.HeaderLength || maxBytes > smpp.DefaultMaxPDUBytes {
		maxBytes = smpp.DefaultMaxPDUBytes
	}
	length := smpp.HeaderLength + len(pdu.Body)
	if length > int(maxBytes) {
		return smpp.ErrPDUTooLarge
	}
	encoded := make([]byte, length)
	defer zero(encoded)
	binary.BigEndian.PutUint32(encoded[0:4], uint32(length))
	binary.BigEndian.PutUint32(encoded[4:8], pdu.CommandID)
	binary.BigEndian.PutUint32(encoded[8:12], pdu.CommandStatus)
	binary.BigEndian.PutUint32(encoded[12:16], pdu.Sequence)
	copy(encoded[smpp.HeaderLength:], pdu.Body)
	for len(encoded) > 0 {
		written, err := writer.Write(encoded)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(encoded) {
			return io.ErrShortWrite
		}
		encoded = encoded[written:]
	}
	return nil
}

// NormalizeMessageID preserves the raw identifier at the port while producing
// a stable matching form for decimal/hex and opaque SMPP identifiers.
func NormalizeMessageID(raw string) (string, error) {
	if !safeMessageID(raw) {
		return "", errMalformedProtocol
	}
	value := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(value), "0x") {
		parsed, err := strconv.ParseUint(value[2:], 16, 64)
		if err != nil {
			return "", errMalformedProtocol
		}
		return strconv.FormatUint(parsed, 10), nil
	}
	if parsed, err := strconv.ParseUint(value, 10, 64); err == nil {
		return strconv.FormatUint(parsed, 10), nil
	}
	return strings.ToLower(value), nil
}

// Reference derives a non-secret 16-bit SMPP reference from the persisted
// attempt identifier. Zero is skipped because some SMSCs reserve it.
func Reference(attemptID string) uint16 {
	digest := sha256.Sum256([]byte(attemptID))
	value := binary.BigEndian.Uint16(digest[:2])
	if value == 0 {
		return 1
	}
	return value
}

func writeTLV(buffer *bytes.Buffer, tag uint16, value []byte) {
	var header [4]byte
	binary.BigEndian.PutUint16(header[:2], tag)
	binary.BigEndian.PutUint16(header[2:], uint16(len(value)))
	buffer.Write(header[:])
	buffer.Write(value)
}

func writeCStringBytes(buffer *bytes.Buffer, value []byte) {
	buffer.Write(value)
	buffer.WriteByte(0)
}

func validCStringBytes(value []byte, maximum, minimum int) bool {
	return len(value) >= minimum && len(value) <= maximum && bytes.IndexByte(value, 0) < 0
}

func validAddress(value []byte) bool {
	if !validCStringBytes(value, 20, 1) {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func safeMessageID(value string) bool {
	if len(value) == 0 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for index := range value {
		character := value[index]
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", rune(character))) {
			return false
		}
	}
	return true
}

func readCString(body []byte, maximum int) (string, bool) {
	position := bytes.IndexByte(body, 0)
	if position < 1 || position > maximum || position != len(body)-1 {
		return "", false
	}
	return string(body[:position]), true
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
