// Package smpp implements the tenant-facing SMPP 3.4 protocol boundary.
// It deliberately owns its bounded codec so third-party parser behavior cannot
// leak into authentication, tenant isolation, or the message application port.
package smpp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	HeaderLength       = 16
	DefaultMaxPDUBytes = 64 * 1024
	MaxMessageBytes    = 2000
	MaxSystemIDBytes   = 16
	MaxPasswordBytes   = 72

	CommandBindTransmitter     uint32 = 0x00000002
	CommandBindTransmitterResp uint32 = 0x80000002
	CommandSubmitSM            uint32 = 0x00000004
	CommandSubmitSMResp        uint32 = 0x80000004
	CommandDeliverSM           uint32 = 0x00000005
	CommandDeliverSMResp       uint32 = 0x80000005
	CommandUnbind              uint32 = 0x00000006
	CommandUnbindResp          uint32 = 0x80000006
	CommandBindTransceiver     uint32 = 0x00000009
	CommandBindTransceiverResp uint32 = 0x80000009
	CommandEnquireLink         uint32 = 0x00000015
	CommandEnquireLinkResp     uint32 = 0x80000015
	CommandGenericNACK         uint32 = 0x80000000

	StatusOK                uint32 = 0x00000000
	StatusInvalidCommandLen uint32 = 0x00000002
	StatusInvalidCommandID  uint32 = 0x00000003
	StatusInvalidBindState  uint32 = 0x00000004
	StatusAlreadyBound      uint32 = 0x00000005
	StatusSystemError       uint32 = 0x00000008
	StatusInvalidSource     uint32 = 0x0000000a
	StatusInvalidDest       uint32 = 0x0000000b
	StatusBindFailed        uint32 = 0x0000000d
	StatusMessageQueueFull  uint32 = 0x00000014
	StatusThrottled         uint32 = 0x00000058
	StatusInvalidTLVStream  uint32 = 0x000000c0
	StatusInvalidSequence   uint32 = 0x000000c3
	StatusInvalidDataCoding uint32 = 0x00000103

	tagReceiptedMessageID uint16 = 0x001e
	tagUserMessageRef     uint16 = 0x0204
	tagMessagePayload     uint16 = 0x0424
	tagMessageState       uint16 = 0x0427
)

var (
	ErrMalformedPDU = errors.New("malformed SMPP PDU")
	ErrPDUTooLarge  = errors.New("SMPP PDU exceeds configured bound")
	ErrUnsupported  = errors.New("unsupported SMPP value")
)

type PDU struct {
	CommandID     uint32
	CommandStatus uint32
	Sequence      uint32
	Body          []byte
}

type Bind struct {
	SystemID         string
	Password         []byte
	SystemType       string
	InterfaceVersion byte
	AddressTON       byte
	AddressNPI       byte
	AddressRange     string
}

type Submit struct {
	ServiceType          string
	SourceTON            byte
	SourceNPI            byte
	SourceAddress        string
	DestinationTON       byte
	DestinationNPI       byte
	DestinationAddress   string
	ESMClass             byte
	ProtocolID           byte
	PriorityFlag         byte
	ScheduleDeliveryTime string
	ValidityPeriod       string
	RegisteredDelivery   byte
	ReplaceIfPresent     byte
	DataCoding           byte
	DefaultMessageID     byte
	ShortMessage         []byte
	UserMessageReference *uint16
}

// ReadPDU reads exactly one bounded PDU. Callers own transport deadlines.
func ReadPDU(reader io.Reader, maxBytes uint32) (PDU, error) {
	if reader == nil {
		return PDU{}, ErrMalformedPDU
	}
	if maxBytes < HeaderLength || maxBytes > DefaultMaxPDUBytes {
		maxBytes = DefaultMaxPDUBytes
	}
	header := make([]byte, HeaderLength)
	if _, err := io.ReadFull(reader, header); err != nil {
		return PDU{}, err
	}
	length := binary.BigEndian.Uint32(header[0:4])
	if length < HeaderLength {
		return PDU{}, ErrMalformedPDU
	}
	if length > maxBytes {
		return PDU{}, ErrPDUTooLarge
	}
	body := make([]byte, int(length)-HeaderLength)
	if _, err := io.ReadFull(reader, body); err != nil {
		return PDU{}, err
	}
	return PDU{
		CommandID:     binary.BigEndian.Uint32(header[4:8]),
		CommandStatus: binary.BigEndian.Uint32(header[8:12]),
		Sequence:      binary.BigEndian.Uint32(header[12:16]),
		Body:          body,
	}, nil
}

func WritePDU(writer io.Writer, pdu PDU, maxBytes uint32) error {
	if writer == nil || pdu.Sequence == 0 {
		return ErrMalformedPDU
	}
	if maxBytes < HeaderLength || maxBytes > DefaultMaxPDUBytes {
		maxBytes = DefaultMaxPDUBytes
	}
	length := HeaderLength + len(pdu.Body)
	if length > int(maxBytes) {
		return ErrPDUTooLarge
	}
	encoded := make([]byte, length)
	binary.BigEndian.PutUint32(encoded[0:4], uint32(length))
	binary.BigEndian.PutUint32(encoded[4:8], pdu.CommandID)
	binary.BigEndian.PutUint32(encoded[8:12], pdu.CommandStatus)
	binary.BigEndian.PutUint32(encoded[12:16], pdu.Sequence)
	copy(encoded[HeaderLength:], pdu.Body)
	_, err := writer.Write(encoded)
	return err
}

func ParseBind(body []byte) (Bind, error) {
	cursor := bodyCursor{data: body}
	systemID, err := cursor.cstring(MaxSystemIDBytes)
	if err != nil || len(systemID) < 3 {
		return Bind{}, ErrMalformedPDU
	}
	password, err := cursor.bytesCString(MaxPasswordBytes)
	if err != nil || len(password) < 8 {
		zero(password)
		return Bind{}, ErrMalformedPDU
	}
	systemType, err := cursor.cstring(13)
	if err != nil {
		zero(password)
		return Bind{}, ErrMalformedPDU
	}
	version, ok := cursor.byte()
	if !ok {
		zero(password)
		return Bind{}, ErrMalformedPDU
	}
	ton, ok := cursor.byte()
	if !ok {
		zero(password)
		return Bind{}, ErrMalformedPDU
	}
	npi, ok := cursor.byte()
	if !ok {
		zero(password)
		return Bind{}, ErrMalformedPDU
	}
	addressRange, err := cursor.cstring(41)
	if err != nil || cursor.remaining() != 0 {
		zero(password)
		return Bind{}, ErrMalformedPDU
	}
	return Bind{SystemID: systemID, Password: password, SystemType: systemType,
		InterfaceVersion: version, AddressTON: ton, AddressNPI: npi, AddressRange: addressRange}, nil
}

func ParseSubmit(body []byte) (Submit, error) {
	cursor := bodyCursor{data: body}
	serviceType, err := cursor.cstring(6)
	if err != nil {
		return Submit{}, ErrMalformedPDU
	}
	sourceTON, ok := cursor.byte()
	if !ok {
		return Submit{}, ErrMalformedPDU
	}
	sourceNPI, ok := cursor.byte()
	if !ok {
		return Submit{}, ErrMalformedPDU
	}
	source, err := cursor.cstring(21)
	if err != nil {
		return Submit{}, ErrMalformedPDU
	}
	destTON, ok := cursor.byte()
	if !ok {
		return Submit{}, ErrMalformedPDU
	}
	destNPI, ok := cursor.byte()
	if !ok {
		return Submit{}, ErrMalformedPDU
	}
	destination, err := cursor.cstring(21)
	if err != nil {
		return Submit{}, ErrMalformedPDU
	}
	fixed := make([]byte, 3)
	if !cursor.copy(fixed) {
		return Submit{}, ErrMalformedPDU
	}
	schedule, err := cursor.cstring(17)
	if err != nil {
		return Submit{}, ErrMalformedPDU
	}
	validity, err := cursor.cstring(17)
	if err != nil {
		return Submit{}, ErrMalformedPDU
	}
	flags := make([]byte, 4)
	if !cursor.copy(flags) {
		return Submit{}, ErrMalformedPDU
	}
	messageLength, ok := cursor.byte()
	if !ok || int(messageLength) > cursor.remaining() {
		return Submit{}, ErrMalformedPDU
	}
	shortMessage := append([]byte(nil), cursor.data[cursor.offset:cursor.offset+int(messageLength)]...)
	cursor.offset += int(messageLength)
	var userReference *uint16
	var payload []byte
	seen := make(map[uint16]struct{})
	for cursor.remaining() > 0 {
		if cursor.remaining() < 4 {
			return Submit{}, ErrMalformedPDU
		}
		tagBytes := make([]byte, 2)
		lengthBytes := make([]byte, 2)
		_ = cursor.copy(tagBytes)
		_ = cursor.copy(lengthBytes)
		tag := binary.BigEndian.Uint16(tagBytes)
		length := int(binary.BigEndian.Uint16(lengthBytes))
		if length > cursor.remaining() {
			return Submit{}, ErrMalformedPDU
		}
		if _, duplicate := seen[tag]; duplicate {
			return Submit{}, ErrMalformedPDU
		}
		seen[tag] = struct{}{}
		value := cursor.data[cursor.offset : cursor.offset+length]
		cursor.offset += length
		switch tag {
		case tagUserMessageRef:
			if len(value) != 2 {
				return Submit{}, ErrMalformedPDU
			}
			reference := binary.BigEndian.Uint16(value)
			userReference = &reference
		case tagMessagePayload:
			if len(value) < 1 || len(value) > MaxMessageBytes {
				return Submit{}, ErrPDUTooLarge
			}
			payload = append([]byte(nil), value...)
		}
	}
	if len(payload) > 0 {
		if len(shortMessage) > 0 {
			return Submit{}, ErrMalformedPDU
		}
		shortMessage = payload
	}
	if len(shortMessage) < 1 || len(shortMessage) > MaxMessageBytes {
		return Submit{}, ErrMalformedPDU
	}
	return Submit{ServiceType: serviceType, SourceTON: sourceTON, SourceNPI: sourceNPI,
		SourceAddress: source, DestinationTON: destTON, DestinationNPI: destNPI,
		DestinationAddress: destination, ESMClass: fixed[0], ProtocolID: fixed[1], PriorityFlag: fixed[2],
		ScheduleDeliveryTime: schedule, ValidityPeriod: validity, RegisteredDelivery: flags[0],
		ReplaceIfPresent: flags[1], DataCoding: flags[2], DefaultMessageID: flags[3],
		ShortMessage: shortMessage, UserMessageReference: userReference}, nil
}

func DecodeMessage(dataCoding byte, payload []byte) (string, error) {
	if len(payload) < 1 || len(payload) > MaxMessageBytes {
		return "", ErrMalformedPDU
	}
	switch dataCoding {
	case 0x00, 0x01:
		return decodeGSM(payload)
	case 0x08:
		if len(payload)%2 != 0 {
			return "", ErrMalformedPDU
		}
		units := make([]uint16, len(payload)/2)
		for index := range units {
			units[index] = binary.BigEndian.Uint16(payload[index*2 : index*2+2])
		}
		for index, unit := range units {
			if 0xd800 <= unit && unit <= 0xdbff {
				if index+1 >= len(units) || units[index+1] < 0xdc00 || units[index+1] > 0xdfff {
					return "", ErrMalformedPDU
				}
			} else if 0xdc00 <= unit && unit <= 0xdfff && (index == 0 || units[index-1] < 0xd800 || units[index-1] > 0xdbff) {
				return "", ErrMalformedPDU
			}
		}
		result := string(utf16.Decode(units))
		if !utf8.ValidString(result) || result == "" {
			return "", ErrMalformedPDU
		}
		return result, nil
	default:
		return "", ErrUnsupported
	}
}

func EncodeCString(value string, max int) ([]byte, error) {
	if len(value) > max || bytes.IndexByte([]byte(value), 0) >= 0 {
		return nil, ErrMalformedPDU
	}
	result := make([]byte, len(value)+1)
	copy(result, value)
	return result, nil
}

func Response(commandID, status, sequence uint32, value string) (PDU, error) {
	body, err := EncodeCString(value, 64)
	if err != nil {
		return PDU{}, err
	}
	return PDU{CommandID: commandID, CommandStatus: status, Sequence: sequence, Body: body}, nil
}

func EmptyResponse(commandID, status, sequence uint32) PDU {
	return PDU{CommandID: commandID, CommandStatus: status, Sequence: sequence}
}

type DeliveryPDU struct {
	Sequence        uint32
	MessageID       string
	SourceAddress   string
	DestinationAddr string
	State           byte
	ReceiptText     string
}

func EncodeDelivery(input DeliveryPDU) (PDU, error) {
	if input.Sequence == 0 || input.MessageID == "" || len(input.MessageID) > 64 || len(input.ReceiptText) > 255 {
		return PDU{}, ErrMalformedPDU
	}
	var body bytes.Buffer
	writeCString := func(value string, max int) error {
		encoded, err := EncodeCString(value, max)
		if err == nil {
			_, err = body.Write(encoded)
		}
		return err
	}
	if err := writeCString("", 6); err != nil {
		return PDU{}, err
	}
	body.WriteByte(0)
	body.WriteByte(0)
	if err := writeCString(input.SourceAddress, 21); err != nil {
		return PDU{}, err
	}
	body.WriteByte(0)
	body.WriteByte(0)
	if err := writeCString(input.DestinationAddr, 21); err != nil {
		return PDU{}, err
	}
	body.Write([]byte{0x04, 0, 0}) // delivery receipt, protocol, priority
	if err := writeCString("", 17); err != nil {
		return PDU{}, err
	}
	if err := writeCString("", 17); err != nil {
		return PDU{}, err
	}
	body.Write([]byte{0, 0, 0, 0})
	body.WriteByte(byte(len(input.ReceiptText)))
	body.WriteString(input.ReceiptText)
	messageID, _ := EncodeCString(input.MessageID, 64)
	writeTLV(&body, tagReceiptedMessageID, messageID)
	writeTLV(&body, tagMessageState, []byte{input.State})
	return PDU{CommandID: CommandDeliverSM, Sequence: input.Sequence, Body: body.Bytes()}, nil
}

type InboundDeliveryPDU struct {
	Sequence        uint32
	SourceAddress   []byte
	DestinationAddr string
	ShortMessage    []byte
	DataCoding      byte
}

// EncodeInboundDelivery creates a canonical MO deliver_sm. The caller owns and
// must zero SourceAddress, ShortMessage and the returned PDU body after write.
func EncodeInboundDelivery(input InboundDeliveryPDU) (PDU, error) {
	if input.Sequence == 0 || len(input.SourceAddress) < 2 || len(input.SourceAddress) > 20 ||
		len(input.DestinationAddr) < 2 || len(input.DestinationAddr) > 20 ||
		len(input.ShortMessage) == 0 || len(input.ShortMessage) > 254 ||
		(input.DataCoding != 0 && input.DataCoding != 8) || bytes.IndexByte(input.SourceAddress, 0) >= 0 {
		return PDU{}, ErrMalformedPDU
	}
	var body bytes.Buffer
	writeString := func(value string, maximum int) error {
		encoded, err := EncodeCString(value, maximum)
		if err == nil {
			_, err = body.Write(encoded)
		}
		return err
	}
	writeBytes := func(value []byte, maximum int) error {
		if len(value) > maximum || bytes.IndexByte(value, 0) >= 0 {
			return ErrMalformedPDU
		}
		_, _ = body.Write(value)
		return body.WriteByte(0)
	}
	if err := writeString("", 6); err != nil {
		return PDU{}, err
	}
	body.WriteByte(1)
	body.WriteByte(1)
	if err := writeBytes(input.SourceAddress, 20); err != nil {
		return PDU{}, err
	}
	body.WriteByte(0)
	body.WriteByte(0)
	if err := writeString(input.DestinationAddr, 20); err != nil {
		return PDU{}, err
	}
	body.Write([]byte{0, 0, 0})
	if err := writeString("", 17); err != nil {
		return PDU{}, err
	}
	if err := writeString("", 17); err != nil {
		return PDU{}, err
	}
	body.Write([]byte{0, 0, input.DataCoding, 0})
	body.WriteByte(byte(len(input.ShortMessage)))
	body.Write(input.ShortMessage)
	return PDU{CommandID: CommandDeliverSM, Sequence: input.Sequence, Body: body.Bytes()}, nil
}

func writeTLV(buffer *bytes.Buffer, tag uint16, value []byte) {
	var header [4]byte
	binary.BigEndian.PutUint16(header[0:2], tag)
	binary.BigEndian.PutUint16(header[2:4], uint16(len(value)))
	buffer.Write(header[:])
	buffer.Write(value)
}

type bodyCursor struct {
	data   []byte
	offset int
}

func (cursor *bodyCursor) remaining() int { return len(cursor.data) - cursor.offset }

func (cursor *bodyCursor) byte() (byte, bool) {
	if cursor.remaining() < 1 {
		return 0, false
	}
	value := cursor.data[cursor.offset]
	cursor.offset++
	return value, true
}

func (cursor *bodyCursor) copy(target []byte) bool {
	if len(target) > cursor.remaining() {
		return false
	}
	copy(target, cursor.data[cursor.offset:cursor.offset+len(target)])
	cursor.offset += len(target)
	return true
}

func (cursor *bodyCursor) cstring(max int) (string, error) {
	value, err := cursor.bytesCString(max)
	if err != nil {
		return "", err
	}
	result := string(value)
	zero(value)
	if !utf8.ValidString(result) {
		return "", ErrMalformedPDU
	}
	return result, nil
}

func (cursor *bodyCursor) bytesCString(max int) ([]byte, error) {
	if max < 0 || cursor.remaining() < 1 {
		return nil, ErrMalformedPDU
	}
	remaining := cursor.data[cursor.offset:]
	position := bytes.IndexByte(remaining, 0)
	if position < 0 || position > max {
		return nil, ErrMalformedPDU
	}
	result := append([]byte(nil), remaining[:position]...)
	cursor.offset += position + 1
	return result, nil
}

func decodeGSM(payload []byte) (string, error) {
	var result []rune
	for index := 0; index < len(payload); index++ {
		value := payload[index]
		if value == 0x1b {
			index++
			if index >= len(payload) {
				return "", ErrMalformedPDU
			}
			extension, ok := gsmExtension[payload[index]]
			if !ok {
				return "", ErrMalformedPDU
			}
			result = append(result, extension)
			continue
		}
		character, ok := gsmDefault[value]
		if !ok {
			return "", ErrMalformedPDU
		}
		result = append(result, character)
	}
	if len(result) == 0 {
		return "", ErrMalformedPDU
	}
	return string(result), nil
}

var gsmDefault = func() map[byte]rune {
	result := make(map[byte]rune, 128)
	for value := byte(0x20); value <= 0x7e; value++ {
		result[value] = rune(value)
	}
	result[0x00] = '@'
	result[0x0a] = '\n'
	result[0x0d] = '\r'
	result[0x11] = '_'
	result[0x1c] = 'Æ'
	result[0x1d] = 'æ'
	result[0x1e] = 'ß'
	result[0x1f] = 'É'
	result[0x24] = '¤'
	result[0x40] = '¡'
	result[0x5b] = 'Ä'
	result[0x5c] = 'Ö'
	result[0x5d] = 'Ñ'
	result[0x5e] = 'Ü'
	result[0x5f] = '§'
	result[0x60] = '¿'
	result[0x7b] = 'ä'
	result[0x7c] = 'ö'
	result[0x7d] = 'ñ'
	result[0x7e] = 'ü'
	result[0x7f] = 'à'
	return result
}()

var gsmExtension = map[byte]rune{
	0x0a: '\f', 0x14: '^', 0x28: '{', 0x29: '}', 0x2f: '\\',
	0x3c: '[', 0x3d: '~', 0x3e: ']', 0x40: '|', 0x65: '€',
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
