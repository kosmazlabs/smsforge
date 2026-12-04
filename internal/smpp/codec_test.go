package smpp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestPDUCodecRoundTripAndBounds(t *testing.T) {
	t.Parallel()
	original := PDU{CommandID: CommandEnquireLink, Sequence: 7}
	var encoded bytes.Buffer
	if err := WritePDU(&encoded, original, DefaultMaxPDUBytes); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadPDU(&encoded, DefaultMaxPDUBytes)
	if err != nil || decoded.CommandID != original.CommandID || decoded.Sequence != original.Sequence || len(decoded.Body) != 0 {
		t.Fatalf("decoded=%+v err=%v", decoded, err)
	}

	oversized := make([]byte, HeaderLength)
	binary.BigEndian.PutUint32(oversized[:4], DefaultMaxPDUBytes+1)
	if _, err := ReadPDU(bytes.NewReader(oversized), DefaultMaxPDUBytes); !errors.Is(err, ErrPDUTooLarge) {
		t.Fatalf("oversize error=%v", err)
	}
	invalid := make([]byte, HeaderLength)
	binary.BigEndian.PutUint32(invalid[:4], HeaderLength-1)
	if _, err := ReadPDU(bytes.NewReader(invalid), DefaultMaxPDUBytes); !errors.Is(err, ErrMalformedPDU) {
		t.Fatalf("invalid length error=%v", err)
	}
}

func TestParseBindCopiesPasswordAndRejectsTrailingData(t *testing.T) {
	t.Parallel()
	body := appendCString(nil, "tenant-a")
	body = appendCString(body, "not-a-real-password")
	body = appendCString(body, "")
	body = append(body, 0x34, 0, 0)
	body = appendCString(body, "")
	parsed, err := ParseBind(body)
	if err != nil || parsed.SystemID != "tenant-a" || string(parsed.Password) != "not-a-real-password" || parsed.InterfaceVersion != 0x34 {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	body[len("tenant-a")+1] = 'X'
	if string(parsed.Password) != "not-a-real-password" {
		t.Fatal("password aliases network buffer")
	}
	zero(parsed.Password)
	if _, err := ParseBind(append(body, 1)); !errors.Is(err, ErrMalformedPDU) {
		t.Fatalf("trailing bind bytes error=%v", err)
	}
}

func TestParseSubmitMessagePayloadAndReference(t *testing.T) {
	t.Parallel()
	body := submitBody("TX", "HEADER", "905551112233", 0x00, nil)
	var tlv bytes.Buffer
	writeTLV(&tlv, tagUserMessageRef, []byte{0x00, 0x2a})
	writeTLV(&tlv, tagMessagePayload, []byte("hello"))
	body = append(body, tlv.Bytes()...)
	parsed, err := ParseSubmit(body)
	if err != nil || parsed.UserMessageReference == nil || *parsed.UserMessageReference != 42 ||
		parsed.SourceAddress != "HEADER" || parsed.DestinationAddress != "905551112233" || string(parsed.ShortMessage) != "hello" {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	decoded, err := DecodeMessage(parsed.DataCoding, parsed.ShortMessage)
	if err != nil || decoded != "hello" {
		t.Fatalf("decoded=%q err=%v", decoded, err)
	}
}

func TestParseSubmitRejectsDuplicateOrTruncatedTLV(t *testing.T) {
	t.Parallel()
	base := submitBody("", "HEADER", "905551112233", 0, nil)
	var duplicate bytes.Buffer
	writeTLV(&duplicate, tagMessagePayload, []byte("one"))
	writeTLV(&duplicate, tagMessagePayload, []byte("two"))
	if _, err := ParseSubmit(append(base, duplicate.Bytes()...)); !errors.Is(err, ErrMalformedPDU) {
		t.Fatalf("duplicate TLV error=%v", err)
	}
	truncated := append(append([]byte(nil), base...), 0x04, 0x24, 0x00, 0x20, 0x01)
	if _, err := ParseSubmit(truncated); !errors.Is(err, ErrMalformedPDU) {
		t.Fatalf("truncated TLV error=%v", err)
	}
}

func TestDecodeUCS2RejectsBrokenSurrogate(t *testing.T) {
	t.Parallel()
	decoded, err := DecodeMessage(0x08, []byte{0x00, 'M', 0x00, 'e', 0x00, 'r', 0x00, 'h', 0x00, 'a', 0x00, 'b', 0x00, 'a'})
	if err != nil || decoded != "Merhaba" {
		t.Fatalf("decoded=%q err=%v", decoded, err)
	}
	if _, err := DecodeMessage(0x08, []byte{0xd8, 0x00}); !errors.Is(err, ErrMalformedPDU) {
		t.Fatalf("surrogate error=%v", err)
	}
	if _, err := DecodeMessage(0x04, []byte("text")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("DCS error=%v", err)
	}
}

func TestEncodeDeliveryContainsReceiptTLVsWithoutPII(t *testing.T) {
	t.Parallel()
	pdu, err := EncodeDelivery(DeliveryPDU{Sequence: 91,
		MessageID: "a0000000-0000-4000-8000-000000000001", DestinationAddr: "HEADER",
		State: 2, ReceiptText: "id:a0000000-0000-4000-8000-000000000001 stat:DELIVRD err:000"})
	if err != nil || pdu.CommandID != CommandDeliverSM || pdu.Sequence != 91 ||
		!bytes.Contains(pdu.Body, []byte{0x00, 0x1e}) || !bytes.Contains(pdu.Body, []byte{0x04, 0x27}) {
		t.Fatalf("pdu=%+v err=%v", pdu, err)
	}
	if strings.Contains(string(pdu.Body), "+90555") {
		t.Fatal("delivery PDU contains raw destination")
	}
}

func TestEncodeInboundDeliverySupportsGSM7AndUCS2(t *testing.T) {
	t.Parallel()
	for name, body := range map[string][]byte{
		"gsm7": []byte("RET"),
		"ucs2": {0x00, 'R', 0x00, 'E', 0x00, 'T'},
	} {
		t.Run(name, func(t *testing.T) {
			dcs := byte(0)
			if name == "ucs2" {
				dcs = 8
			}
			pdu, err := EncodeInboundDelivery(InboundDeliveryPDU{
				Sequence: 44, SourceAddress: []byte("905551112233"),
				DestinationAddr: "12345", ShortMessage: body, DataCoding: dcs,
			})
			if err != nil || pdu.CommandID != CommandDeliverSM || pdu.Sequence != 44 ||
				!bytes.Contains(pdu.Body, []byte("905551112233")) || !bytes.Contains(pdu.Body, body) {
				t.Fatalf("pdu=%+v err=%v", pdu, err)
			}
		})
	}
	if _, err := EncodeInboundDelivery(InboundDeliveryPDU{
		Sequence: 1, SourceAddress: []byte("905551112233"), DestinationAddr: "12345",
		ShortMessage: bytes.Repeat([]byte{'x'}, 255),
	}); !errors.Is(err, ErrMalformedPDU) {
		t.Fatalf("oversize inbound error=%v", err)
	}
}

func FuzzReadPDU(fuzz *testing.F) {
	seed := make([]byte, HeaderLength)
	binary.BigEndian.PutUint32(seed[:4], HeaderLength)
	binary.BigEndian.PutUint32(seed[4:8], CommandEnquireLink)
	binary.BigEndian.PutUint32(seed[12:16], 1)
	fuzz.Add(seed)
	fuzz.Fuzz(func(t *testing.T, input []byte) {
		_, _ = ReadPDU(bytes.NewReader(input), 4096)
	})
}

func appendCString(target []byte, value string) []byte {
	target = append(target, value...)
	return append(target, 0)
}

func submitBody(service, source, destination string, dataCoding byte, message []byte) []byte {
	body := appendCString(nil, service)
	body = append(body, 0, 0)
	body = appendCString(body, source)
	body = append(body, 1, 1)
	body = appendCString(body, destination)
	body = append(body, 0, 0, 0)
	body = appendCString(body, "")
	body = appendCString(body, "")
	body = append(body, 1, 0, dataCoding, 0, byte(len(message)))
	body = append(body, message...)
	return body
}
