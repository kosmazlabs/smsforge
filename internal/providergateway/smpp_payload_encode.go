package providergateway

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kosmazlabs/smsforge/internal/integrations/provider"
	messagingpostgres "github.com/kosmazlabs/smsforge/internal/messaging/postgres"
)

type routingSMPPEnvelope struct {
	Version            int               `json:"version"`
	SourceAddress      []byte            `json:"source_address"`
	DestinationAddress []byte            `json:"destination_address"`
	Parts              []routingSMPPPart `json:"parts"`
}

type routingSMPPPart struct {
	Body         []byte `json:"body"`
	DataCoding   byte   `json:"data_coding"`
	ESMClass     byte   `json:"esm_class"`
	SARReference uint16 `json:"sar_reference"`
	SARTotal     byte   `json:"sar_total"`
	SARSequence  byte   `json:"sar_sequence"`
}

type encodedSymbol struct {
	bytes []byte
	units uint32
}

func marshalSMPPRoutingPayload(config RoutingPayloadWriterConfig, messageID string, source messagingpostgres.ProtectedPayloadSource, destination, body []byte) ([]byte, error) {
	if !validSourceAddressBytes([]byte(source.SourceAddress)) || !validDestinationBytes(destination) ||
		!utf8.Valid(body) || source.Segments == 0 || source.Segments > 255 || source.EncodedUnits == 0 {
		return nil, ErrProviderPayloadMaterial
	}
	symbols, coding, total, err := encodeRoutingSymbols(source.Encoding, body)
	if err != nil || total != source.EncodedUnits {
		zeroSymbols(symbols)
		return nil, ErrProviderPayloadMaterial
	}
	defer zeroSymbols(symbols)
	if config.ConcatMode == provider.ConcatProviderManaged {
		partBody := flattenSymbols(symbols)
		defer zero(partBody)
		if len(partBody) == 0 {
			return nil, ErrProviderPayloadMaterial
		}
		return json.Marshal(routingSMPPEnvelope{
			Version: 1, SourceAddress: []byte(source.SourceAddress),
			DestinationAddress: append([]byte(nil), destination...),
			Parts:              []routingSMPPPart{{Body: partBody, DataCoding: coding}},
		})
	}
	capacity := routingPartCapacity(source.Encoding, source.Segments > 1)
	groups := splitRoutingSymbols(symbols, capacity)
	if capacity == 0 || uint32(len(groups)) != source.Segments {
		zeroGroups(groups)
		return nil, ErrProviderPayloadMaterial
	}
	defer zeroGroups(groups)
	digest := sha256.Sum256([]byte("sms-platform/smpp-concat/v1\x00" + messageID))
	reference16 := binary.BigEndian.Uint16(digest[:2])
	if reference16 == 0 {
		reference16 = 1
	}
	reference8 := digest[0]
	if reference8 == 0 {
		reference8 = 1
	}
	parts := make([]routingSMPPPart, 0, len(groups))
	for index, group := range groups {
		part := routingSMPPPart{Body: append([]byte(nil), group...), DataCoding: coding}
		if len(groups) > 1 {
			switch config.ConcatMode {
			case provider.ConcatUDH:
				prefix := []byte{5, 0, 3, reference8, byte(len(groups)), byte(index + 1)}
				if source.Encoding == "gsm7_tr_nli" {
					prefix = []byte{8, 0, 3, reference8, byte(len(groups)), byte(index + 1), 0x25, 1, 1}
				}
				part.Body = prependRoutingHeader(prefix, part.Body)
				part.ESMClass = 0x40
			case provider.ConcatSARTLV:
				part.SARReference = reference16
				part.SARTotal = byte(len(groups))
				part.SARSequence = byte(index + 1)
			default:
				zeroSMPPParts(parts)
				zero(part.Body)
				return nil, ErrProviderPayloadMaterial
			}
		} else if source.Encoding == "gsm7_tr_nli" {
			part.Body = prependRoutingHeader([]byte{3, 0x25, 1, 1}, part.Body)
			part.ESMClass = 0x40
		}
		parts = append(parts, part)
	}
	encoded, err := json.Marshal(routingSMPPEnvelope{
		Version: 1, SourceAddress: []byte(source.SourceAddress),
		DestinationAddress: append([]byte(nil), destination...), Parts: parts,
	})
	zeroSMPPParts(parts)
	if err != nil {
		zero(encoded)
		return nil, ErrProviderPayloadMaterial
	}
	return encoded, nil
}

func encodeRoutingSymbols(encoding string, body []byte) ([]encodedSymbol, byte, uint32, error) {
	message := string(body)
	symbols := make([]encodedSymbol, 0, utf8.RuneCount(body))
	var total uint32
	for _, character := range message {
		var encoded []byte
		switch encoding {
		case "gsm7":
			encoded = encodeGSMRune(character, false)
		case "gsm7_tr_nli":
			encoded = encodeGSMRune(character, true)
		case "ucs2":
			units := utf16.Encode([]rune{character})
			encoded = make([]byte, len(units)*2)
			for index, unit := range units {
				binary.BigEndian.PutUint16(encoded[index*2:], unit)
			}
		default:
			zeroSymbols(symbols)
			return nil, 0, 0, ErrProviderPayloadMaterial
		}
		if len(encoded) == 0 {
			zeroSymbols(symbols)
			return nil, 0, 0, ErrProviderPayloadMaterial
		}
		units := uint32(len(encoded))
		if encoding == "ucs2" {
			units /= 2
		}
		symbols = append(symbols, encodedSymbol{bytes: encoded, units: units})
		total += units
	}
	coding := byte(0)
	if encoding == "ucs2" {
		coding = 8
	}
	return symbols, coding, total, nil
}

func encodeGSMRune(character rune, turkish bool) []byte {
	if turkish {
		if code, ok := map[rune]byte{
			'ı': 0x07, 'Ğ': 0x0b, 'ğ': 0x0c, 'Ş': 0x1c,
			'ş': 0x1d, 'İ': 0x40, 'ç': 0x60,
		}[character]; ok {
			return []byte{code}
		}
	}
	if code, ok := map[rune]byte{
		'@': 0x00, '£': 0x01, '$': 0x02, '¥': 0x03, 'è': 0x04, 'é': 0x05,
		'ù': 0x06, 'ì': 0x07, 'ò': 0x08, 'Ç': 0x09, '\n': 0x0a, 'Ø': 0x0b,
		'ø': 0x0c, '\r': 0x0d, 'Å': 0x0e, 'å': 0x0f, 'Δ': 0x10, '_': 0x11,
		'Φ': 0x12, 'Γ': 0x13, 'Λ': 0x14, 'Ω': 0x15, 'Π': 0x16, 'Ψ': 0x17,
		'Σ': 0x18, 'Θ': 0x19, 'Ξ': 0x1a, 'Æ': 0x1c, 'æ': 0x1d, 'ß': 0x1e,
		'É': 0x1f, '¤': 0x24, '¡': 0x40, 'Ä': 0x5b, 'Ö': 0x5c, 'Ñ': 0x5d,
		'Ü': 0x5e, '§': 0x5f, '¿': 0x60, 'ä': 0x7b, 'ö': 0x7c, 'ñ': 0x7d,
		'ü': 0x7e, 'à': 0x7f,
	}[character]; ok {
		return []byte{code}
	}
	if code, ok := map[rune]byte{
		'\f': 0x0a, '^': 0x14, '{': 0x28, '}': 0x29, '\\': 0x2f,
		'[': 0x3c, '~': 0x3d, ']': 0x3e, '|': 0x40, '€': 0x65,
	}[character]; ok {
		return []byte{0x1b, code}
	}
	if (character >= 0x20 && character <= 0x23) || (character >= 0x25 && character <= 0x3f) ||
		(character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') {
		return []byte{byte(character)}
	}
	return nil
}

func routingPartCapacity(encoding string, multipart bool) uint32 {
	switch encoding {
	case "gsm7":
		if multipart {
			return 153
		}
		return 160
	case "gsm7_tr_nli":
		if multipart {
			return 149
		}
		return 155
	case "ucs2":
		if multipart {
			return 67
		}
		return 70
	default:
		return 0
	}
}

func splitRoutingSymbols(symbols []encodedSymbol, capacity uint32) [][]byte {
	if capacity == 0 {
		return nil
	}
	groups := make([][]byte, 0, 1)
	current := make([]byte, 0)
	var used uint32
	for _, symbol := range symbols {
		if symbol.units == 0 || symbol.units > capacity {
			zero(current)
			zeroGroups(groups)
			return nil
		}
		if used > 0 && used+symbol.units > capacity {
			groups = append(groups, current)
			current = make([]byte, 0)
			used = 0
		}
		current = append(current, symbol.bytes...)
		used += symbol.units
	}
	if len(current) > 0 {
		groups = append(groups, current)
	}
	return groups
}

func flattenSymbols(symbols []encodedSymbol) []byte {
	var result []byte
	for _, symbol := range symbols {
		result = append(result, symbol.bytes...)
	}
	return result
}

func prependRoutingHeader(header, body []byte) []byte {
	result := make([]byte, 0, len(header)+len(body))
	result = append(result, header...)
	result = append(result, body...)
	zero(body)
	return result
}

func zeroSymbols(symbols []encodedSymbol) {
	for index := range symbols {
		zero(symbols[index].bytes)
	}
}

func zeroGroups(groups [][]byte) {
	for index := range groups {
		zero(groups[index])
	}
}

func zeroSMPPParts(parts []routingSMPPPart) {
	for index := range parts {
		zero(parts[index].Body)
	}
}

func validSourceAddressBytes(value []byte) bool {
	if len(value) < 3 || len(value) > 11 {
		return false
	}
	for _, character := range value {
		if !((character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9')) {
			return false
		}
	}
	return true
}
