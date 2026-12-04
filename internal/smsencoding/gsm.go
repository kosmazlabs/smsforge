package smsencoding

import (
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

const MaxMessageBytes = 64 * 1024

var (
	ErrEmptyMessage    = errors.New("message is empty")
	ErrInvalidUTF8     = errors.New("message is not valid UTF-8")
	ErrMessageTooLarge = errors.New("message exceeds size limit")
	ErrInvalidLimits   = errors.New("invalid encoding limits")
	ErrTooManySegments = errors.New("message exceeds segment limit")
	ErrInvalidSuffix   = errors.New("invalid route suffix")
	ErrQuoteOverflow   = errors.New("quote amount overflows minor-unit range")
)

type Encoding string

const (
	EncodingGSM7   Encoding = "gsm7"
	EncodingGSM7TR Encoding = "gsm7_tr_nli"
	EncodingUCS2   Encoding = "ucs2"
)

// Limits are expressed in encoded units per segment. Reserved units are
// subtracted from every segment, matching operator-appended BXXX behaviour.
type Limits struct {
	GSM7Single          uint32
	GSM7Multipart       uint32
	GSM7TRSingle        uint32
	GSM7TRMultipart     uint32
	UCS2Single          uint32
	UCS2Multipart       uint32
	SuffixReservedUnits uint32
	MaxSegments         uint32
	AllowTRNLI          bool
}

func DefaultLimits() Limits {
	return Limits{
		GSM7Single: 160, GSM7Multipart: 153,
		GSM7TRSingle: 155, GSM7TRMultipart: 149,
		UCS2Single: 70, UCS2Multipart: 67,
		MaxSegments: 255,
	}
}

type Analysis struct {
	Encoding              Encoding
	EncodedUnits          uint32
	Segments              uint32
	UsableSingleUnits     uint32
	UsableMultipartUnits  uint32
	SuffixReservedPerPart uint32
}

// Measure selects GSM 03.38 default/extension, optional Turkish NLI, or UCS-2
// (UTF-16 code units), then packs indivisible symbols into segments. A GSM
// extension escape or UTF-16 surrogate pair is never split across segments.
func Measure(message string, limits Limits) (Analysis, error) {
	if message == "" {
		return Analysis{}, ErrEmptyMessage
	}
	if len(message) > MaxMessageBytes {
		return Analysis{}, ErrMessageTooLarge
	}
	if !utf8.ValidString(message) {
		return Analysis{}, ErrInvalidUTF8
	}
	limits, err := normalizeLimits(limits)
	if err != nil {
		return Analysis{}, err
	}
	encoding, symbolUnits, total := encodedSymbols(message, limits.AllowTRNLI)
	var single, multipart uint32
	switch encoding {
	case EncodingGSM7:
		single, multipart = limits.GSM7Single, limits.GSM7Multipart
	case EncodingGSM7TR:
		single, multipart = limits.GSM7TRSingle, limits.GSM7TRMultipart
	case EncodingUCS2:
		single, multipart = limits.UCS2Single, limits.UCS2Multipart
	default:
		return Analysis{}, ErrInvalidLimits
	}
	if limits.SuffixReservedUnits >= single || limits.SuffixReservedUnits >= multipart {
		return Analysis{}, ErrInvalidLimits
	}
	usableSingle := single - limits.SuffixReservedUnits
	usableMultipart := multipart - limits.SuffixReservedUnits
	segments := uint32(1)
	if total > usableSingle {
		segments = packSymbols(symbolUnits, usableMultipart)
	}
	if segments == 0 || segments > limits.MaxSegments {
		return Analysis{}, ErrTooManySegments
	}
	return Analysis{
		Encoding: encoding, EncodedUnits: total, Segments: segments,
		UsableSingleUnits: usableSingle, UsableMultipartUnits: usableMultipart,
		SuffixReservedPerPart: limits.SuffixReservedUnits,
	}, nil
}

func normalizeLimits(limits Limits) (Limits, error) {
	defaults := DefaultLimits()
	if limits.GSM7Single == 0 {
		limits.GSM7Single = defaults.GSM7Single
	}
	if limits.GSM7Multipart == 0 {
		limits.GSM7Multipart = defaults.GSM7Multipart
	}
	if limits.GSM7TRSingle == 0 {
		limits.GSM7TRSingle = defaults.GSM7TRSingle
	}
	if limits.GSM7TRMultipart == 0 {
		limits.GSM7TRMultipart = defaults.GSM7TRMultipart
	}
	if limits.UCS2Single == 0 {
		limits.UCS2Single = defaults.UCS2Single
	}
	if limits.UCS2Multipart == 0 {
		limits.UCS2Multipart = defaults.UCS2Multipart
	}
	if limits.MaxSegments == 0 {
		limits.MaxSegments = defaults.MaxSegments
	}
	if limits.GSM7Multipart > limits.GSM7Single || limits.GSM7TRMultipart > limits.GSM7TRSingle || limits.UCS2Multipart > limits.UCS2Single {
		return Limits{}, ErrInvalidLimits
	}
	return limits, nil
}

func encodedSymbols(message string, allowTRNLI bool) (Encoding, []uint32, uint32) {
	defaultUnits := make([]uint32, 0, utf8.RuneCountInString(message))
	trUnits := make([]uint32, 0, cap(defaultUnits))
	defaultOK, trOK := true, allowTRNLI
	var defaultTotal, trTotal uint32
	for _, character := range message {
		if units, ok := gsmDefaultUnits(character); ok {
			defaultUnits = append(defaultUnits, units)
			defaultTotal += units
			trUnits = append(trUnits, units)
			trTotal += units
			continue
		}
		defaultOK = false
		if trOK && isTurkishNLIRune(character) {
			trUnits = append(trUnits, 1)
			trTotal++
		} else {
			trOK = false
		}
	}
	if defaultOK {
		return EncodingGSM7, defaultUnits, defaultTotal
	}
	if trOK {
		return EncodingGSM7TR, trUnits, trTotal
	}
	ucs2 := make([]uint32, 0, utf8.RuneCountInString(message))
	var total uint32
	for _, character := range message {
		units := uint32(len(utf16.Encode([]rune{character})))
		ucs2 = append(ucs2, units)
		total += units
	}
	return EncodingUCS2, ucs2, total
}

func packSymbols(symbols []uint32, capacity uint32) uint32 {
	if capacity == 0 {
		return 0
	}
	segments, used := uint32(1), uint32(0)
	for _, units := range symbols {
		if units > capacity {
			return 0
		}
		if used+units > capacity {
			segments++
			used = 0
		}
		used += units
	}
	return segments
}

func gsmDefaultUnits(character rune) (uint32, bool) {
	if _, ok := gsmExtension[character]; ok {
		return 2, true
	}
	_, ok := gsmDefault[character]
	if ok {
		return 1, true
	}
	return 0, false
}

var gsmExtension = map[rune]struct{}{
	'\f': {}, '^': {}, '{': {}, '}': {}, '\\': {}, '[': {}, '~': {}, ']': {}, '|': {}, '€': {},
}

var gsmDefault = func() map[rune]struct{} {
	characters := "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
	table := make(map[rune]struct{}, len(characters))
	for _, character := range characters {
		table[character] = struct{}{}
	}
	return table
}()

func isTurkishNLIRune(character rune) bool {
	switch character {
	case 'Ğ', 'ğ', 'İ', 'ı', 'Ş', 'ş', 'ç':
		return true
	default:
		return false
	}
}
