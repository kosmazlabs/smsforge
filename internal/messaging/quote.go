package messaging

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

const (
	MaxTemplateBytes = 32 * 1024
	MaxVariables     = 100
	MaxVariableBytes = 4 * 1024
)

type RouteQuotePolicy struct {
	RouteID         string
	PriceVersion    string
	UnitPriceMinor  int64
	Currency        string
	Limits          smsencoding.Limits
	Suffix          smsencoding.SuffixPolicy
	TransliterateTR bool
}

type Quote struct {
	RouteID          string
	PriceVersion     string
	Encoding         smsencoding.Encoding
	EncodedUnits     uint32
	Segments         uint32
	UnitPriceMinor   int64
	AmountMinor      int64
	Currency         string
	SnapshotHash     string
	RenderedBodyHash string
	RenderedBody     string
	TransportBody    string
}

// RenderAndQuote strictly renders {{variable}} tokens before suffix, encoding,
// segment, and integer-minor-unit calculation. Unknown/missing variables fail.
func RenderAndQuote(template string, variables map[string]string, policy RouteQuotePolicy) (Quote, error) {
	rendered, err := renderStrict(template, variables)
	if err != nil {
		return Quote{}, err
	}
	if policy.TransliterateTR {
		rendered = smsencoding.TransliterateTR(rendered)
	}
	prepared, err := smsencoding.PrepareSuffix(rendered, policy.Suffix)
	if err != nil {
		return Quote{}, err
	}
	limits := policy.Limits
	limits.SuffixReservedUnits = prepared.ReservedChars
	analysis, err := smsencoding.Measure(prepared.TransportText, limits)
	if err != nil {
		return Quote{}, err
	}
	if policy.UnitPriceMinor <= 0 || len(policy.Currency) != 3 || !uppercaseASCII(policy.Currency) || !safeID(policy.RouteID) || !safeID(policy.PriceVersion) {
		return Quote{}, ErrInvalidInput
	}
	if int64(analysis.Segments) > math.MaxInt64/policy.UnitPriceMinor {
		return Quote{}, smsencoding.ErrQuoteOverflow
	}
	amount := policy.UnitPriceMinor * int64(analysis.Segments)
	bodyDigest := sha256.Sum256([]byte(prepared.RenderedText))
	bodyHash := hex.EncodeToString(bodyDigest[:])
	snapshot := canonicalHash(
		policy.RouteID, policy.PriceVersion, policy.Currency,
		strconv.FormatInt(policy.UnitPriceMinor, 10), string(analysis.Encoding),
		strconv.FormatUint(uint64(analysis.EncodedUnits), 10), strconv.FormatUint(uint64(analysis.Segments), 10),
		strconv.FormatUint(uint64(prepared.ReservedChars), 10), bodyHash,
	)
	return Quote{
		RouteID: policy.RouteID, PriceVersion: policy.PriceVersion,
		Encoding: analysis.Encoding, EncodedUnits: analysis.EncodedUnits, Segments: analysis.Segments,
		UnitPriceMinor: policy.UnitPriceMinor, AmountMinor: amount, Currency: policy.Currency,
		SnapshotHash: snapshot, RenderedBodyHash: bodyHash,
		RenderedBody: prepared.RenderedText, TransportBody: prepared.TransportText,
	}, nil
}

func renderStrict(template string, variables map[string]string) (string, error) {
	if template == "" || len(template) > MaxTemplateBytes || !utf8.ValidString(template) || len(variables) > MaxVariables {
		return "", ErrInvalidInput
	}
	for key, value := range variables {
		if !safeVariableName(key) || len(value) > MaxVariableBytes || !utf8.ValidString(value) {
			return "", ErrInvalidInput
		}
	}
	var builder strings.Builder
	used := make(map[string]struct{}, len(variables))
	for cursor := 0; cursor < len(template); {
		start := strings.Index(template[cursor:], "{{")
		if start < 0 {
			builder.WriteString(template[cursor:])
			break
		}
		start += cursor
		builder.WriteString(template[cursor:start])
		endRelative := strings.Index(template[start+2:], "}}")
		if endRelative < 0 {
			return "", ErrInvalidInput
		}
		end := start + 2 + endRelative
		name := template[start+2 : end]
		if !safeVariableName(name) {
			return "", ErrInvalidInput
		}
		value, ok := variables[name]
		if !ok {
			return "", ErrInvalidInput
		}
		builder.WriteString(value)
		used[name] = struct{}{}
		cursor = end + 2
		if builder.Len() > smsencoding.MaxMessageBytes {
			return "", ErrInputTooLarge
		}
	}
	if len(used) != len(variables) {
		return "", ErrInvalidInput
	}
	return builder.String(), nil
}

func safeVariableName(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for index := range value {
		character := value[index]
		if !((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9' && index > 0) || character == '_') {
			return false
		}
	}
	return true
}

func uppercaseASCII(value string) bool {
	for index := range value {
		if value[index] < 'A' || value[index] > 'Z' {
			return false
		}
	}
	return true
}

func safeID(value string) bool {
	if value == "" || len(value) > MaxIdentifierBytes || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return false
		}
	}
	return true
}

func canonicalHash(parts ...string) string {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write([]byte(strconv.Itoa(len(part))))
		hash.Write([]byte{':'})
		hash.Write([]byte(part))
	}
	return hex.EncodeToString(hash.Sum(nil))
}
