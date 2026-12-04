package contacts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
)

var (
	ErrInvalidMSISDN = errors.New("contacts: invalid msisdn")
	ErrPepperMissing = errors.New("contacts: tenant pepper unavailable")
)

// NormalizeTRMSISDN accepts common Turkish mobile forms and returns E.164. It
// rejects extensions, non-ASCII digits, landlines, and ambiguous country codes.
func NormalizeTRMSISDN(raw string) (string, error) {
	var builder strings.Builder
	builder.Grow(len(raw))
	for _, char := range raw {
		switch {
		case char >= '0' && char <= '9':
			builder.WriteRune(char)
		case char == '+' && builder.Len() == 0:
			builder.WriteRune(char)
		case char == ' ' || char == '-' || char == '(' || char == ')' || char == '.':
			continue
		default:
			return "", ErrInvalidMSISDN
		}
	}
	value := builder.String()
	var national string
	switch {
	case strings.HasPrefix(value, "+90") && len(value) == 13:
		national = value[3:]
	case strings.HasPrefix(value, "0090") && len(value) == 14:
		national = value[4:]
	case strings.HasPrefix(value, "0") && len(value) == 11:
		national = value[1:]
	case len(value) == 10:
		national = value
	default:
		return "", ErrInvalidMSISDN
	}
	if len(national) != 10 || national[0] != '5' {
		return "", ErrInvalidMSISDN
	}
	for index := range national {
		if national[index] < '0' || national[index] > '9' {
			return "", ErrInvalidMSISDN
		}
	}
	return "+90" + national, nil
}

type PepperProvider interface {
	Pepper(context.Context, string) ([]byte, error)
}

type HMACTokenizer struct {
	Peppers PepperProvider
}

func (t HMACTokenizer) Token(ctx context.Context, tenantID, normalizedMSISDN string) ([32]byte, error) {
	if t.Peppers == nil || tenantID == "" || normalizedMSISDN == "" {
		return [32]byte{}, ErrPepperMissing
	}
	pepper, err := t.Peppers.Pepper(ctx, tenantID)
	if err != nil || len(pepper) < 32 {
		return [32]byte{}, ErrPepperMissing
	}
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(tenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(normalizedMSISDN))
	var token [32]byte
	copy(token[:], mac.Sum(nil))
	return token, nil
}
