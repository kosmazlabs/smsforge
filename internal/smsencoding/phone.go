package smsencoding

import (
	"errors"
	"strings"
)

const MaxPhoneInputBytes = 64

var (
	ErrInvalidPhone = errors.New("invalid TR phone number")
	ErrPhoneTooLong = errors.New("phone number input exceeds limit")
)

// PhoneOptions controls whether only Turkish mobile destinations (5xx) are
// accepted. The normalized result never retains formatting characters.
type PhoneOptions struct {
	MobileOnly bool
}

// NormalizeTR converts common Turkish national/international forms to E.164.
// Accepted punctuation is deliberately narrow; extensions and alphabetic input
// fail closed. Errors never echo the supplied number.
func NormalizeTR(input string, options PhoneOptions) (string, error) {
	if len(input) == 0 {
		return "", ErrInvalidPhone
	}
	if len(input) > MaxPhoneInputBytes {
		return "", ErrPhoneTooLong
	}
	if strings.TrimSpace(input) != input {
		input = strings.TrimSpace(input)
	}
	var digits strings.Builder
	plusSeen := false
	for index, character := range input {
		switch {
		case character >= '0' && character <= '9':
			digits.WriteRune(character)
		case character == '+' && index == 0:
			plusSeen = true
		case character == ' ' || character == '-' || character == '(' || character == ')' || character == '.':
			// Presentation-only separators.
		default:
			return "", ErrInvalidPhone
		}
	}
	value := digits.String()
	if plusSeen {
		if !strings.HasPrefix(value, "90") {
			return "", ErrInvalidPhone
		}
		value = strings.TrimPrefix(value, "90")
	} else if strings.HasPrefix(value, "0090") {
		value = strings.TrimPrefix(value, "0090")
	} else if strings.HasPrefix(value, "90") && len(value) == 12 {
		value = strings.TrimPrefix(value, "90")
	} else if strings.HasPrefix(value, "0") {
		value = strings.TrimPrefix(value, "0")
	}
	if len(value) != 10 || value[0] < '2' || value[0] > '8' {
		return "", ErrInvalidPhone
	}
	for index := range value {
		if value[index] < '0' || value[index] > '9' {
			return "", ErrInvalidPhone
		}
	}
	if options.MobileOnly && value[0] != '5' {
		return "", ErrInvalidPhone
	}
	return "+90" + value, nil
}

// NormalizeE164 converts an international E.164 phone number (leading '+' or
// '00' followed by 7-15 digits with a non-zero country calling code) to
// canonical "+<digits>" form. Presentation-only separators are stripped;
// alphabetic characters, extensions, and out-of-range lengths fail closed.
func NormalizeE164(input string) (string, error) {
	if len(input) == 0 {
		return "", ErrInvalidPhone
	}
	if len(input) > MaxPhoneInputBytes {
		return "", ErrPhoneTooLong
	}
	input = strings.TrimSpace(input)
	var digits strings.Builder
	plusSeen := false
	for index, character := range input {
		switch {
		case character >= '0' && character <= '9':
			digits.WriteRune(character)
		case character == '+' && index == 0:
			plusSeen = true
		case character == ' ' || character == '-' || character == '(' || character == ')' || character == '.':
		default:
			return "", ErrInvalidPhone
		}
	}
	value := digits.String()
	if !plusSeen {
		if strings.HasPrefix(value, "00") {
			value = strings.TrimPrefix(value, "00")
		} else {
			return "", ErrInvalidPhone
		}
	}
	if len(value) < 7 || len(value) > 15 || value[0] < '1' || value[0] > '9' {
		return "", ErrInvalidPhone
	}
	return "+" + value, nil
}
