package smsencoding

import (
	"strings"
	"unicode/utf8"
)

type SuffixMode string

const (
	SuffixNone             SuffixMode = "none"
	SuffixPlatformAppended SuffixMode = "platform_appended"
	SuffixProviderAppended SuffixMode = "provider_appended"
)

type SuffixPolicy struct {
	Mode          SuffixMode
	Text          string
	ReservedChars uint32
}

// PreparedSuffix separates what the customer sees from what the platform sends.
// For provider-appended BXXX, TransportText omits the suffix and ReservedChars
// accounts for it; RenderedText still contains exactly one suffix.
type PreparedSuffix struct {
	RenderedText  string
	TransportText string
	ReservedChars uint32
}

func PrepareSuffix(message string, policy SuffixPolicy) (PreparedSuffix, error) {
	if len(message) > MaxMessageBytes || len(policy.Text) > 64 || !utf8.ValidString(message) || !utf8.ValidString(policy.Text) {
		return PreparedSuffix{}, ErrInvalidSuffix
	}
	if policy.Mode == "" {
		policy.Mode = SuffixNone
	}
	if policy.Text == "" {
		if policy.Mode != SuffixNone {
			return PreparedSuffix{}, ErrInvalidSuffix
		}
		return PreparedSuffix{RenderedText: message, TransportText: message, ReservedChars: policy.ReservedChars}, nil
	}
	if policy.Mode != SuffixPlatformAppended && policy.Mode != SuffixProviderAppended {
		return PreparedSuffix{}, ErrInvalidSuffix
	}
	base := message
	for strings.HasSuffix(base, policy.Text) {
		base = strings.TrimSuffix(base, policy.Text)
	}
	rendered := base + policy.Text
	if len(rendered) > MaxMessageBytes {
		return PreparedSuffix{}, ErrMessageTooLarge
	}
	if policy.Mode == SuffixPlatformAppended {
		return PreparedSuffix{RenderedText: rendered, TransportText: rendered}, nil
	}
	reserved := policy.ReservedChars
	if reserved == 0 {
		reserved = uint32(utf8.RuneCountInString(policy.Text))
	}
	return PreparedSuffix{RenderedText: rendered, TransportText: base, ReservedChars: reserved}, nil
}
