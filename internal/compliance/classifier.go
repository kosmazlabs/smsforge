package compliance

import (
	"regexp"
	"strings"
	"unicode"
)

type ClassificationRequest struct {
	ClaimedClass   MessageClass
	TrustedPurpose MessageClass
	Body           string
}

type Classification struct {
	Class      MessageClass
	Review     bool
	ReasonCode string
}

var (
	commercialPattern = regexp.MustCompile(`(?:\bindirim\b|\bfirsat\b|\bkupon\b|\bkampanya\b|\bsatis\b|\bpromosyon\b|\bhemen al\b)`)
	otpPattern        = regexp.MustCompile(`(?:\botp\b|\bdogrulama kodu\b|\btek kullanimlik\b|\bguvenlik kodu\b)`)
)

// Classify is authoritative. A client claim can narrow routing metadata but
// cannot turn commercial content into OTP/transactional traffic.
func Classify(request ClassificationRequest) (Classification, error) {
	if !validClass(request.ClaimedClass) || !validClass(request.TrustedPurpose) || strings.TrimSpace(request.Body) == "" {
		return Classification{}, ErrInvalidRequest
	}
	normalized := normalizePolicyText(request.Body)
	hasCommercial := commercialPattern.MatchString(normalized)
	hasOTP := otpPattern.MatchString(normalized)

	if hasCommercial && request.ClaimedClass != ClassCommercial {
		return Classification{Class: ClassCommercial, Review: true, ReasonCode: CodeClassMismatch}, deny(CodeClassMismatch, ErrClassMismatch)
	}
	if request.ClaimedClass == ClassOTP && request.TrustedPurpose != ClassOTP {
		return Classification{Class: request.TrustedPurpose, Review: true, ReasonCode: CodeClassMismatch}, deny(CodeClassMismatch, ErrClassMismatch)
	}
	if request.ClaimedClass == ClassOTP && !hasOTP {
		return Classification{Class: ClassOTP, Review: true, ReasonCode: CodeContentReviewRequired}, deny(CodeContentReviewRequired, ErrReviewRequired)
	}
	if request.ClaimedClass == ClassTransactional && request.TrustedPurpose == ClassCommercial {
		return Classification{Class: ClassCommercial, Review: true, ReasonCode: CodeClassMismatch}, deny(CodeClassMismatch, ErrClassMismatch)
	}
	return Classification{Class: request.ClaimedClass}, nil
}

func validClass(class MessageClass) bool {
	switch class {
	case ClassOTP, ClassTransactional, ClassInformational, ClassCommercial:
		return true
	default:
		return false
	}
}

func normalizePolicyText(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	replacer := strings.NewReplacer(
		"ı", "i", "İ", "i", "ş", "s", "Ş", "s", "ğ", "g", "Ğ", "g",
		"ü", "u", "Ü", "u", "ö", "o", "Ö", "o", "ç", "c", "Ç", "c",
	)
	value = replacer.Replace(value)
	var out strings.Builder
	space := false
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			out.WriteRune(r)
			space = false
			continue
		}
		if !space {
			out.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(out.String())
}
