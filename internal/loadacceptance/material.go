package loadacceptance

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/smsencoding"
)

var ErrMaterialExhausted = errors.New("phase8 load: synthetic recipient space exhausted")

type payloadVariant struct {
	Name             string
	Body             string
	ExpectedEncoding string
	ExpectedSegments uint32
}

func payloadVariants() ([]payloadVariant, error) {
	variants := []payloadVariant{
		{Name: "gsm7_single", Body: strings.Repeat("A", 155), ExpectedEncoding: "gsm7", ExpectedSegments: 1},
		{Name: "gsm7_multipart", Body: strings.Repeat("A", 156), ExpectedEncoding: "gsm7", ExpectedSegments: 2},
		{Name: "ucs2_single", Body: strings.Repeat("Ж", 65), ExpectedEncoding: "ucs2", ExpectedSegments: 1},
		{Name: "ucs2_multipart", Body: strings.Repeat("Ж", 66), ExpectedEncoding: "ucs2", ExpectedSegments: 2},
	}
	limits := smsencoding.DefaultLimits()
	limits.SuffixReservedUnits = 5
	for _, variant := range variants {
		analysis, err := smsencoding.Measure(variant.Body, limits)
		if err != nil || string(analysis.Encoding) != variant.ExpectedEncoding || analysis.Segments != variant.ExpectedSegments {
			return nil, ErrInvalidProfile
		}
	}
	return variants, nil
}

type recipientGenerator struct {
	start uint64
	used  uint64
}

func newRecipientGenerator() (*recipientGenerator, error) {
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return &recipientGenerator{start: binary.BigEndian.Uint64(seed[:]) % 1_000_000_000}, nil
}

func (generator *recipientGenerator) Next() (string, error) {
	for generator.used < 1_000_000_000 {
		value := (generator.start + generator.used) % 1_000_000_000
		generator.used++
		result := fmt.Sprintf("+905%09d", value)
		if strings.HasSuffix(result, "0002") || strings.HasSuffix(result, "0003") {
			continue
		}
		return result, nil
	}
	return "", ErrMaterialExhausted
}
