package smsencoding

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type goldenVector struct {
	Name             string   `json:"name"`
	Atom             string   `json:"atom"`
	Repeat           int      `json:"repeat"`
	Reserved         uint32   `json:"reserved"`
	AllowTRNLI       bool     `json:"allow_tr_nli,omitempty"`
	ExpectedEncoding Encoding `json:"expected_encoding"`
	ExpectedUnits    uint32   `json:"expected_units"`
	ExpectedSegments uint32   `json:"expected_segments"`
}

func TestGoldenVectorsAtLeast200(t *testing.T) {
	raw, err := os.ReadFile("testdata/golden_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []goldenVector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 200 {
		t.Fatalf("golden vector count=%d, want >=200", len(vectors))
	}
	seen := make(map[string]struct{}, len(vectors))
	for _, vector := range vectors {
		vector := vector
		t.Run(vector.Name, func(t *testing.T) {
			if _, duplicate := seen[vector.Name]; duplicate {
				t.Fatalf("duplicate golden name")
			}
			seen[vector.Name] = struct{}{}
			limits := DefaultLimits()
			limits.SuffixReservedUnits = vector.Reserved
			limits.AllowTRNLI = vector.AllowTRNLI
			analysis, err := Measure(strings.Repeat(vector.Atom, vector.Repeat), limits)
			if err != nil {
				t.Fatalf("Measure: %v", err)
			}
			if analysis.Encoding != vector.ExpectedEncoding || analysis.EncodedUnits != vector.ExpectedUnits || analysis.Segments != vector.ExpectedSegments {
				t.Fatalf("got (%s,%d,%d), want (%s,%d,%d)", analysis.Encoding, analysis.EncodedUnits, analysis.Segments, vector.ExpectedEncoding, vector.ExpectedUnits, vector.ExpectedSegments)
			}
		})
	}
}

func TestT6_GSM7_161_NoSuffix_IsTwoSegments(t *testing.T) {
	analysis, err := Measure(strings.Repeat("A", 161), DefaultLimits())
	if err != nil || analysis.Encoding != EncodingGSM7 || analysis.Segments != 2 {
		t.Fatalf("analysis=%+v err=%v", analysis, err)
	}
}

func TestT7_Turkish70_NoTransliteration_IsOneUCS2(t *testing.T) {
	analysis, err := Measure(strings.Repeat("Ş", 70), DefaultLimits())
	if err != nil || analysis.Encoding != EncodingUCS2 || analysis.Segments != 1 {
		t.Fatalf("analysis=%+v err=%v", analysis, err)
	}
}

func TestT8_Turkish71_NoTransliteration_IsTwoUCS2(t *testing.T) {
	analysis, err := Measure(strings.Repeat("Ş", 71), DefaultLimits())
	if err != nil || analysis.Encoding != EncodingUCS2 || analysis.Segments != 2 {
		t.Fatalf("analysis=%+v err=%v", analysis, err)
	}
}

func TestT9_GSMExtensionCostsTwoSeptets(t *testing.T) {
	analysis, err := Measure(strings.Repeat("A", 159)+"€", DefaultLimits())
	if err != nil || analysis.Encoding != EncodingGSM7 || analysis.EncodedUnits != 161 || analysis.Segments != 2 {
		t.Fatalf("analysis=%+v err=%v", analysis, err)
	}
}

func TestSymbolPackingDoesNotSplitEscapeOrSurrogate(t *testing.T) {
	gsm, err := Measure(strings.Repeat("A", 152)+"€"+strings.Repeat("A", 152), DefaultLimits())
	if err != nil || gsm.EncodedUnits != 306 || gsm.Segments != 3 {
		t.Fatalf("gsm=%+v err=%v", gsm, err)
	}
	ucs, err := Measure(strings.Repeat("Ж", 66)+"😀"+strings.Repeat("Ж", 66), DefaultLimits())
	if err != nil || ucs.EncodedUnits != 134 || ucs.Segments != 3 {
		t.Fatalf("ucs=%+v err=%v", ucs, err)
	}
}

func TestUnicodeUnitsEmojiCombiningAndCRLF(t *testing.T) {
	cases := []struct {
		message  string
		encoding Encoding
		units    uint32
	}{
		{"😀", EncodingUCS2, 2},
		{"e\u0301", EncodingUCS2, 2},
		{"\r\n", EncodingGSM7, 2},
		{"👩‍💻", EncodingUCS2, 5},
	}
	for _, test := range cases {
		analysis, err := Measure(test.message, DefaultLimits())
		if err != nil || analysis.Encoding != test.encoding || analysis.EncodedUnits != test.units {
			t.Fatalf("analysis=%+v err=%v", analysis, err)
		}
	}
}

func TestSuffixReservationBoundariesAndNoDoubleBXXX(t *testing.T) {
	limits := DefaultLimits()
	limits.SuffixReservedUnits = 5
	for length, want := range map[int]uint32{155: 1, 156: 2, 148: 1, 149: 1} {
		analysis, err := Measure(strings.Repeat("A", length), limits)
		if err != nil || analysis.Segments != want {
			t.Fatalf("length=%d analysis=%+v err=%v", length, analysis, err)
		}
	}
	provider, err := PrepareSuffix("duyuru B001 B001", SuffixPolicy{Mode: SuffixProviderAppended, Text: " B001", ReservedChars: 5})
	if err != nil || provider.RenderedText != "duyuru B001" || provider.TransportText != "duyuru" || provider.ReservedChars != 5 {
		t.Fatalf("provider=%+v err=%v", provider, err)
	}
	platform, err := PrepareSuffix("duyuru B001 B001", SuffixPolicy{Mode: SuffixPlatformAppended, Text: " B001"})
	if err != nil || platform.RenderedText != "duyuru B001" || platform.TransportText != "duyuru B001" || platform.ReservedChars != 0 {
		t.Fatalf("platform=%+v err=%v", platform, err)
	}
}

func TestTransliterateTRDeterministic(t *testing.T) {
	const input = "ÇçĞğİIıiÖöŞşÜü"
	const expected = "CcGgIIiiOoSsUu"
	if got := TransliterateTR(input); got != expected || TransliterateTR(input) != got {
		t.Fatalf("got %q", got)
	}
}

func TestNormalizeTRE164(t *testing.T) {
	valid := []string{"0532 123 45 67", "5321234567", "+90 (532) 123-45-67", "0090.532.123.45.67", "905321234567"}
	for _, input := range valid {
		got, err := NormalizeTR(input, PhoneOptions{MobileOnly: true})
		if err != nil || got != "+905321234567" {
			t.Fatalf("normalization failed: %v", err)
		}
	}
	invalid := []string{"+1 5321234567", "+90(0)5321234567", "0532123456", "053212345678", "0532x1234567", "+905321234567 ext 1", "2121234567"}
	for _, input := range invalid {
		if _, err := NormalizeTR(input, PhoneOptions{MobileOnly: true}); !errors.Is(err, ErrInvalidPhone) {
			t.Fatalf("expected generic invalid error, got %v", err)
		}
	}
}

func TestOptionalTurkishNLI(t *testing.T) {
	limits := DefaultLimits()
	limits.AllowTRNLI = true
	analysis, err := Measure("ĞİŞçğış", limits)
	if err != nil || analysis.Encoding != EncodingGSM7TR || analysis.EncodedUnits != 7 {
		t.Fatalf("analysis=%+v err=%v", analysis, err)
	}
}

func FuzzMeasureNeverReturnsZeroSegments(f *testing.F) {
	f.Add("hello", uint8(0))
	f.Add("€😀e\u0301", uint8(5))
	f.Fuzz(func(t *testing.T, message string, reserve uint8) {
		limits := DefaultLimits()
		limits.SuffixReservedUnits = uint32(reserve % 10)
		analysis, err := Measure(message, limits)
		if err == nil && (analysis.Segments == 0 || analysis.EncodedUnits == 0) {
			t.Fatalf("successful analysis has zero values")
		}
	})
}

func FuzzNormalizeTRCanonical(f *testing.F) {
	f.Add("05321234567")
	f.Add("+90 (532) 123-45-67")
	f.Fuzz(func(t *testing.T, input string) {
		output, err := NormalizeTR(input, PhoneOptions{})
		if err == nil && (len(output) != 13 || !strings.HasPrefix(output, "+90")) {
			t.Fatalf("non-canonical output")
		}
	})
}
