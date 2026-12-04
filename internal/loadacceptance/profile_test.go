package loadacceptance

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckedInProfileIsLockedAndMixedPlanFailsClosed(t *testing.T) {
	document, digest, err := LoadProfile("../../tests/phase8-load-profiles.json")
	if err != nil || !hex64Pattern.MatchString(digest) {
		t.Fatalf("load checked-in profile: digest=%q err=%v", digest, err)
	}
	preflight, err := document.Select("preflight", "", ReleaseIdentity{})
	if err != nil || preflight.AcceptanceEvidence || len(preflight.Phases) != 1 {
		t.Fatalf("select preflight: %#v err=%v", preflight, err)
	}
	if _, err := document.Select("plan", "", ReleaseIdentity{}); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("plan without explicit gate returned %v", err)
	}
	identity := ReleaseIdentity{
		SourceRevision: strings.Repeat("a", 40), MigrationReleaseSHA256: strings.Repeat("b", 64),
		ImageSetSHA256: strings.Repeat("c", 64), DeploymentManifestSHA256: strings.Repeat("d", 64),
		EnvironmentManifestSHA256: strings.Repeat("e", 64), DriverSourceSHA256: strings.Repeat("f", 64),
	}
	if _, err := document.Select("plan", PlanAuthorization, identity); !errors.Is(err, ErrUnsupportedMix) {
		t.Fatalf("mixed plan must fail while server-owned lanes are unavailable, got %v", err)
	}
}

func TestPayloadVariantsLockTRSuffixFiveBoundaries(t *testing.T) {
	variants, err := payloadVariants()
	if err != nil || len(variants) != 4 {
		t.Fatalf("variants: %#v err=%v", variants, err)
	}
	wanted := map[string]struct {
		units    int
		segments uint32
		encoding string
	}{
		"gsm7_single": {155, 1, "gsm7"}, "gsm7_multipart": {156, 2, "gsm7"},
		"ucs2_single": {65, 1, "ucs2"}, "ucs2_multipart": {66, 2, "ucs2"},
	}
	for _, variant := range variants {
		expected := wanted[variant.Name]
		if len([]rune(variant.Body)) != expected.units || variant.ExpectedSegments != expected.segments ||
			variant.ExpectedEncoding != expected.encoding {
			t.Fatalf("variant drift: %#v", variant)
		}
	}
}

func TestSyntheticRecipientsAreUniqueAndSkipPolicySuffixes(t *testing.T) {
	generator := &recipientGenerator{start: 999_989_990}
	seen := make(map[string]struct{}, 25_000)
	for index := 0; index < 25_000; index++ {
		value, err := generator.Next()
		if err != nil || len(value) != 13 || !strings.HasPrefix(value, "+905") ||
			strings.HasSuffix(value, "0002") || strings.HasSuffix(value, "0003") {
			t.Fatalf("invalid synthetic recipient at %d: %q err=%v", index, value, err)
		}
		if _, duplicate := seen[value]; duplicate {
			t.Fatalf("duplicate synthetic recipient at %d", index)
		}
		seen[value] = struct{}{}
	}
}

func TestPhaseRateRampsWithoutExceedingTarget(t *testing.T) {
	phase := Phase{DurationSeconds: 100, RampFromSegmentsPerSecond: 300, TargetSegmentsPerSecond: 3000}
	if rate := phaseRate(phase, 0); rate != 300 {
		t.Fatalf("initial rate=%v", rate)
	}
	if rate := phaseRate(phase, 50_000_000_000); rate != 1650 {
		t.Fatalf("midpoint rate=%v", rate)
	}
	if rate := phaseRate(phase, 200_000_000_000); rate != 3000 {
		t.Fatalf("capped rate=%v", rate)
	}
}
