package blindindex_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/kosmazlabs/smsforge/internal/contacts/blindindex"
)

const (
	deploymentA = "10000000-0000-4000-8000-000000000001"
	deploymentB = "10000000-0000-4000-8000-000000000002"
	tenantA     = "20000000-0000-4000-8000-000000000001"
	tenantB     = "20000000-0000-4000-8000-000000000002"
	fieldA      = "30000000-0000-4000-8000-000000000001"
	fieldB      = "30000000-0000-4000-8000-000000000002"
)

type staticProvider struct {
	ring blindindex.KeyRing
	err  error
}

func (provider staticProvider) BlindIndexKeyRing(
	_ context.Context,
	_ blindindex.Scope,
) (blindindex.KeyRing, error) {
	return provider.ring, provider.err
}

func TestCanonicalTextRejectsUnicodeAndLocaleAmbiguity(t *testing.T) {
	valid := []string{"Ankara", "Çağrı Ürünü", "İSTANBUL", "istanbul"}
	for _, raw := range valid {
		if _, err := blindindex.Canonicalize(blindindex.TypeText, raw); err != nil {
			t.Fatalf("valid strict text rejected: %v", err)
		}
	}
	invalid := []string{
		"", " leading", "trailing ", "line\nbreak", "tab\tvalue", "non-breaking\u00a0space",
		"zero\u200bwidth", "bidi\u202eoverride", "private\ue000use", "e\u0301",
		string([]byte{0xff, 0xfe}), strings.Repeat("a", blindindex.MaxCanonicalTextBytes+1),
	}
	for _, raw := range invalid {
		if _, err := blindindex.Canonicalize(blindindex.TypeText, raw); !errors.Is(err, blindindex.ErrInvalidValue) {
			t.Fatalf("ambiguous text did not fail closed: %v", err)
		}
	}

	service, closeKeys := stableService(t, 1, keyBytes('a'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "city_name", blindindex.TypeText, nil)
	upper := mustValue(t, blindindex.TypeText, "I")
	lower := mustValue(t, blindindex.TypeText, "i")
	dotless := mustValue(t, blindindex.TypeText, "ı")
	upperToken := equalityToken(t, service, scope, field, upper)
	if upperToken == equalityToken(t, service, scope, field, lower) ||
		upperToken == equalityToken(t, service, scope, field, dotless) {
		t.Fatal("locale-dependent case folding entered canonicalization")
	}
}

func TestTypedCanonicalizationAndEquivalentNumbers(t *testing.T) {
	service, closeKeys := stableService(t, 4, keyBytes('b'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)
	numberField := mustField(t, fieldA, "balance", blindindex.TypeNumber, nil)

	equivalent := [][2]string{{"1.2300", "1.23"}, {"-0.000", "0"}, {"12.0", "12"}}
	for _, pair := range equivalent {
		left := equalityToken(t, service, scope, numberField, mustValue(t, blindindex.TypeNumber, pair[0]))
		right := equalityToken(t, service, scope, numberField, mustValue(t, blindindex.TypeNumber, pair[1]))
		if left != right {
			t.Fatal("numerically equivalent canonical values produced different tokens")
		}
	}
	for _, raw := range []string{"+1", "01", "1,2", "1e3", ".5", "1.", "--1", strings.Repeat("9", 39), "1." + strings.Repeat("1", 19)} {
		if _, err := blindindex.Canonicalize(blindindex.TypeNumber, raw); !errors.Is(err, blindindex.ErrInvalidValue) {
			t.Fatalf("non-canonical number did not fail closed: %v", err)
		}
	}

	for _, raw := range []string{"true", "false"} {
		if _, err := blindindex.Canonicalize(blindindex.TypeBoolean, raw); err != nil {
			t.Fatalf("canonical boolean rejected: %v", err)
		}
	}
	for _, raw := range []string{"TRUE", "False", "1", "0", " true"} {
		if _, err := blindindex.Canonicalize(blindindex.TypeBoolean, raw); !errors.Is(err, blindindex.ErrInvalidValue) {
			t.Fatalf("ambiguous boolean did not fail closed: %v", err)
		}
	}

	for _, raw := range []string{"2026-08-24", "2000-02-29"} {
		if _, err := blindindex.Canonicalize(blindindex.TypeDate, raw); err != nil {
			t.Fatalf("canonical date rejected: %v", err)
		}
	}
	for _, raw := range []string{"2026-8-24", "24.08.2026", "2025-02-29", "2026-08-24T00:00:00Z", "0000-01-01"} {
		if _, err := blindindex.Canonicalize(blindindex.TypeDate, raw); !errors.Is(err, blindindex.ErrInvalidValue) {
			t.Fatalf("ambiguous/invalid date did not fail closed: %v", err)
		}
	}
}

func TestEnumMembershipIsExactAndTypeBound(t *testing.T) {
	service, closeKeys := stableService(t, 1, keyBytes('c'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "customer_tier", blindindex.TypeEnum, []string{"bronze", "gold", "platinum"})

	if _, err := service.BuildWriteMaterial(ctx(), scope, field, mustValue(t, blindindex.TypeEnum, "gold")); err != nil {
		t.Fatalf("allowed enum rejected: %v", err)
	}
	if _, err := service.BuildWriteMaterial(ctx(), scope, field, mustValue(t, blindindex.TypeEnum, "Gold")); !errors.Is(err, blindindex.ErrEnumValueNotAllowed) {
		t.Fatalf("enum case ambiguity was not rejected: %v", err)
	}
	if _, err := service.BuildWriteMaterial(ctx(), scope, field, mustValue(t, blindindex.TypeText, "gold")); !errors.Is(err, blindindex.ErrTypeMismatch) {
		t.Fatalf("type confusion was not rejected: %v", err)
	}
	if _, err := blindindex.NewFieldDefinition(fieldA, "customer_tier", blindindex.TypeEnum, []string{"gold", "gold"}); !errors.Is(err, blindindex.ErrInvalidField) {
		t.Fatalf("duplicate enum definition accepted: %v", err)
	}
	if _, err := blindindex.NewFieldDefinition(fieldA, "customer_tier", blindindex.TypeText, []string{"gold"}); !errors.Is(err, blindindex.ErrInvalidField) {
		t.Fatalf("enum values accepted for text field: %v", err)
	}
}

func TestTokensBindDeploymentTenantFieldTypeKindAndKeyVersion(t *testing.T) {
	secret := keyBytes('d')
	serviceV1, closeV1 := stableService(t, 1, secret)
	defer closeV1()
	serviceV2, closeV2 := stableService(t, 2, secret)
	defer closeV2()
	valueText := mustValue(t, blindindex.TypeText, "same-value")
	valueEnum := mustValue(t, blindindex.TypeEnum, "same-value")
	scopeA := mustScope(t, deploymentA, tenantA)
	baseField := mustField(t, fieldA, "field_name", blindindex.TypeText, nil)
	base := equalityToken(t, serviceV1, scopeA, baseField, valueText)

	cases := []struct {
		service *blindindex.Service
		scope   blindindex.Scope
		field   blindindex.FieldDefinition
		value   blindindex.CanonicalValue
	}{
		{serviceV1, mustScope(t, deploymentA, tenantB), baseField, valueText},
		{serviceV1, mustScope(t, deploymentB, tenantA), baseField, valueText},
		{serviceV1, scopeA, mustField(t, fieldB, "field_name", blindindex.TypeText, nil), valueText},
		{serviceV1, scopeA, mustField(t, fieldA, "other_name", blindindex.TypeText, nil), valueText},
		{serviceV1, scopeA, mustField(t, fieldA, "field_name", blindindex.TypeEnum, []string{"same-value"}), valueEnum},
		{serviceV2, scopeA, baseField, valueText},
	}
	for _, test := range cases {
		if token := equalityToken(t, test.service, test.scope, test.field, test.value); token == base {
			t.Fatal("binding dimension did not domain-separate token")
		}
	}

	first, err := serviceV1.BuildWriteMaterial(ctx(), scopeA, baseField, valueText)
	if err != nil {
		t.Fatal(err)
	}
	second, err := serviceV1.BuildWriteMaterial(ctx(), scopeA, baseField, mustValue(t, blindindex.TypeText, "different"))
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Tokens()) != 2 || len(second.Tokens()) != 2 {
		t.Fatal("stable write must emit one equality and one existence token")
	}
	if tokenByKind(t, first.Tokens(), blindindex.TokenExists).Token() != tokenByKind(t, second.Tokens(), blindindex.TokenExists).Token() {
		t.Fatal("existence token unexpectedly depends on plaintext")
	}
	if tokenByKind(t, first.Tokens(), blindindex.TokenEquality).Token() == tokenByKind(t, first.Tokens(), blindindex.TokenExists).Token() {
		t.Fatal("token kinds were not domain-separated")
	}
}

func TestProtocolV1EqualityAndExistsGoldenVectors(t *testing.T) {
	secret := make([]byte, 32)
	for index := range secret {
		secret[index] = byte(index)
	}
	service, closeKeys := stableService(t, 0x01020304, secret)
	defer closeKeys()
	scope := mustScope(
		t,
		"00112233-4455-4677-8899-aabbccddeeff",
		"fedcba98-7654-4321-8abc-def012345678",
	)

	// These are synthetic, public-key protocol vectors. Any change to the
	// label, frame lengths, field ordering, kind/type encoding or big-endian
	// version encoding must fail this test while protocol v1 remains active.
	tests := []struct {
		name                        string
		dataType                    blindindex.DataType
		protocolTypeID              uint8
		fieldID, fieldKey, rawValue string
		enumValues                  []string
		wantEquality, wantExists    string
	}{
		{
			name: "text", dataType: blindindex.TypeText, protocolTypeID: 1,
			fieldID: "01234567-89ab-4cde-8f01-23456789abcd", fieldKey: "city_name", rawValue: "Ankara",
			wantEquality: "82fcb57b7174e794" + "9ad5ab8fe21b06c7" +
				"72232df2ba67c044" + "298271b30b041684",
			wantExists: "a0a1052181a93485" + "2a70530361c823bf" +
				"1f823ec167fb0168" + "72e100f8270d27d0",
		},
		{
			name: "number", dataType: blindindex.TypeNumber, protocolTypeID: 2,
			fieldID: "11234567-89ab-4cde-8f01-23456789abcd", fieldKey: "account_balance",
			rawValue: "12345678901234567890.123456789012345678",
			wantEquality: "796c933895826585" + "750cfcb003232223" +
				"12af8f0af9962df3" + "67e8208fb291f873",
			wantExists: "f1aab0f205c2f970" + "f27e569209366b0c" +
				"1bc24c927bdf75ab" + "46d7e0c99f925396",
		},
		{
			name: "boolean", dataType: blindindex.TypeBoolean, protocolTypeID: 3,
			fieldID: "21234567-89ab-4cde-8f01-23456789abcd", fieldKey: "marketing_opt_in", rawValue: "true",
			wantEquality: "fd60546a2287db76" + "ab8446f4b2741d2e" +
				"2d26d0da5073fbc4" + "ecf5c9a505424284",
			wantExists: "b11d99e8e49eaadc" + "2cbc20b323fc66a7" +
				"6420867493ddc384" + "18ea7849827ed237",
		},
		{
			name: "date", dataType: blindindex.TypeDate, protocolTypeID: 4,
			fieldID: "31234567-89ab-4cde-8f01-23456789abcd", fieldKey: "signup_date", rawValue: "2024-02-29",
			wantEquality: "70ce5a96c93f6c47" + "78e5190394f89f91" +
				"985b0f95d4978ce0" + "dd7e8eed5fef3150",
			wantExists: "a8021184f46548ec" + "5010ca6aac21c571" +
				"f6e5a6b5e3d61255" + "8d5e1527e2f53f93",
		},
		{
			name: "enum", dataType: blindindex.TypeEnum, protocolTypeID: 5,
			fieldID: "41234567-89ab-4cde-8f01-23456789abcd", fieldKey: "customer_tier", rawValue: "gold",
			enumValues: []string{"bronze", "gold", "platinum"},
			wantEquality: "9740d1328844bb18" + "c582013deaee9ac3" +
				"fdc577451866d7a5" + "aa0fbaf8af145887",
			wantExists: "b180ee37d544cea1" + "a1947caa5bb3231b" +
				"c513a8ffbce2260e" + "47f348a5474e6189",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if actual := uint8(test.dataType); actual != test.protocolTypeID {
				t.Fatalf("protocol v1 data type ID = %d, want %d", actual, test.protocolTypeID)
			}
			field := mustField(t, test.fieldID, test.fieldKey, test.dataType, test.enumValues)
			value := mustValue(t, test.dataType, test.rawValue)
			defer value.Destroy()
			material, err := service.BuildWriteMaterial(ctx(), scope, field, value)
			if err != nil {
				t.Fatal(err)
			}
			for kind, expected := range map[blindindex.TokenKind]string{
				blindindex.TokenEquality: test.wantEquality,
				blindindex.TokenExists:   test.wantExists,
			} {
				token := tokenByKind(t, material.Tokens(), kind).Token()
				if actual := hex.EncodeToString(token[:]); actual != expected {
					t.Errorf("protocol v1 kind %d token = %s, want %s", kind, actual, expected)
				}
			}
		})
	}
}

func TestCanonicalBooleanDateAndNumberBoundariesReachWriteMaterial(t *testing.T) {
	service, closeKeys := stableService(t, 17, keyBytes('v'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)

	booleanField := mustField(t, fieldA, "boolean_boundary", blindindex.TypeBoolean, nil)
	for _, test := range []struct {
		name, raw string
		value     bool
	}{
		{name: "true", raw: "true", value: true},
		{name: "false", raw: "false", value: false},
	} {
		t.Run("boolean_"+test.name, func(t *testing.T) {
			fromRaw := mustValue(t, blindindex.TypeBoolean, test.raw)
			defer fromRaw.Destroy()
			fromBoolean := blindindex.CanonicalBoolean(test.value)
			defer fromBoolean.Destroy()
			rawToken := equalityToken(t, service, scope, booleanField, fromRaw)
			booleanToken := equalityToken(t, service, scope, booleanField, fromBoolean)
			if rawToken != booleanToken {
				t.Fatal("CanonicalBoolean disagrees with typed canonicalization")
			}
		})
	}

	boundaries := []struct {
		name, fieldID, fieldKey, raw string
		dataType                     blindindex.DataType
	}{
		{
			name: "number_38_digits", fieldID: fieldA, fieldKey: "number_boundary",
			dataType: blindindex.TypeNumber, raw: strings.Repeat("9", 38),
		},
		{
			name: "number_38_digits_scale_18", fieldID: fieldA, fieldKey: "number_boundary",
			dataType: blindindex.TypeNumber, raw: "12345678901234567890.123456789012345678",
		},
		{
			name: "date_min", fieldID: fieldB, fieldKey: "date_boundary",
			dataType: blindindex.TypeDate, raw: "0001-01-01",
		},
		{
			name: "date_leap", fieldID: fieldB, fieldKey: "date_boundary",
			dataType: blindindex.TypeDate, raw: "2000-02-29",
		},
		{
			name: "date_max", fieldID: fieldB, fieldKey: "date_boundary",
			dataType: blindindex.TypeDate, raw: "9999-12-31",
		},
	}
	for _, test := range boundaries {
		t.Run(test.name, func(t *testing.T) {
			field := mustField(t, test.fieldID, test.fieldKey, test.dataType, nil)
			value := mustValue(t, test.dataType, test.raw)
			defer value.Destroy()
			material, err := service.BuildWriteMaterial(ctx(), scope, field, value)
			if err != nil || len(material.Tokens()) != 2 {
				t.Fatalf("typed boundary did not reach write material: tokens=%d err=%v", len(material.Tokens()), err)
			}
		})
	}
}

func TestRotationMaterialSupportsBoundedDualWriteAndDualRead(t *testing.T) {
	oldKey := mustKey(t, 7, keyBytes('e'))
	newKey := mustKey(t, 8, keyBytes('f'))
	defer oldKey.Close()
	defer newKey.Close()
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "city_code", blindindex.TypeText, nil)
	values := []blindindex.CanonicalValue{
		mustValue(t, blindindex.TypeText, "06"),
		mustValue(t, blindindex.TypeText, "34"),
	}

	dualRing, err := blindindex.NewRotatingKeyRing(blindindex.RotationDualWriteBackfill, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	dual, err := blindindex.NewService(staticProvider{ring: dualRing})
	if err != nil {
		t.Fatal(err)
	}
	write, err := dual.BuildWriteMaterial(ctx(), scope, field, values[0])
	if err != nil || len(write.Tokens()) != 4 {
		t.Fatalf("dual-write material mismatch: %d, %v", len(write.Tokens()), err)
	}
	assertVersions(t, write.Tokens(), map[uint32]int{7: 2, 8: 2})
	in, err := dual.BuildQueryMaterial(ctx(), scope, field, blindindex.OperatorIn, values)
	if err != nil || len(in.Tokens()) != 4 {
		t.Fatalf("dual-read IN material mismatch: %d, %v", len(in.Tokens()), err)
	}
	assertVersions(t, in.Tokens(), map[uint32]int{7: 2, 8: 2})
	exists, err := dual.BuildQueryMaterial(ctx(), scope, field, blindindex.OperatorExists, nil)
	if err != nil || len(exists.Tokens()) != 2 {
		t.Fatalf("dual-read exists material mismatch: %d, %v", len(exists.Tokens()), err)
	}

	cutoverRing, err := blindindex.NewRotatingKeyRing(blindindex.RotationReadCutover, newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	cutover, err := blindindex.NewService(staticProvider{ring: cutoverRing})
	if err != nil {
		t.Fatal(err)
	}
	write, err = cutover.BuildWriteMaterial(ctx(), scope, field, values[0])
	if err != nil || len(write.Tokens()) != 2 {
		t.Fatalf("cutover must write only current key: %d, %v", len(write.Tokens()), err)
	}
	assertVersions(t, write.Tokens(), map[uint32]int{8: 2})
	equal, err := cutover.BuildQueryMaterial(ctx(), scope, field, blindindex.OperatorEqual, values[:1])
	if err != nil || len(equal.Tokens()) != 2 {
		t.Fatalf("cutover must read current+previous: %d, %v", len(equal.Tokens()), err)
	}
	assertVersions(t, equal.Tokens(), map[uint32]int{7: 1, 8: 1})
}

func TestEncryptedPredicateCompilerFailsClosed(t *testing.T) {
	service, closeKeys := stableService(t, 1, keyBytes('g'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "city_name", blindindex.TypeText, nil)
	value := mustValue(t, blindindex.TypeText, "Ankara")
	unsupported := []blindindex.Operator{
		blindindex.OperatorNotEqual,
		blindindex.OperatorPrefix,
		blindindex.OperatorContains,
		blindindex.OperatorLessThan,
		blindindex.OperatorLessThanOrEqual,
		blindindex.OperatorGreaterThan,
		blindindex.OperatorGreaterThanOrEqual,
		blindindex.Operator(255),
	}
	for _, operator := range unsupported {
		if _, err := service.BuildQueryMaterial(ctx(), scope, field, operator, []blindindex.CanonicalValue{value}); !errors.Is(err, blindindex.ErrUnsupportedPredicate) {
			t.Fatalf("unsupported encrypted predicate did not fail closed: %v", err)
		}
	}
	if _, err := service.BuildQueryMaterial(ctx(), scope, field, blindindex.OperatorEqual, nil); !errors.Is(err, blindindex.ErrInvalidPredicate) {
		t.Fatalf("empty equality accepted: %v", err)
	}
	if _, err := service.BuildQueryMaterial(ctx(), scope, field, blindindex.OperatorExists, []blindindex.CanonicalValue{value}); !errors.Is(err, blindindex.ErrInvalidPredicate) {
		t.Fatalf("valued exists accepted: %v", err)
	}
	duplicates := []blindindex.CanonicalValue{
		mustValue(t, blindindex.TypeNumber, "1.0"), mustValue(t, blindindex.TypeNumber, "1"),
	}
	numberField := mustField(t, fieldB, "score_value", blindindex.TypeNumber, nil)
	if _, err := service.BuildQueryMaterial(ctx(), scope, numberField, blindindex.OperatorIn, duplicates); !errors.Is(err, blindindex.ErrInvalidPredicate) {
		t.Fatalf("canonical duplicate IN accepted: %v", err)
	}
	tooMany := make([]blindindex.CanonicalValue, blindindex.MaxINValues+1)
	for index := range tooMany {
		tooMany[index] = mustValue(t, blindindex.TypeNumber, fmt.Sprintf("%d", index))
	}
	if _, err := service.BuildQueryMaterial(ctx(), scope, numberField, blindindex.OperatorIn, tooMany); !errors.Is(err, blindindex.ErrInvalidPredicate) {
		t.Fatalf("unbounded IN accepted: %v", err)
	}
}

func TestSensitiveTypesCannotLeakThroughFormattingJSONOrErrors(t *testing.T) {
	marker := "ULTRA_SENSITIVE_ENUM_VALUE"
	secret := []byte(strings.Repeat("SENSITIVE_KEY_BYTES_", 2))
	key := mustKey(t, 9, secret)
	defer key.Close()
	ring, err := blindindex.NewStableKeyRing(key)
	if err != nil {
		t.Fatal(err)
	}
	service, err := blindindex.NewService(staticProvider{ring: ring})
	if err != nil {
		t.Fatal(err)
	}
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "sensitive_enum", blindindex.TypeEnum, []string{marker})
	value := mustValue(t, blindindex.TypeEnum, marker)
	write, err := service.BuildWriteMaterial(ctx(), scope, field, value)
	if err != nil {
		t.Fatal(err)
	}
	query, err := service.BuildQueryMaterial(ctx(), scope, field, blindindex.OperatorEqual, []blindindex.CanonicalValue{value})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []any{value, field, key, ring, write, query, write.Tokens()[0]} {
		formatted := fmt.Sprintf("%v | %+v | %#v | %s | %q", candidate, candidate, candidate, candidate, candidate)
		if strings.Contains(formatted, marker) || strings.Contains(formatted, string(secret)) {
			t.Fatalf("sensitive material leaked through formatting: %s", formatted)
		}
		encoded, marshalErr := json.Marshal(candidate)
		if !errors.Is(marshalErr, blindindex.ErrSensitiveSerialization) || len(encoded) != 0 {
			t.Fatalf("sensitive value JSON did not fail closed: %q, %v", encoded, marshalErr)
		}
	}
	invalidMarker := " bad\u202e" + marker
	_, canonicalErr := blindindex.Canonicalize(blindindex.TypeText, invalidMarker)
	if canonicalErr == nil || strings.Contains(canonicalErr.Error(), marker) {
		t.Fatal("canonicalization error reflected plaintext")
	}

	providerError := errors.New("secret manager failed for " + marker)
	broken, err := blindindex.NewService(staticProvider{err: providerError})
	if err != nil {
		t.Fatal(err)
	}
	_, returned := broken.BuildWriteMaterial(ctx(), scope, field, value)
	if !errors.Is(returned, blindindex.ErrKeyUnavailable) || strings.Contains(returned.Error(), marker) {
		t.Fatalf("provider error was not sanitized: %v", returned)
	}
}

func TestCanonicalValueDestroyWipesSharedBackingAndIsIdempotent(t *testing.T) {
	service, closeKeys := stableService(t, 12, keyBytes('m'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "ephemeral_value", blindindex.TypeText, nil)
	value := mustValue(t, blindindex.TypeText, "plaintext-must-be-wiped")
	sharedCopy := value
	if _, err := service.BuildWriteMaterial(ctx(), scope, field, value); err != nil {
		t.Fatalf("value was unusable before destroy: %v", err)
	}
	value.Destroy()
	value.Destroy()
	if err := value.Close(); err != nil {
		t.Fatal(err)
	}
	for _, wiped := range []blindindex.CanonicalValue{value, sharedCopy} {
		if _, err := service.BuildWriteMaterial(ctx(), scope, field, wiped); !errors.Is(err, blindindex.ErrInvalidValue) {
			t.Fatalf("destroyed canonical backing remained usable: %v", err)
		}
		if formatted := fmt.Sprintf("%#v", wiped); formatted != "<canonical-value:redacted>" {
			t.Fatalf("destroyed value formatting changed: %s", formatted)
		}
	}
	var nilValue *blindindex.CanonicalValue
	nilValue.Destroy()
	if err := nilValue.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHMACKeyIsConcurrentAndCloseFailsClosed(t *testing.T) {
	key := mustKey(t, 10, keyBytes('h'))
	ring, err := blindindex.NewStableKeyRing(key)
	if err != nil {
		t.Fatal(err)
	}
	service, err := blindindex.NewService(staticProvider{ring: ring})
	if err != nil {
		t.Fatal(err)
	}
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "concurrent_value", blindindex.TypeText, nil)
	value := mustValue(t, blindindex.TypeText, "bounded-value")

	var workers sync.WaitGroup
	workers.Add(32)
	start := make(chan struct{})
	for index := 0; index < 32; index++ {
		go func() {
			defer workers.Done()
			<-start
			for attempt := 0; attempt < 100; attempt++ {
				_, buildErr := service.BuildWriteMaterial(ctx(), scope, field, value)
				if buildErr != nil && !errors.Is(buildErr, blindindex.ErrKeyUnavailable) {
					t.Errorf("unexpected concurrent error: %v", buildErr)
					return
				}
			}
		}()
	}
	close(start)
	if err := key.Close(); err != nil {
		t.Fatal(err)
	}
	workers.Wait()
	if _, err := service.BuildWriteMaterial(ctx(), scope, field, value); !errors.Is(err, blindindex.ErrKeyUnavailable) {
		t.Fatalf("closed key did not fail closed: %v", err)
	}
}

func TestConstructorsAndContextRejectInvalidInputs(t *testing.T) {
	if _, err := blindindex.NewScope("10000000-0000-4000-8000-00000000000A", tenantA); !errors.Is(err, blindindex.ErrInvalidScope) {
		t.Fatalf("non-canonical UUID accepted: %v", err)
	}
	if _, err := blindindex.NewScope(deploymentA, deploymentA); !errors.Is(err, blindindex.ErrInvalidScope) {
		t.Fatalf("ambiguous identical scope IDs accepted: %v", err)
	}
	if _, err := blindindex.NewFieldDefinition(fieldA, "A-B", blindindex.TypeText, nil); !errors.Is(err, blindindex.ErrInvalidField) {
		t.Fatalf("invalid field key accepted: %v", err)
	}
	if _, err := blindindex.NewHMACKey(0, keyBytes('i')); !errors.Is(err, blindindex.ErrInvalidKey) {
		t.Fatalf("zero key version accepted: %v", err)
	}
	if _, err := blindindex.NewHMACKey(1, []byte("too-short")); !errors.Is(err, blindindex.ErrInvalidKey) {
		t.Fatalf("short key accepted: %v", err)
	}
	key := mustKey(t, 1, keyBytes('j'))
	defer key.Close()
	if _, err := blindindex.NewRotatingKeyRing(blindindex.RotationDualWriteBackfill, key, key); !errors.Is(err, blindindex.ErrInvalidKey) {
		t.Fatalf("same key version accepted for rotation: %v", err)
	}
	older := mustKey(t, 2, keyBytes('l'))
	defer older.Close()
	if _, err := blindindex.NewRotatingKeyRing(blindindex.RotationDualWriteBackfill, key, older); !errors.Is(err, blindindex.ErrInvalidKey) {
		t.Fatalf("decreasing key version accepted for rotation: %v", err)
	}
	service, closeKeys := stableService(t, 11, keyBytes('k'))
	defer closeKeys()
	scope := mustScope(t, deploymentA, tenantA)
	field := mustField(t, fieldA, "context_value", blindindex.TypeText, nil)
	value := mustValue(t, blindindex.TypeText, "safe")
	if _, err := service.BuildWriteMaterial(nil, scope, field, value); !errors.Is(err, blindindex.ErrInvalidContext) {
		t.Fatalf("nil context accepted: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.BuildWriteMaterial(cancelled, scope, field, value); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context was not preserved: %v", err)
	}
}

func FuzzCanonicalizeFailsClosedWithoutPanics(f *testing.F) {
	for _, seed := range []string{"Ankara", "e\u0301", "1.2300", "2026-08-24", "true", "\x00", strings.Repeat("a", 300)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, dataType := range []blindindex.DataType{
			blindindex.TypeText, blindindex.TypeNumber, blindindex.TypeBoolean,
			blindindex.TypeDate, blindindex.TypeEnum, blindindex.DataType(255),
		} {
			value, err := blindindex.Canonicalize(dataType, raw)
			if err == nil {
				if _, marshalErr := json.Marshal(value); !errors.Is(marshalErr, blindindex.ErrSensitiveSerialization) {
					t.Fatalf("canonical value unexpectedly serialized: %v", marshalErr)
				}
				if formatted := fmt.Sprintf("%#v", value); formatted != "<canonical-value:redacted>" {
					t.Fatalf("canonical formatting was not redacted: %s", formatted)
				}
			}
		}
	})
}

func stableService(t *testing.T, version uint32, secret []byte) (*blindindex.Service, func()) {
	t.Helper()
	key := mustKey(t, version, secret)
	ring, err := blindindex.NewStableKeyRing(key)
	if err != nil {
		key.Close()
		t.Fatal(err)
	}
	service, err := blindindex.NewService(staticProvider{ring: ring})
	if err != nil {
		key.Close()
		t.Fatal(err)
	}
	return service, func() { _ = key.Close() }
}

func mustKey(t *testing.T, version uint32, secret []byte) *blindindex.HMACKey {
	t.Helper()
	key, err := blindindex.NewHMACKey(version, secret)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mustScope(t *testing.T, deploymentID, tenantID string) blindindex.Scope {
	t.Helper()
	scope, err := blindindex.NewScope(deploymentID, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func mustField(
	t *testing.T,
	id, key string,
	dataType blindindex.DataType,
	enumValues []string,
) blindindex.FieldDefinition {
	t.Helper()
	field, err := blindindex.NewFieldDefinition(id, key, dataType, enumValues)
	if err != nil {
		t.Fatal(err)
	}
	return field
}

func mustValue(t *testing.T, dataType blindindex.DataType, raw string) blindindex.CanonicalValue {
	t.Helper()
	value, err := blindindex.Canonicalize(dataType, raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func equalityToken(
	t *testing.T,
	service *blindindex.Service,
	scope blindindex.Scope,
	field blindindex.FieldDefinition,
	value blindindex.CanonicalValue,
) [32]byte {
	t.Helper()
	material, err := service.BuildWriteMaterial(ctx(), scope, field, value)
	if err != nil {
		t.Fatal(err)
	}
	return tokenByKind(t, material.Tokens(), blindindex.TokenEquality).Token()
}

func tokenByKind(t *testing.T, tokens []blindindex.TokenMaterial, kind blindindex.TokenKind) blindindex.TokenMaterial {
	t.Helper()
	for _, token := range tokens {
		if token.Kind() == kind {
			return token
		}
	}
	t.Fatalf("token kind %d not found", kind)
	return blindindex.TokenMaterial{}
}

func assertVersions(t *testing.T, tokens []blindindex.TokenMaterial, expected map[uint32]int) {
	t.Helper()
	actual := make(map[uint32]int)
	for _, token := range tokens {
		actual[token.KeyVersion()]++
		if token.CanonicalVersion() != blindindex.CanonicalizationVersion {
			t.Fatal("canonicalization version missing from token material")
		}
	}
	if fmt.Sprint(actual) != fmt.Sprint(expected) {
		t.Fatalf("key versions = %v, want %v", actual, expected)
	}
}

func keyBytes(value byte) []byte { return []byte(strings.Repeat(string(value), 32)) }
func ctx() context.Context       { return context.Background() }
