// Package blindindex builds tenant- and field-bound deterministic tokens for
// exact predicates over encrypted custom fields. It deliberately contains no
// database adapter: callers must persist ciphertext and index material in one
// database transaction or fail the contact write.
package blindindex

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// CanonicalizationVersion is persisted beside every token. Changing any
	// canonicalization rule requires a new version and a dual-read backfill.
	CanonicalizationVersion uint16 = 1
	MaxINValues                    = 100
	MaxCanonicalTextBytes          = 256
	maxEnumValues                  = 256
	maxNumberDigits                = 38
	maxNumberScale                 = 18
	minimumHMACKeyBytes            = 32
	maximumHMACKeyBytes            = 64
)

var (
	ErrInvalidScope           = errors.New("blindindex: invalid tenant scope")
	ErrInvalidContext         = errors.New("blindindex: invalid context")
	ErrInvalidField           = errors.New("blindindex: invalid field definition")
	ErrInvalidValue           = errors.New("blindindex: invalid canonical value")
	ErrTypeMismatch           = errors.New("blindindex: field type mismatch")
	ErrEnumValueNotAllowed    = errors.New("blindindex: enum value is not allowed")
	ErrInvalidPredicate       = errors.New("blindindex: invalid predicate")
	ErrUnsupportedPredicate   = errors.New("blindindex: encrypted predicate is unsupported")
	ErrInvalidKey             = errors.New("blindindex: invalid key material")
	ErrKeyUnavailable         = errors.New("blindindex: key unavailable")
	ErrSensitiveSerialization = errors.New("blindindex: sensitive material cannot be serialized")
	fieldKeyPattern           = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)
	numberPattern             = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
)

// DataType mirrors contacts.custom_field_definitions.data_type. The numeric
// representation is intentionally not accepted from JSON.
type DataType uint8

const (
	TypeText DataType = iota + 1
	TypeNumber
	TypeBoolean
	TypeDate
	TypeEnum
)

// Operator is the complete compiler boundary. Only Equal, In and Exists are
// supported for encrypted fields; every other operator fails closed.
type Operator uint8

const (
	OperatorEqual Operator = iota + 1
	OperatorIn
	OperatorExists
	OperatorNotEqual
	OperatorPrefix
	OperatorContains
	OperatorLessThan
	OperatorLessThanOrEqual
	OperatorGreaterThan
	OperatorGreaterThanOrEqual
)

// TokenKind separates equality tokens from field-presence tokens.
type TokenKind uint8

const (
	TokenEquality TokenKind = iota + 1
	TokenExists
)

// RotationPhase controls dual-write and dual-read behavior. Backfill is
// primary-only operational work outside this package.
type RotationPhase uint8

const (
	RotationStable RotationPhase = iota + 1
	RotationDualWriteBackfill
	RotationReadCutover
)

// Scope is constructed only from canonical lower-case UUIDs. Deployment is
// included in the MAC even though the tenant ID is expected to be globally
// unique, preventing accidental cross-deployment reuse.
type Scope struct {
	deploymentID [16]byte
	tenantID     [16]byte
}

func NewScope(deploymentID, tenantID string) (Scope, error) {
	deployment, ok := parseUUID(deploymentID)
	if !ok {
		return Scope{}, ErrInvalidScope
	}
	tenant, ok := parseUUID(tenantID)
	if !ok || tenant == deployment {
		return Scope{}, ErrInvalidScope
	}
	return Scope{deploymentID: deployment, tenantID: tenant}, nil
}

func (scope Scope) DeploymentID() string { return formatUUID(scope.deploymentID) }
func (scope Scope) TenantID() string     { return formatUUID(scope.tenantID) }

func (scope Scope) valid() bool {
	return scope.deploymentID != ([16]byte{}) && scope.tenantID != ([16]byte{}) &&
		scope.deploymentID != scope.tenantID
}

// CanonicalValue stores canonical plaintext only in an unexported byte slice.
// It refuses JSON and redacts every fmt verb. Callers must still keep its
// lifetime short and must never attach the constructor input to logs/traces.
type CanonicalValue struct {
	dataType  DataType
	canonical []byte
}

func Canonicalize(dataType DataType, raw string) (CanonicalValue, error) {
	var canonical string
	var err error
	switch dataType {
	case TypeText, TypeEnum:
		canonical, err = canonicalText(raw)
	case TypeNumber:
		canonical, err = canonicalNumber(raw)
	case TypeBoolean:
		if raw != "true" && raw != "false" {
			err = ErrInvalidValue
		} else {
			canonical = raw
		}
	case TypeDate:
		canonical, err = canonicalDate(raw)
	default:
		err = ErrInvalidValue
	}
	if err != nil {
		return CanonicalValue{}, ErrInvalidValue
	}
	return CanonicalValue{dataType: dataType, canonical: []byte(canonical)}, nil
}

func CanonicalBoolean(value bool) CanonicalValue {
	if value {
		return CanonicalValue{dataType: TypeBoolean, canonical: []byte("true")}
	}
	return CanonicalValue{dataType: TypeBoolean, canonical: []byte("false")}
}

func (value CanonicalValue) DataType() DataType { return value.dataType }

// Destroy clears the canonical plaintext backing slice and invalidates value.
// CanonicalValue copies share that backing slice, so destroying the original
// also wipes pre-existing copies. Callers should defer Destroy or Close as soon
// as canonicalization succeeds and must not use the value asynchronously.
func (value *CanonicalValue) Destroy() {
	if value == nil {
		return
	}
	clear(value.canonical)
	value.canonical = nil
	value.dataType = 0
}

// Close lets CanonicalValue participate in the same deterministic cleanup
// pattern as local key handles.
func (value *CanonicalValue) Close() error {
	value.Destroy()
	return nil
}

func (value CanonicalValue) valid() bool {
	switch value.dataType {
	case TypeText, TypeEnum:
		return validCanonicalTextBytes(value.canonical)
	case TypeNumber:
		return validCanonicalNumberBytes(value.canonical)
	case TypeBoolean:
		return bytes.Equal(value.canonical, []byte("true")) ||
			bytes.Equal(value.canonical, []byte("false"))
	case TypeDate:
		return validCanonicalDateBytes(value.canonical)
	default:
		return false
	}
}

func (CanonicalValue) String() string   { return "<canonical-value:redacted>" }
func (CanonicalValue) GoString() string { return "<canonical-value:redacted>" }
func (CanonicalValue) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<canonical-value:redacted>")
}
func (CanonicalValue) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// FieldDefinition binds tokens to immutable field identity, key and type. Enum
// membership hashes are held only for validation and are never exported.
type FieldDefinition struct {
	id         [16]byte
	key        string
	dataType   DataType
	enumHashes map[[sha256.Size]byte]struct{}
}

func NewFieldDefinition(id, key string, dataType DataType, enumValues []string) (FieldDefinition, error) {
	fieldID, ok := parseUUID(id)
	if !ok || !fieldKeyPattern.MatchString(key) || !supportedDataType(dataType) {
		return FieldDefinition{}, ErrInvalidField
	}
	field := FieldDefinition{id: fieldID, key: key, dataType: dataType}
	if dataType != TypeEnum {
		if len(enumValues) != 0 {
			return FieldDefinition{}, ErrInvalidField
		}
		return field, nil
	}
	if len(enumValues) == 0 || len(enumValues) > maxEnumValues {
		return FieldDefinition{}, ErrInvalidField
	}
	field.enumHashes = make(map[[sha256.Size]byte]struct{}, len(enumValues))
	for _, raw := range enumValues {
		value, err := Canonicalize(TypeEnum, raw)
		if err != nil {
			return FieldDefinition{}, ErrInvalidField
		}
		digest := sha256.Sum256(value.canonical)
		clear(value.canonical)
		if _, duplicate := field.enumHashes[digest]; duplicate {
			return FieldDefinition{}, ErrInvalidField
		}
		field.enumHashes[digest] = struct{}{}
	}
	return field, nil
}

func (field FieldDefinition) ID() string         { return formatUUID(field.id) }
func (field FieldDefinition) Key() string        { return field.key }
func (field FieldDefinition) DataType() DataType { return field.dataType }

func (field FieldDefinition) valid() bool {
	if field.id == ([16]byte{}) || !fieldKeyPattern.MatchString(field.key) || !supportedDataType(field.dataType) {
		return false
	}
	return (field.dataType == TypeEnum && len(field.enumHashes) > 0) ||
		(field.dataType != TypeEnum && len(field.enumHashes) == 0)
}

func (field FieldDefinition) accepts(value CanonicalValue) error {
	if !field.valid() || !value.valid() {
		return ErrInvalidValue
	}
	if field.dataType != value.dataType {
		return ErrTypeMismatch
	}
	if field.dataType == TypeEnum {
		digest := sha256.Sum256(value.canonical)
		if _, allowed := field.enumHashes[digest]; !allowed {
			return ErrEnumValueNotAllowed
		}
	}
	return nil
}

func (FieldDefinition) String() string   { return "<field-definition:redacted>" }
func (FieldDefinition) GoString() string { return "<field-definition:redacted>" }
func (FieldDefinition) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<field-definition:redacted>")
}
func (FieldDefinition) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MACKey is a non-exportable crypto port. Implementations may use an HSM/KMS,
// but must not log, retain or serialize message because it contains canonical
// plaintext. Version must be immutable and non-zero.
type MACKey interface {
	Version() uint32
	Sum256(context.Context, []byte) ([sha256.Size]byte, error)
}

// HMACKey is the in-process adapter for local/single-firm deployments. Secret
// bytes are copied into fixed memory, protected for concurrent use and wiped by
// Close. Production composition may replace it with an HSM/KMS MACKey.
type HMACKey struct {
	version uint32
	mu      sync.RWMutex
	secret  [maximumHMACKeyBytes]byte
	length  uint8
	closed  bool
}

func NewHMACKey(version uint32, secret []byte) (*HMACKey, error) {
	if version == 0 || len(secret) < minimumHMACKeyBytes || len(secret) > maximumHMACKeyBytes {
		return nil, ErrInvalidKey
	}
	key := &HMACKey{version: version, length: uint8(len(secret))}
	copy(key.secret[:], secret)
	return key, nil
}

func (key *HMACKey) Version() uint32 {
	if key == nil {
		return 0
	}
	return key.version
}

func (key *HMACKey) Sum256(ctx context.Context, message []byte) ([sha256.Size]byte, error) {
	if key == nil || ctx == nil || ctx.Err() != nil || len(message) == 0 || len(message) > 4096 {
		return [sha256.Size]byte{}, ErrKeyUnavailable
	}
	key.mu.RLock()
	defer key.mu.RUnlock()
	if key.closed || key.length < minimumHMACKeyBytes {
		return [sha256.Size]byte{}, ErrKeyUnavailable
	}
	mac := hmac.New(sha256.New, key.secret[:key.length])
	_, _ = mac.Write(message)
	var token [sha256.Size]byte
	copy(token[:], mac.Sum(nil))
	return token, nil
}

func (key *HMACKey) Close() error {
	if key == nil {
		return nil
	}
	key.mu.Lock()
	defer key.mu.Unlock()
	clear(key.secret[:])
	key.length = 0
	key.closed = true
	return nil
}

func (*HMACKey) String() string   { return "<hmac-key:redacted>" }
func (*HMACKey) GoString() string { return "<hmac-key:redacted>" }
func (*HMACKey) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<hmac-key:redacted>")
}
func (*HMACKey) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// KeyRing describes one bounded rotation state. A stable ring reads/writes the
// primary. DualWriteBackfill reads/writes primary and previous. ReadCutover
// writes only primary while retaining bounded rollback reads of previous.
type KeyRing struct {
	phase    RotationPhase
	primary  MACKey
	previous MACKey
}

func NewStableKeyRing(primary MACKey) (KeyRing, error) {
	ring := KeyRing{phase: RotationStable, primary: primary}
	if !ring.valid() {
		return KeyRing{}, ErrInvalidKey
	}
	return ring, nil
}

func NewRotatingKeyRing(phase RotationPhase, primary, previous MACKey) (KeyRing, error) {
	if phase != RotationDualWriteBackfill && phase != RotationReadCutover {
		return KeyRing{}, ErrInvalidKey
	}
	ring := KeyRing{phase: phase, primary: primary, previous: previous}
	if !ring.valid() {
		return KeyRing{}, ErrInvalidKey
	}
	return ring, nil
}

func (ring KeyRing) Phase() RotationPhase { return ring.phase }

func (ring KeyRing) valid() bool {
	if ring.primary == nil || ring.primary.Version() == 0 {
		return false
	}
	switch ring.phase {
	case RotationStable:
		return ring.previous == nil
	case RotationDualWriteBackfill, RotationReadCutover:
		return ring.previous != nil && ring.previous.Version() != 0 &&
			ring.previous.Version() < ring.primary.Version()
	default:
		return false
	}
}

func (ring KeyRing) writeKeys() []MACKey {
	if ring.phase == RotationDualWriteBackfill {
		return []MACKey{ring.primary, ring.previous}
	}
	return []MACKey{ring.primary}
}

func (ring KeyRing) readKeys() []MACKey {
	if ring.phase == RotationStable {
		return []MACKey{ring.primary}
	}
	return []MACKey{ring.primary, ring.previous}
}

func (KeyRing) String() string   { return "<key-ring:redacted>" }
func (KeyRing) GoString() string { return "<key-ring:redacted>" }
func (KeyRing) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<key-ring:redacted>")
}
func (KeyRing) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// KeyProvider resolves a tenant-bound key ring from trusted configuration,
// secret manager, HSM or KMS. Errors are deliberately sanitized by Service.
type KeyProvider interface {
	BlindIndexKeyRing(context.Context, Scope) (KeyRing, error)
}

// TokenMaterial contains only a deterministic token and non-secret binding
// metadata. It is still redacted and non-serializable because exposing tokens
// creates a membership oracle. Persistence adapters must use the getters.
type TokenMaterial struct {
	deploymentID            [16]byte
	tenantID                [16]byte
	fieldID                 [16]byte
	dataType                DataType
	kind                    TokenKind
	keyVersion              uint32
	canonicalizationVersion uint16
	token                   [sha256.Size]byte
}

func (token TokenMaterial) DeploymentID() string     { return formatUUID(token.deploymentID) }
func (token TokenMaterial) TenantID() string         { return formatUUID(token.tenantID) }
func (token TokenMaterial) FieldID() string          { return formatUUID(token.fieldID) }
func (token TokenMaterial) DataType() DataType       { return token.dataType }
func (token TokenMaterial) Kind() TokenKind          { return token.kind }
func (token TokenMaterial) KeyVersion() uint32       { return token.keyVersion }
func (token TokenMaterial) CanonicalVersion() uint16 { return token.canonicalizationVersion }
func (token TokenMaterial) Token() [sha256.Size]byte { return token.token }
func (TokenMaterial) String() string                 { return "<blind-index-token:redacted>" }
func (TokenMaterial) GoString() string               { return "<blind-index-token:redacted>" }
func (TokenMaterial) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<blind-index-token:redacted>")
}
func (TokenMaterial) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

type WriteMaterial struct{ tokens []TokenMaterial }

func (material WriteMaterial) Tokens() []TokenMaterial {
	return append([]TokenMaterial(nil), material.tokens...)
}
func (WriteMaterial) String() string   { return "<blind-index-write:redacted>" }
func (WriteMaterial) GoString() string { return "<blind-index-write:redacted>" }
func (WriteMaterial) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<blind-index-write:redacted>")
}
func (WriteMaterial) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

type QueryMaterial struct {
	operator Operator
	tokens   []TokenMaterial
}

func (material QueryMaterial) Operator() Operator { return material.operator }
func (material QueryMaterial) Tokens() []TokenMaterial {
	return append([]TokenMaterial(nil), material.tokens...)
}
func (QueryMaterial) String() string   { return "<blind-index-query:redacted>" }
func (QueryMaterial) GoString() string { return "<blind-index-query:redacted>" }
func (QueryMaterial) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<blind-index-query:redacted>")
}
func (QueryMaterial) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// AtomicWriter is the future persistence port. ReplaceFieldTokens must run in
// the same database transaction and revision boundary as the contact
// ciphertext write. Implementing it as an eventually-consistent side effect is
// a contract violation.
type AtomicWriter interface {
	ReplaceFieldTokens(context.Context, Scope, string, FieldDefinition, uint64, WriteMaterial) error
	DeleteFieldTokens(context.Context, Scope, string, FieldDefinition, uint64) error
}

// Estimator is the future token-only query port. Implementations must preserve
// tenant scope, field identity, key version and OR semantics across rotation
// versions without returning tokens to HTTP clients.
type Estimator interface {
	Estimate(context.Context, Scope, FieldDefinition, QueryMaterial) (uint64, error)
}

type Service struct{ keys KeyProvider }

func NewService(keys KeyProvider) (*Service, error) {
	if keys == nil {
		return nil, ErrInvalidKey
	}
	return &Service{keys: keys}, nil
}

// BuildWriteMaterial returns equality and existence tokens for every currently
// writable key version. Absence is represented by deleting field tokens, never
// by tokenizing a magic null/empty value.
func (service *Service) BuildWriteMaterial(
	ctx context.Context,
	scope Scope,
	field FieldDefinition,
	value CanonicalValue,
) (WriteMaterial, error) {
	if ctx == nil {
		return WriteMaterial{}, ErrInvalidContext
	}
	if ctx.Err() != nil {
		return WriteMaterial{}, ctx.Err()
	}
	if service == nil || service.keys == nil {
		return WriteMaterial{}, ErrInvalidKey
	}
	if !scope.valid() {
		return WriteMaterial{}, ErrInvalidScope
	}
	if !field.valid() {
		return WriteMaterial{}, ErrInvalidField
	}
	if err := field.accepts(value); err != nil {
		return WriteMaterial{}, err
	}
	ring, err := service.resolve(ctx, scope)
	if err != nil {
		return WriteMaterial{}, err
	}
	result := WriteMaterial{tokens: make([]TokenMaterial, 0, len(ring.writeKeys())*2)}
	for _, key := range ring.writeKeys() {
		equality, err := buildToken(ctx, scope, field, value.canonical, TokenEquality, key)
		if err != nil {
			return WriteMaterial{}, err
		}
		exists, err := buildToken(ctx, scope, field, nil, TokenExists, key)
		if err != nil {
			return WriteMaterial{}, err
		}
		result.tokens = append(result.tokens, equality, exists)
	}
	sortTokens(result.tokens)
	return result, nil
}

// BuildQueryMaterial compiles only equality, IN and existence. Prefix,
// contains, range and not-equal predicates fail closed even if values happen to
// look canonical.
func (service *Service) BuildQueryMaterial(
	ctx context.Context,
	scope Scope,
	field FieldDefinition,
	operator Operator,
	values []CanonicalValue,
) (QueryMaterial, error) {
	if ctx == nil {
		return QueryMaterial{}, ErrInvalidContext
	}
	if ctx.Err() != nil {
		return QueryMaterial{}, ctx.Err()
	}
	if service == nil || service.keys == nil {
		return QueryMaterial{}, ErrInvalidKey
	}
	if !scope.valid() {
		return QueryMaterial{}, ErrInvalidScope
	}
	if !field.valid() {
		return QueryMaterial{}, ErrInvalidField
	}
	switch operator {
	case OperatorEqual:
		if len(values) != 1 {
			return QueryMaterial{}, ErrInvalidPredicate
		}
	case OperatorIn:
		if len(values) < 1 || len(values) > MaxINValues {
			return QueryMaterial{}, ErrInvalidPredicate
		}
	case OperatorExists:
		if len(values) != 0 {
			return QueryMaterial{}, ErrInvalidPredicate
		}
	default:
		return QueryMaterial{}, ErrUnsupportedPredicate
	}
	seen := make(map[[sha256.Size]byte]struct{}, len(values))
	for _, value := range values {
		if err := field.accepts(value); err != nil {
			return QueryMaterial{}, err
		}
		identity := sha256.Sum256(value.canonical)
		if _, duplicate := seen[identity]; duplicate {
			return QueryMaterial{}, ErrInvalidPredicate
		}
		seen[identity] = struct{}{}
	}
	ring, err := service.resolve(ctx, scope)
	if err != nil {
		return QueryMaterial{}, err
	}
	keys := ring.readKeys()
	capacity := len(keys)
	if operator != OperatorExists {
		capacity *= len(values)
	}
	result := QueryMaterial{operator: operator, tokens: make([]TokenMaterial, 0, capacity)}
	for _, key := range keys {
		if operator == OperatorExists {
			token, err := buildToken(ctx, scope, field, nil, TokenExists, key)
			if err != nil {
				return QueryMaterial{}, err
			}
			result.tokens = append(result.tokens, token)
			continue
		}
		for _, value := range values {
			token, err := buildToken(ctx, scope, field, value.canonical, TokenEquality, key)
			if err != nil {
				return QueryMaterial{}, err
			}
			result.tokens = append(result.tokens, token)
		}
	}
	sortTokens(result.tokens)
	return result, nil
}

func (service *Service) resolve(ctx context.Context, scope Scope) (KeyRing, error) {
	ring, err := service.keys.BlindIndexKeyRing(ctx, scope)
	if err != nil || !ring.valid() {
		if ctx.Err() != nil {
			return KeyRing{}, ctx.Err()
		}
		return KeyRing{}, ErrKeyUnavailable
	}
	return ring, nil
}

func buildToken(
	ctx context.Context,
	scope Scope,
	field FieldDefinition,
	canonical []byte,
	kind TokenKind,
	key MACKey,
) (TokenMaterial, error) {
	if key == nil || (kind != TokenEquality && kind != TokenExists) ||
		(kind == TokenEquality && len(canonical) == 0) || (kind == TokenExists && len(canonical) != 0) {
		return TokenMaterial{}, ErrInvalidKey
	}
	keyVersion := key.Version()
	if keyVersion == 0 {
		return TokenMaterial{}, ErrInvalidKey
	}
	payload := make([]byte, 0, 128+len(field.key)+len(canonical))
	payload = appendFrame(payload, []byte("sms/custom-field-blind-index"))
	payload = appendUint16(payload, CanonicalizationVersion)
	payload = appendUint32(payload, keyVersion)
	payload = append(payload, byte(kind), byte(field.dataType))
	payload = appendFrame(payload, scope.deploymentID[:])
	payload = appendFrame(payload, scope.tenantID[:])
	payload = appendFrame(payload, field.id[:])
	payload = appendFrame(payload, []byte(field.key))
	payload = appendFrame(payload, canonical)
	token, err := key.Sum256(ctx, payload)
	clear(payload)
	if err != nil || token == ([sha256.Size]byte{}) || key.Version() != keyVersion {
		if ctx.Err() != nil {
			return TokenMaterial{}, ctx.Err()
		}
		return TokenMaterial{}, ErrKeyUnavailable
	}
	return TokenMaterial{
		deploymentID: scope.deploymentID, tenantID: scope.tenantID, fieldID: field.id,
		dataType: field.dataType, kind: kind, keyVersion: keyVersion,
		canonicalizationVersion: CanonicalizationVersion, token: token,
	}, nil
}

func appendFrame(target, value []byte) []byte {
	target = appendUint32(target, uint32(len(value)))
	return append(target, value...)
}

func appendUint16(target []byte, value uint16) []byte {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], value)
	return append(target, encoded[:]...)
}

func appendUint32(target []byte, value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return append(target, encoded[:]...)
}

func sortTokens(tokens []TokenMaterial) {
	sort.Slice(tokens, func(left, right int) bool {
		if tokens[left].keyVersion != tokens[right].keyVersion {
			return tokens[left].keyVersion < tokens[right].keyVersion
		}
		if tokens[left].kind != tokens[right].kind {
			return tokens[left].kind < tokens[right].kind
		}
		return bytes.Compare(tokens[left].token[:], tokens[right].token[:]) < 0
	})
}

func canonicalText(raw string) (string, error) {
	if raw == "" || len(raw) > MaxCanonicalTextBytes || !utf8.ValidString(raw) ||
		!norm.NFC.IsNormalString(raw) || strings.Trim(raw, " ") != raw {
		return "", ErrInvalidValue
	}
	for _, character := range raw {
		if character == 0 || unicode.IsControl(character) || unicode.Is(unicode.Cf, character) ||
			unicode.Is(unicode.Co, character) || unicode.Is(unicode.M, character) ||
			(unicode.IsSpace(character) && character != ' ') || isNoncharacter(character) {
			return "", ErrInvalidValue
		}
	}
	return raw, nil
}

func canonicalNumber(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > maxNumberDigits+maxNumberScale+2 || !numberPattern.MatchString(raw) {
		return "", ErrInvalidValue
	}
	unsigned := strings.TrimPrefix(raw, "-")
	parts := strings.SplitN(unsigned, ".", 2)
	integer, fraction := parts[0], ""
	if len(parts) == 2 {
		fraction = parts[1]
	}
	if len(integer)+len(fraction) > maxNumberDigits || len(fraction) > maxNumberScale {
		return "", ErrInvalidValue
	}
	fraction = strings.TrimRight(fraction, "0")
	zero := integer == "0" && fraction == ""
	canonical := integer
	if fraction != "" {
		canonical += "." + fraction
	}
	if strings.HasPrefix(raw, "-") && !zero {
		canonical = "-" + canonical
	}
	return canonical, nil
}

func canonicalDate(raw string) (string, error) {
	if len(raw) != len(time.DateOnly) {
		return "", ErrInvalidValue
	}
	parsed, err := time.Parse(time.DateOnly, raw)
	if err != nil || parsed.Year() < 1 || parsed.Format(time.DateOnly) != raw {
		return "", ErrInvalidValue
	}
	return raw, nil
}

// These validators operate on the closed CanonicalValue representation. They
// deliberately do not rebuild a string: doing so would leave an additional,
// immutable plaintext copy for the garbage collector to retain after Destroy.
func validCanonicalTextBytes(value []byte) bool {
	if len(value) == 0 || len(value) > MaxCanonicalTextBytes || !utf8.Valid(value) ||
		!norm.NFC.IsNormal(value) || value[0] == ' ' || value[len(value)-1] == ' ' {
		return false
	}
	for len(value) > 0 {
		character, size := utf8.DecodeRune(value)
		if character == 0 || unicode.IsControl(character) || unicode.Is(unicode.Cf, character) ||
			unicode.Is(unicode.Co, character) || unicode.Is(unicode.M, character) ||
			(unicode.IsSpace(character) && character != ' ') || isNoncharacter(character) {
			return false
		}
		value = value[size:]
	}
	return true
}

func validCanonicalNumberBytes(value []byte) bool {
	if len(value) == 0 || len(value) > maxNumberDigits+2 {
		return false
	}
	position := 0
	negative := value[0] == '-'
	if negative {
		position++
		if position == len(value) {
			return false
		}
	}
	integerStart := position
	if value[position] == '0' {
		position++
		if position < len(value) && value[position] != '.' {
			return false
		}
	} else {
		if value[position] < '1' || value[position] > '9' {
			return false
		}
		for position < len(value) && value[position] >= '0' && value[position] <= '9' {
			position++
		}
	}
	integerDigits := position - integerStart
	fractionDigits := 0
	if position < len(value) {
		if value[position] != '.' {
			return false
		}
		position++
		fractionStart := position
		for position < len(value) && value[position] >= '0' && value[position] <= '9' {
			position++
		}
		fractionDigits = position - fractionStart
		if fractionDigits == 0 || fractionDigits > maxNumberScale || value[position-1] == '0' {
			return false
		}
	}
	if position != len(value) || integerDigits+fractionDigits > maxNumberDigits {
		return false
	}
	return !negative || integerDigits != 1 || value[integerStart] != '0' || fractionDigits != 0
}

func validCanonicalDateBytes(value []byte) bool {
	if len(value) != len(time.DateOnly) || value[4] != '-' || value[7] != '-' {
		return false
	}
	year, yearOK := fixedDecimal(value[0:4])
	month, monthOK := fixedDecimal(value[5:7])
	day, dayOK := fixedDecimal(value[8:10])
	if !yearOK || !monthOK || !dayOK || year < 1 || month < 1 || month > 12 || day < 1 {
		return false
	}
	parsed := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return parsed.Year() == year && int(parsed.Month()) == month && parsed.Day() == day
}

func fixedDecimal(value []byte) (int, bool) {
	result := 0
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return 0, false
		}
		result = result*10 + int(digit-'0')
	}
	return result, true
}

func supportedDataType(value DataType) bool {
	return value >= TypeText && value <= TypeEnum
}

func isNoncharacter(value rune) bool {
	return value >= 0xFDD0 && value <= 0xFDEF || value&0xFFFE == 0xFFFE
}

func parseUUID(raw string) ([16]byte, bool) {
	var result [16]byte
	if len(raw) != 36 || raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
		return result, false
	}
	index := 0
	var high byte
	haveHigh := false
	for position := 0; position < len(raw); position++ {
		if raw[position] == '-' {
			continue
		}
		nibble, ok := lowerHexNibble(raw[position])
		if !ok {
			return [16]byte{}, false
		}
		if !haveHigh {
			high, haveHigh = nibble, true
			continue
		}
		if index >= len(result) {
			return [16]byte{}, false
		}
		result[index] = high<<4 | nibble
		index++
		haveHigh = false
	}
	return result, index == len(result) && result != ([16]byte{})
}

func lowerHexNibble(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	default:
		return 0, false
	}
}

func formatUUID(value [16]byte) string {
	const digits = "0123456789abcdef"
	var result [36]byte
	read := 0
	for write := 0; write < len(result); write++ {
		switch write {
		case 8, 13, 18, 23:
			result[write] = '-'
		default:
			current := value[read/2]
			if read%2 == 0 {
				result[write] = digits[current>>4]
			} else {
				result[write] = digits[current&0x0f]
			}
			read++
		}
	}
	return string(result[:])
}
