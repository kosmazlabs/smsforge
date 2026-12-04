package runtime

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/kosmazlabs/smsforge/internal/contacts"
	contactspostgres "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	phase2 "github.com/kosmazlabs/smsforge/internal/controlapi/phase2"
)

var ErrPIIProtectionUnavailable = errors.New("control api runtime: PII key service unavailable")

type localProtector struct {
	master [sha256.Size]byte
	random io.Reader
}

func newLocalProtector(secret string, production bool) (*localProtector, error) {
	if production || len(secret) < 16 {
		return nil, ErrPIIProtectionUnavailable
	}
	return &localProtector{
		master: sha256.Sum256([]byte("sms/control/pii/v1\x00" + secret)), random: rand.Reader,
	}, nil
}

func (protector *localProtector) CompanyIdentityToken(
	_ context.Context,
	tenantID string,
	identifier string,
) ([sha256.Size]byte, error) {
	identifier = strings.ToUpper(strings.TrimSpace(identifier))
	if protector == nil || !validUUID(tenantID) || len(identifier) < 3 || len(identifier) > 256 {
		return [sha256.Size]byte{}, ErrPIIProtectionUnavailable
	}
	return protector.token(tenantID, "company", identifier), nil
}

func (protector *localProtector) MSISDNToken(
	_ context.Context,
	tenantID string,
	value string,
) ([sha256.Size]byte, error) {
	normalized, err := contacts.NormalizeTRMSISDN(value)
	if protector == nil || err != nil || !validUUID(tenantID) {
		return [sha256.Size]byte{}, ErrPIIProtectionUnavailable
	}
	return protector.token(tenantID, "msisdn", normalized), nil
}

func (protector *localProtector) PaymentMethodToken(
	_ context.Context,
	tenantID string,
	value string,
) ([sha256.Size]byte, error) {
	value = strings.TrimSpace(value)
	if protector == nil || !validUUID(tenantID) || len(value) < 16 || len(value) > 2048 ||
		strings.ContainsAny(value, "\r\n\x00") {
		return [sha256.Size]byte{}, ErrPIIProtectionUnavailable
	}
	return protector.token(tenantID, "payment_method", value), nil
}

func (protector *localProtector) Token(
	_ context.Context,
	tenantID string,
	normalized string,
) ([sha256.Size]byte, error) {
	if protector == nil || !validUUID(tenantID) || normalized == "" {
		return [sha256.Size]byte{}, ErrPIIProtectionUnavailable
	}
	return protector.token(tenantID, "msisdn", normalized), nil
}

func (protector *localProtector) ProtectContact(
	_ context.Context,
	tenantID string,
	input phase2.PIIInput,
) (contactspostgres.ProtectedContact, error) {
	normalized, err := contacts.NormalizeTRMSISDN(input.MSISDN)
	if protector == nil || err != nil || !validUUID(tenantID) {
		return contactspostgres.ProtectedContact{}, ErrPIIProtectionUnavailable
	}
	attributes, err := json.Marshal(input.Attributes)
	if err != nil {
		return contactspostgres.ProtectedContact{}, ErrPIIProtectionUnavailable
	}
	msisdn, err := protector.encrypt(tenantID, "msisdn", []byte(normalized))
	if err != nil {
		return contactspostgres.ProtectedContact{}, err
	}
	firstName, err := protector.optional(tenantID, "first_name", input.FirstName)
	if err != nil {
		return contactspostgres.ProtectedContact{}, err
	}
	lastName, err := protector.optional(tenantID, "last_name", input.LastName)
	if err != nil {
		return contactspostgres.ProtectedContact{}, err
	}
	protectedAttributes, err := protector.encrypt(tenantID, "attributes", attributes)
	if err != nil {
		return contactspostgres.ProtectedContact{}, err
	}
	return contactspostgres.ProtectedContact{
		MSISDNCiphertext: msisdn, MSISDNToken: protector.token(tenantID, "msisdn", normalized),
		FirstNameCiphertext: firstName, LastNameCiphertext: lastName,
		AttributesCiphertext: protectedAttributes,
	}, nil
}

func (protector *localProtector) ProtectTemplate(
	_ context.Context,
	tenantID string,
	body string,
) (json.RawMessage, [sha256.Size]byte, error) {
	if protector == nil || !validUUID(tenantID) || len(body) < 1 || len(body) > 4096 ||
		strings.TrimSpace(body) == "" {
		return nil, [sha256.Size]byte{}, ErrPIIProtectionUnavailable
	}
	ciphertext, err := protector.encrypt(tenantID, "template_body", []byte(body))
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return ciphertext, sha256.Sum256([]byte(body)), nil
}

func (protector *localProtector) EncryptImportedContact(
	_ context.Context,
	tenantID string,
	input contacts.ImportedContact,
) (contactspostgres.EncryptedFields, error) {
	if protector == nil || !validUUID(tenantID) || input.TenantID != tenantID ||
		input.NormalizedMSISDN == "" {
		return contactspostgres.EncryptedFields{}, ErrPIIProtectionUnavailable
	}
	custom, err := json.Marshal(input.Custom)
	if err != nil {
		return contactspostgres.EncryptedFields{}, ErrPIIProtectionUnavailable
	}
	msisdn, err := protector.encrypt(tenantID, "msisdn", []byte(input.NormalizedMSISDN))
	if err != nil {
		return contactspostgres.EncryptedFields{}, err
	}
	firstName, err := protector.optional(tenantID, "first_name", input.FirstName)
	if err != nil {
		return contactspostgres.EncryptedFields{}, err
	}
	lastName, err := protector.optional(tenantID, "last_name", input.LastName)
	if err != nil {
		return contactspostgres.EncryptedFields{}, err
	}
	attributes, err := protector.encrypt(tenantID, "attributes", custom)
	if err != nil {
		return contactspostgres.EncryptedFields{}, err
	}
	return contactspostgres.EncryptedFields{
		MSISDNCiphertext: msisdn, FirstNameCiphertext: firstName,
		LastNameCiphertext: lastName, AttributesCiphertext: attributes,
	}, nil
}

func (protector *localProtector) optional(tenantID, field, value string) (json.RawMessage, error) {
	if value == "" {
		return nil, nil
	}
	return protector.encrypt(tenantID, field, []byte(value))
}

func (protector *localProtector) token(tenantID, field, value string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, protector.master[:])
	_, _ = mac.Write([]byte(tenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(field))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func (protector *localProtector) encrypt(tenantID, field string, plaintext []byte) (json.RawMessage, error) {
	key := protector.token(tenantID, "encryption", field)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(protector.random, nonce); err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	aad := []byte(tenantID + "\x00" + field + "\x00v1")
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	encoded, err := json.Marshal(struct {
		Version    int    `json:"v"`
		Algorithm  string `json:"alg"`
		Nonce      string `json:"nonce"`
		Ciphertext string `json:"ciphertext"`
	}{
		Version: 1, Algorithm: "A256GCM",
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(ciphertext),
	})
	if err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	return encoded, nil
}

func (protector *localProtector) decrypt(tenantID, field string, encoded json.RawMessage) ([]byte, error) {
	if protector == nil || !validUUID(tenantID) || field == "" || len(encoded) < 2 || len(encoded) > 64<<10 {
		return nil, ErrPIIProtectionUnavailable
	}
	var envelope struct {
		Version    int    `json:"v"`
		Algorithm  string `json:"alg"`
		Nonce      string `json:"nonce"`
		Ciphertext string `json:"ciphertext"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil || envelope.Version != 1 || envelope.Algorithm != "A256GCM" {
		return nil, ErrPIIProtectionUnavailable
	}
	key := protector.token(tenantID, "encryption", field)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	nonce, nonceErr := base64.RawStdEncoding.DecodeString(envelope.Nonce)
	ciphertext, ciphertextErr := base64.RawStdEncoding.DecodeString(envelope.Ciphertext)
	if nonceErr != nil || ciphertextErr != nil || len(nonce) != aead.NonceSize() || len(ciphertext) < aead.Overhead() {
		return nil, ErrPIIProtectionUnavailable
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(tenantID+"\x00"+field+"\x00v1"))
	if err != nil {
		return nil, ErrPIIProtectionUnavailable
	}
	return plaintext, nil
}

type unavailableProtector struct{}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}

func (unavailableProtector) CompanyIdentityToken(context.Context, string, string) ([32]byte, error) {
	return [32]byte{}, ErrPIIProtectionUnavailable
}
func (unavailableProtector) MSISDNToken(context.Context, string, string) ([32]byte, error) {
	return [32]byte{}, ErrPIIProtectionUnavailable
}
func (unavailableProtector) PaymentMethodToken(context.Context, string, string) ([32]byte, error) {
	return [32]byte{}, ErrPIIProtectionUnavailable
}
func (unavailableProtector) Token(context.Context, string, string) ([32]byte, error) {
	return [32]byte{}, ErrPIIProtectionUnavailable
}
func (unavailableProtector) ProtectContact(context.Context, string, phase2.PIIInput) (contactspostgres.ProtectedContact, error) {
	return contactspostgres.ProtectedContact{}, ErrPIIProtectionUnavailable
}
func (unavailableProtector) ProtectTemplate(context.Context, string, string) (json.RawMessage, [32]byte, error) {
	return nil, [32]byte{}, ErrPIIProtectionUnavailable
}
func (unavailableProtector) EncryptImportedContact(context.Context, string, contacts.ImportedContact) (contactspostgres.EncryptedFields, error) {
	return contactspostgres.EncryptedFields{}, ErrPIIProtectionUnavailable
}
