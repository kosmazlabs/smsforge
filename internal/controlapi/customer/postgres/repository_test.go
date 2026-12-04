package postgres

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/controlapi/customer"
)

const (
	cursorTenant = "20000000-0000-4000-8000-000000000001"
	cursorOther  = "20000000-0000-4000-8000-000000000002"
	cursorID     = "30000000-0000-4000-8000-000000000001"
)

func TestCursorBindsTenantResourceAndSignature(t *testing.T) {
	t.Parallel()
	codec := cursorCodec{key: []byte("0123456789abcdef0123456789abcdef")}
	at := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	encoded := codec.encode("inbound", cursorTenant, at, cursorID)
	tampered := encoded[:len(encoded)-1] + "0"
	if encoded[len(encoded)-1] == '0' {
		tampered = encoded[:len(encoded)-1] + "1"
	}
	limit, value, err := codec.parse("inbound", cursorTenant, customer.PageRequest{Limit: 25, Cursor: encoded})
	if err != nil || limit != 25 || value == nil || value.ID != cursorID || !value.At.Equal(at) {
		t.Fatalf("parse limit=%d value=%+v err=%v", limit, value, err)
	}
	for name, input := range map[string][3]string{
		"resource": {"team", cursorTenant, encoded},
		"tenant":   {"inbound", cursorOther, encoded},
		"tamper":   {"inbound", cursorTenant, tampered},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := codec.parse(input[0], input[1], customer.PageRequest{Cursor: input[2]}); !errors.Is(err, customer.ErrInvalidCursor) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestPIIFreeProjectionAllowlist(t *testing.T) {
	t.Parallel()
	valid := json.RawMessage(`{"id":"30000000-0000-4000-8000-000000000001",` +
		`"provider_id":"mock","short_code":"4040","action":"ret",` +
		`"received_at":"2026-08-24T12:00:00Z","created_at":"2026-08-24T12:00:00Z"}`)
	if !validProjection("inbound", valid) {
		t.Fatal("safe inbound projection rejected")
	}
	for _, key := range []string{"encrypted_body_ref", "source_token", "body", "source"} {
		unsafe := append([]byte(nil), valid[:len(valid)-1]...)
		unsafe = append(unsafe, []byte(`,"`+key+`":"do-not-expose"}`)...)
		if validProjection("inbound", unsafe) {
			t.Fatalf("unsafe key %q accepted: %s", key, unsafe)
		}
	}
	if strings.Contains(string(valid), "do-not-expose") {
		t.Fatal("test fixture corrupted")
	}
}

func TestIntegrationProjectionRejectsCredentialReferences(t *testing.T) {
	t.Parallel()
	valid := json.RawMessage(`{"items":[{"kind":"webhook","name":"Teslimat",` +
		`"status":"verified","scope":["message.delivered"],` +
		`"last_verified_at":"2026-08-24T12:00:00Z","updated_at":"2026-08-24T12:00:00Z"}]}`)
	if !validProjection("integrations", valid) {
		t.Fatal("safe integration projection rejected")
	}
	unsafe := json.RawMessage(`{"items":[{"kind":"iys","name":"İYS","status":"active",` +
		`"scope":[],"secret_ref":"vault://tenant/iys"}]}`)
	if validProjection("integrations", unsafe) {
		t.Fatal("provider secret reference accepted")
	}
}
