package providergateway

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/provideringest"
)

func TestTelnyxCallbackAuthenticatorVerifiesRawBodyTimestampAndExactHeaders(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	backend := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialTelnyxPublicKey: []byte(base64.StdEncoding.EncodeToString(public)),
	}}
	runtime := RuntimeConfig{
		CallbackTenantID: "a0000000-0000-4000-8000-000000000001",
		ProviderID:       "telnyx", ProviderCredentialRef: "vault://secret/providers/telnyx",
	}
	authenticator, err := newTelnyxCallbackAuthenticator(runtime, backend)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	body := []byte(`{"data":{"id":"a0000000-0000-4000-8000-000000000002"}}`)
	timestamp := strconv.FormatInt(now.Unix(), 10)
	signed := append([]byte(timestamp+"|"), body...)
	signature := ed25519.Sign(private, signed)
	zero(signed)
	headers := http.Header{}
	headers.Set(telnyxTimestampHeader, timestamp)
	headers.Set(telnyxSignatureHeader, base64.StdEncoding.EncodeToString(signature))
	zero(signature)

	principal, err := authenticator.Authenticate(context.Background(), provideringest.CallbackDelivery, headers, body, now)
	if err != nil || principal.TenantID != runtime.CallbackTenantID || principal.ProviderID != runtime.ProviderID {
		t.Fatalf("principal=%+v err=%v", principal, err)
	}

	cases := []struct {
		name    string
		headers http.Header
		body    []byte
		now     time.Time
	}{
		{"tampered body", headers.Clone(), append(append([]byte(nil), body...), ' '), now},
		{"stale", headers.Clone(), body, now.Add(telnyxCallbackDefaultTolerance + time.Second)},
		{"future", headers.Clone(), body, now.Add(-telnyxCallbackDefaultTolerance - time.Second)},
		{"noncanonical timestamp", signedHeaders(private, body, "01800000000"), body, now},
		{"url base64", withHeader(headers, telnyxSignatureHeader, base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))), body, now},
		{"missing signature", withoutHeader(headers, telnyxSignatureHeader), body, now},
		{"duplicate signature", duplicateHeader(headers, telnyxSignatureHeader), body, now},
		{"oversized body", headers.Clone(), make([]byte, telnyxCallbackMaximumBody+1), now},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := authenticator.Authenticate(context.Background(), provideringest.CallbackDelivery, test.headers, test.body, test.now); !errors.Is(err, provideringest.ErrUnauthorized) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestTelnyxCallbackAuthenticatorConcurrentFreshCredentialReads(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(255 - index)
	}
	private := ed25519.NewKeyFromSeed(seed)
	backend := &recordingCredentials{values: map[CredentialField][]byte{
		CredentialTelnyxPublicKey: []byte(base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))),
	}}
	authenticator, err := newTelnyxCallbackAuthenticator(RuntimeConfig{
		CallbackTenantID: "a0000000-0000-4000-8000-000000000001", ProviderID: "telnyx",
		ProviderCredentialRef: "vault://secret/providers/telnyx",
	}, backend)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	body := []byte(`{"data":{}}`)
	headers := signedHeaders(private, body, strconv.FormatInt(now.Unix(), 10))
	var group sync.WaitGroup
	for index := 0; index < 32; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := authenticator.Authenticate(context.Background(), provideringest.CallbackInbound, headers.Clone(), body, now); err != nil {
				t.Errorf("authenticate: %v", err)
			}
		}()
	}
	group.Wait()
}

func signedHeaders(private ed25519.PrivateKey, body []byte, timestamp string) http.Header {
	signed := append([]byte(timestamp+"|"), body...)
	signature := ed25519.Sign(private, signed)
	zero(signed)
	headers := http.Header{}
	headers.Set(telnyxTimestampHeader, timestamp)
	headers.Set(telnyxSignatureHeader, base64.StdEncoding.EncodeToString(signature))
	zero(signature)
	return headers
}

func withHeader(source http.Header, name, value string) http.Header {
	result := source.Clone()
	result.Set(name, value)
	return result
}

func withoutHeader(source http.Header, name string) http.Header {
	result := source.Clone()
	result.Del(name)
	return result
}

func duplicateHeader(source http.Header, name string) http.Header {
	result := source.Clone()
	result.Add(name, result.Get(name))
	return result
}
