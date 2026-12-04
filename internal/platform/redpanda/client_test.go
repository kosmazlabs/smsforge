package redpanda

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

type fakeFranzClient struct {
	mu         sync.Mutex
	record     *kgo.Record
	produceErr error
	pingErr    error
	block      bool
	closes     atomic.Int32
}

func (client *fakeFranzClient) ProduceSync(ctx context.Context, records ...*kgo.Record) kgo.ProduceResults {
	client.mu.Lock()
	if len(records) == 1 {
		client.record = &kgo.Record{Topic: records[0].Topic,
			Key: append([]byte(nil), records[0].Key...), Value: append([]byte(nil), records[0].Value...)}
	}
	err := client.produceErr
	block := client.block
	client.mu.Unlock()
	if block {
		<-ctx.Done()
		err = ctx.Err()
	}
	return kgo.ProduceResults{{Record: records[0], Err: err}}
}

func (client *fakeFranzClient) Ping(context.Context) error { return client.pingErr }
func (client *fakeFranzClient) Close()                     { client.closes.Add(1) }

type memorySecrets map[SecretRef][]byte

func (secrets memorySecrets) Read(ctx context.Context, reference SecretRef) (Secret, error) {
	if err := ctx.Err(); err != nil {
		return Secret{}, err
	}
	value, ok := secrets[reference]
	if !ok {
		return Secret{}, ErrSecret
	}
	return Secret{value: append([]byte(nil), value...)}, nil
}

func TestNewSecureClientRequiresSecretProviderAndBuildsOneMechanism(t *testing.T) {
	t.Parallel()
	loaded, err := LoadRuntimeConfig("production-primary", []string{"redpanda.data.svc.cluster.local:9093"}, true,
		env(map[string]string{"REDPANDA_SASL_MECHANISM": SASLSCRAMSHA256}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newClient(context.Background(), loaded.Client, nil,
		func(...kgo.Opt) (franzClient, error) { return &fakeFranzClient{}, nil }); !errors.Is(err, ErrSecret) {
		t.Fatalf("missing secrets error = %v", err)
	}
	fake := &fakeFranzClient{}
	client, err := newClient(context.Background(), loaded.Client, memorySecrets{
		TLSCARef:        testCAPEM(t),
		SASLUsernameRef: []byte("svc-routing-redpanda"),
		SASLPasswordRef: []byte("non-default-test-password"),
	}, func(options ...kgo.Opt) (franzClient, error) {
		if len(options) < 10 {
			t.Fatalf("incomplete franz option set: %d", len(options))
		}
		return fake, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRealFranzProducerOptionsPassCurrentValidation(t *testing.T) {
	t.Parallel()
	loaded, err := LoadRuntimeConfig(EnvironmentLocal, []string{"redpanda:9092"}, false,
		env(map[string]string{"REDPANDA_PLAINTEXT_FIXTURE": "true"}))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(context.Background(), loaded.Client, nil)
	if err != nil {
		t.Fatalf("real franz producer options rejected: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	franz, ok := client.inner.(*kgo.Client)
	if !ok {
		t.Fatalf("producer inner type = %T", client.inner)
	}
	wantCompression := []kgo.CompressionCodec{kgo.NoCompression()}
	if got := franz.OptValue(kgo.ProducerBatchCompression); !reflect.DeepEqual(got, wantCompression) {
		t.Fatalf("producer compression = %#v, want exact NoCompression", got)
	}
}

func TestClientWritesSynchronouslyCopiesInputAndClosesOnce(t *testing.T) {
	t.Parallel()
	fake := &fakeFranzClient{}
	client := &Client{inner: fake, allowedTopics: map[string]struct{}{"messages.accepted.v1": {}},
		publishTimeout: time.Second, pingTimeout: time.Second}
	payload := []byte(`{"event_id":"a"}`)
	if err := client.Write(context.Background(), "messages.accepted.v1", "tenant:aggregate", payload); err != nil {
		t.Fatal(err)
	}
	payload[2] = 'X'
	fake.mu.Lock()
	stored := string(fake.record.Value)
	fake.mu.Unlock()
	if stored != `{"event_id":"a"}` {
		t.Fatalf("stored payload = %q", stored)
	}
	_ = client.Close()
	_ = client.Close()
	if fake.closes.Load() != 1 {
		t.Fatalf("franz closes = %d", fake.closes.Load())
	}
	if err := client.Write(context.Background(), "messages.accepted.v1", "tenant:aggregate", []byte(`{}`)); !errors.Is(err, ErrClosed) {
		t.Fatalf("write after close = %v", err)
	}
}

func TestClientPublishTimeoutAndSafeErrorMapping(t *testing.T) {
	t.Parallel()
	client := &Client{inner: &fakeFranzClient{block: true},
		allowedTopics:  map[string]struct{}{"messages.accepted.v1": {}},
		publishTimeout: 10 * time.Millisecond, pingTimeout: time.Second}
	if err := client.Write(context.Background(), "messages.accepted.v1", "tenant:aggregate", []byte(`{}`)); !errors.Is(err, ErrTimeout) {
		t.Fatalf("publish timeout = %v", err)
	}
	for _, test := range []struct {
		upstream error
		want     error
	}{
		{kerr.TopicAuthorizationFailed, ErrUnauthorized},
		{kerr.SaslAuthenticationFailed, ErrUnauthorized},
		{kerr.MessageTooLarge, ErrMessageTooBig},
		{&net.DNSError{IsTimeout: true}, ErrTimeout},
		{errors.New("broker contained sensitive diagnostic"), ErrUnavailable},
	} {
		if got := mapError(test.upstream, context.Background()); !errors.Is(got, test.want) {
			t.Errorf("mapError(%T) = %v, want %v", test.upstream, got, test.want)
		}
	}
}

func TestGuardedDialerRejectsMetadataAddressOutsideExactAllowlist(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	guard := newGuardedDialer([]string{"redpanda-0.data.svc:9093"},
		func(context.Context, string, string) (net.Conn, error) {
			calls.Add(1)
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		})
	if _, err := guard.DialContext(context.Background(), "tcp", "redpanda-1.data.svc:9093"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("metadata escape error = %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("denied address reached network dialer")
	}
	connection, err := guard.DialContext(context.Background(), "tcp", "REDPANDA-0.DATA.SVC:9093")
	if err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if calls.Load() != 1 {
		t.Fatalf("allowed address dials = %d", calls.Load())
	}
}

func TestClientEnforcesCombinedOneMiBRecordLimit(t *testing.T) {
	t.Parallel()
	client := &Client{inner: &fakeFranzClient{},
		allowedTopics:  map[string]struct{}{"messages.accepted.v1": {}},
		publishTimeout: time.Second, pingTimeout: time.Second}
	payload := make([]byte, MaxMessageBytes)
	if err := client.Write(context.Background(), "messages.accepted.v1", "tenant:aggregate", payload); !errors.Is(err, ErrMessageTooBig) {
		t.Fatalf("oversized combined record = %v", err)
	}
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "redpanda-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded})
}
