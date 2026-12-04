package reporting

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var clickHouseHTTPTestTime = time.Date(2026, 8, 24, 12, 0, 0, 123456789, time.UTC)

type clickHouseHTTPFixture struct {
	t           *testing.T
	mu          sync.Mutex
	receipt     *clickHouseReceiptRow
	insertCalls int
	queryRows   []clickHouseQueryRow
	password    string
}

func (fixture *clickHouseHTTPFixture) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	fixture.t.Helper()
	username, password, ok := request.BasicAuth()
	if !ok || username != "sms" || password != fixture.password {
		http.Error(writer, "unauthorized", http.StatusUnauthorized)
		return
	}
	if strings.Contains(request.RequestURI, fixture.password) {
		fixture.t.Error("ClickHouse password entered request URI")
	}
	statement := request.URL.Query().Get("query")
	switch statement {
	case clickHouseReadinessSQL:
		_, _ = io.WriteString(writer, "1\n")
	case clickHouseReceiptSQL:
		fixture.mu.Lock()
		receipt := fixture.receipt
		fixture.mu.Unlock()
		if receipt != nil {
			_ = json.NewEncoder(writer).Encode(receipt)
		}
	case clickHouseInsertSQL:
		body, err := io.ReadAll(io.LimitReader(request.Body, defaultClickHouseMaxRequestBytes+1))
		if err != nil || strings.Contains(string(body), fixture.password) {
			http.Error(writer, "invalid body", http.StatusBadRequest)
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		var rows []clickHouseWireRow
		for {
			var row clickHouseWireRow
			if err := decoder.Decode(&row); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				http.Error(writer, "invalid rows", http.StatusBadRequest)
				return
			}
			rows = append(rows, row)
		}
		if len(rows) == 0 || rows[0].RowKind != "receipt" || int(rows[0].RowCount) != len(rows)-1 {
			http.Error(writer, "invalid receipt marker", http.StatusBadRequest)
			return
		}
		fixture.mu.Lock()
		fixture.insertCalls++
		fixture.receipt = &clickHouseReceiptRow{
			BatchHash: rows[0].BatchHash, RowCount: uint64(rows[0].RowCount),
			InsertedAtNS: clickHouseHTTPTestTime.UnixNano(),
		}
		fixture.mu.Unlock()
	case clickHouseRowsSQL:
		fixture.mu.Lock()
		rows := append([]clickHouseQueryRow(nil), fixture.queryRows...)
		fixture.mu.Unlock()
		for _, row := range rows {
			_ = json.NewEncoder(writer).Encode(row)
		}
	default:
		http.Error(writer, "unknown fixed query", http.StatusBadRequest)
	}
}

func TestHTTPClickHouseInsertReplayConflictQueryAndReadiness(t *testing.T) {
	fixture := &clickHouseHTTPFixture{t: t, password: "fixture-clickhouse-password"}
	server := httptest.NewServer(fixture)
	defer server.Close()
	client, err := NewHTTPClickHouse(HTTPClickHouseConfig{
		DSN:                strings.Replace(server.URL, "http://", "http://sms:"+fixture.password+"@", 1) + "/sms",
		AllowPlaintextHTTP: true, HTTPClient: server.Client(),
		Clock: func() time.Time { return clickHouseHTTPTestTime },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping() error = %v", err)
	}

	rowTime := clickHouseHTTPTestTime.Add(-time.Minute)
	batch, err := NewInsertBatch("tenant-a", "delivery_facts", 1, "insert-1", []ProjectionRow{{
		TenantID: "tenant-a", Key: "row-1", OccurredAt: rowTime,
		Values: map[string]string{"status": "delivered"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.Insert(context.Background(), batch)
	if err != nil || first.Replayed || first.BatchHash != batch.Hash || first.RowCount != 1 ||
		!first.InsertedAt.Equal(clickHouseHTTPTestTime) {
		t.Fatalf("first receipt = %#v, err=%v", first, err)
	}
	replayed, err := client.Insert(context.Background(), batch)
	if err != nil || !replayed.Replayed || replayed.BatchHash != batch.Hash {
		t.Fatalf("replayed receipt = %#v, err=%v", replayed, err)
	}
	changed, err := NewInsertBatch("tenant-a", "delivery_facts", 1, "insert-1", []ProjectionRow{{
		TenantID: "tenant-a", Key: "row-1", OccurredAt: rowTime,
		Values: map[string]string{"status": "failed"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Insert(context.Background(), changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed insert error = %v", err)
	}
	fixture.mu.Lock()
	insertCalls := fixture.insertCalls
	fixture.queryRows = []clickHouseQueryRow{{
		RowKey: "row-1", OccurredAtNS: rowTime.UnixNano(),
		ValuesJSON: `{"status":"delivered"}`,
	}}
	fixture.mu.Unlock()
	if insertCalls != 1 {
		t.Fatalf("physical insert calls = %d, want 1", insertCalls)
	}
	rows, err := client.Query(context.Background(), Query{
		TenantID: "tenant-a", Projection: "delivery_facts",
		From: rowTime.Add(-time.Second), Until: rowTime.Add(time.Second), Limit: 10,
	})
	if err != nil || len(rows) != 1 || rows[0].Key != "row-1" ||
		rows[0].Values["status"] != "delivered" || !rows[0].OccurredAt.Equal(rowTime) {
		t.Fatalf("query rows = %#v, err=%v", rows, err)
	}
}

func TestHTTPClickHouseReadinessFailsClosedWhenProjectionTableIsMissing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("query") != clickHouseReadinessSQL {
			http.Error(writer, "unexpected query", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(writer, "0\n")
	}))
	defer server.Close()
	client, err := NewHTTPClickHouse(HTTPClickHouseConfig{
		DSN: server.URL + "/sms", AllowPlaintextHTTP: true, HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Ping(context.Background()); !errors.Is(err, ErrClickHouseUnavailable) {
		t.Fatalf("missing table readiness error = %v", err)
	}
}

func TestHTTPClickHouseDSNPolicyAndErrorsRedactCredentials(t *testing.T) {
	secret := "credential-must-not-leak"
	tests := []struct {
		name      string
		dsn       string
		allowHTTP bool
	}{
		{"native scheme", "clickhouse://sms:" + secret + "@clickhouse:9000/sms", true},
		{"plaintext by default", "http://sms:" + secret + "@clickhouse:8123/sms", false},
		{"production loopback", "https://sms:" + secret + "@127.0.0.1:8443/sms", false},
		{"production multicast", "https://sms:" + secret + "@224.0.0.1:8443/sms", false},
		{"invalid DNS label", "https://sms:" + secret + "@bad_name:8443/sms", false},
		{"query settings", "https://sms:" + secret + "@clickhouse:8443/sms?debug=1", false},
		{"nested database path", "https://sms:" + secret + "@clickhouse:8443/sms/other", false},
		{"missing host", "https://sms:" + secret + "@/sms", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewHTTPClickHouse(HTTPClickHouseConfig{
				DSN: test.dsn, AllowPlaintextHTTP: test.allowHTTP,
			})
			if !errors.Is(err, ErrClickHouseConfig) {
				t.Fatalf("error = %v, want config rejection", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked credential: %v", err)
			}
		})
	}
	secure, err := NewHTTPClickHouse(HTTPClickHouseConfig{
		DSN: "https://sms:" + secret + "@clickhouse.data.svc.cluster.local:8443/sms",
	})
	if err != nil {
		t.Fatalf("valid HTTPS DSN rejected: %v", err)
	}
	defer secure.Close()
	if secure.endpoint.User != nil || secure.endpoint.RawQuery != "" || secure.database != "sms" {
		t.Fatalf("secret-bearing DSN was not split safely: %#v", secure.endpoint)
	}
	if _, err := NewHTTPClickHouse(HTTPClickHouseConfig{
		DSN:        "https://clickhouse.data.svc.cluster.local:8443/sms",
		HTTPClient: &http.Client{},
	}); !errors.Is(err, ErrClickHouseConfig) {
		t.Fatalf("custom production client error = %v", err)
	}
}

func TestHTTPClickHouseRequestResponseAndTimeoutBounds(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		var insertCalls int
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Query().Get("query") {
			case clickHouseReceiptSQL:
				return
			case clickHouseInsertSQL:
				insertCalls++
			}
		}))
		defer server.Close()
		client, err := NewHTTPClickHouse(HTTPClickHouseConfig{
			DSN: server.URL + "/sms", AllowPlaintextHTTP: true, HTTPClient: server.Client(),
			MaxRequestBytes: 1024, Clock: func() time.Time { return clickHouseHTTPTestTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		batch, err := NewInsertBatch("tenant-a", "cost_facts", 1, "large-insert", []ProjectionRow{
			{TenantID: "tenant-a", Key: "one", OccurredAt: clickHouseHTTPTestTime, Values: map[string]string{"value": strings.Repeat("a", 900)}},
			{TenantID: "tenant-a", Key: "two", OccurredAt: clickHouseHTTPTestTime, Values: map[string]string{"value": strings.Repeat("b", 900)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Insert(context.Background(), batch); !errors.Is(err, ErrClickHouseLimit) {
			t.Fatalf("oversized request error = %v", err)
		}
		if insertCalls != 0 {
			t.Fatalf("oversized body reached insert endpoint %d times", insertCalls)
		}
	})
	t.Run("response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(writer, strings.Repeat("x", 1025))
		}))
		defer server.Close()
		client, err := NewHTTPClickHouse(HTTPClickHouseConfig{
			DSN: server.URL + "/sms", AllowPlaintextHTTP: true,
			HTTPClient: server.Client(), MaxResponseBytes: 1024,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Ping(context.Background()); !errors.Is(err, ErrClickHouseUnavailable) {
			t.Fatalf("oversized readiness error = %v", err)
		}
		_, err = client.execute(context.Background(), clickHouseReadinessSQL, nil, nil)
		if !errors.Is(err, ErrClickHouseLimit) {
			t.Fatalf("raw oversized response error = %v", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			<-request.Context().Done()
		}))
		defer server.Close()
		client, err := NewHTTPClickHouse(HTTPClickHouseConfig{
			DSN: server.URL + "/sms", AllowPlaintextHTTP: true,
			HTTPClient: server.Client(), Timeout: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if err := client.Ping(context.Background()); !errors.Is(err, ErrClickHouseUnavailable) {
			t.Fatalf("timeout error = %v", err)
		}
		if elapsed := time.Since(started); elapsed > time.Second {
			t.Fatalf("timeout was not bounded: %s", elapsed)
		}
	})
}

func TestProjectionAggregateLimitRejectsBeforeCanonicalAllocation(t *testing.T) {
	rows := make([]ProjectionRow, 9000)
	value := strings.Repeat("x", 1000)
	for index := range rows {
		rows[index] = ProjectionRow{
			TenantID: "tenant-a", Key: "bounded-row-" + strconv.Itoa(index),
			OccurredAt: clickHouseHTTPTestTime, Values: map[string]string{"value": value},
		}
	}
	if _, err := NewInsertBatch("tenant-a", "cost_facts", 1, "bounded", rows); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("aggregate limit error = %v", err)
	}
}
