package loadacceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestRetryReusesExactIdempotencyKeyAndBodyAndCountsResponseSegments(t *testing.T) {
	const token = "test-token-that-must-never-appear-in-evidence-0123456789"
	var lock sync.Mutex
	var bodies [][]byte
	var keys, requestIDs []string
	attempt := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		lock.Lock()
		bodies = append(bodies, body)
		keys = append(keys, request.Header.Get("Idempotency-Key"))
		requestIDs = append(requestIDs, request.Header.Get("X-Request-Id"))
		attempt++
		current := attempt
		lock.Unlock()
		if request.Header.Get("Authorization") != "Bearer "+token || request.Header.Get("X-Tenant-Id") != DefaultTenantID {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		if current == 1 {
			writer.Header().Set("Retry-After", "0")
			writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writer.Header().Set("Content-Type", "application/json; charset=utf-8")
		writer.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(writer, acceptedResponseJSON(2, 2, "gsm7"))
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL + "/v1/messages")
	driver := &Driver{config: Config{
		Endpoint: Endpoint{URL: parsed}, Credential: []byte(token), TenantID: DefaultTenantID,
		Client: server.Client(),
	}}
	body := []byte(`{"body":"AAAAAAAA","recipients":[{"msisdn":"+905555551111"},{"msisdn":"+905555551112"}]}`)
	job := requestJob{
		body: body, idempotencyKey: strings.Repeat("k", 24), requestID: "a0000000-0000-4000-8000-000000000001",
		variant: payloadVariant{Name: "gsm7_multipart", ExpectedEncoding: "gsm7", ExpectedSegments: 2}, recipientCount: 2,
	}
	result := driver.execute(context.Background(), job)
	if result.failed || result.contractError || result.retries != 1 || result.http503 != 1 ||
		result.acceptedRecipients != 2 || result.acceptedSegments != 4 || result.latency <= 0 {
		t.Fatalf("result=%#v", result)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) || keys[0] != keys[1] || requestIDs[0] != requestIDs[1] {
		t.Fatalf("retry drift: body_equal=%t keys=%v request_ids=%v", bytes.Equal(bodies[0], bodies[1]), keys, requestIDs)
	}

	evidence := Evidence{
		SchemaVersion: 1, EvidenceState: "DIAGNOSTIC_ONLY", OverallResult: "DIAGNOSTIC_COMPLETED",
		AcceptancePass: false, RunID: "a0000000-0000-4000-8000-000000000002",
		Profile: "preflight", ProfileSHA256: strings.Repeat("a", 64),
	}
	encoded, err := evidence.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{token, "+905555551111", "AAAAAAAA", string(body)} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatalf("evidence leaked forbidden runtime material")
		}
	}
}

func TestResponseSegmentDriftIsAContractFailure(t *testing.T) {
	response := &http.Response{
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   io.NopCloser(strings.NewReader(acceptedResponseJSON(1, 1, "gsm7"))),
	}
	job := requestJob{variant: payloadVariant{ExpectedEncoding: "gsm7", ExpectedSegments: 2}, recipientCount: 1}
	if _, _, _, err := decodeAcceptance(response, job); err == nil {
		t.Fatal("driver trusted offered segments instead of rejecting response drift")
	}
}

func TestLatencyHistogramHasFixedMemoryAndExpectedQuantiles(t *testing.T) {
	var histogram latencyHistogram
	for _, value := range []time.Duration{time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Second} {
		histogram.Observe(value)
	}
	evidence := histogram.evidence()
	if unsafe.Sizeof(histogram) > 2048 || evidence.Samples != 4 ||
		evidence.P50MillisecondsUpperBound < 10 || evidence.P95MillisecondsUpperBound < 1000 {
		t.Fatalf("histogram_size=%d evidence=%#v", unsafe.Sizeof(histogram), evidence)
	}
}

func acceptedResponseJSON(recipients int, segments uint32, encoding string) string {
	items := make([]responseItem, recipients)
	for index := range items {
		messageID := fmt.Sprintf("a1000000-0000-4000-8000-%012d", index+1)
		currentEncoding, currentSegments := encoding, segments
		items[index] = responseItem{
			Index: index, Status: "accepted", MessageID: &messageID, Encoding: &currentEncoding,
			Segments: &currentSegments, EstimatedCost: &responseMoney{Amount: "2", Currency: "TRY"},
		}
	}
	payload := acceptanceResponse{
		BatchID: "a0000000-0000-4000-8000-000000000010", AcceptedCount: recipients,
		RejectedCount: 0, EstimatedTotal: responseMoney{Amount: fmt.Sprint(recipients * int(segments)), Currency: "TRY"},
		Items: items,
	}
	encoded, _ := json.Marshal(payload)
	return string(encoded)
}
