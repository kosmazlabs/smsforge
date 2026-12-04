package httpapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/kosmazlabs/smsforge/internal/otp"
)

const (
	otpTemplateID  = "70000000-0000-4000-8000-000000000001"
	otpHeaderID    = "80000000-0000-4000-8000-000000000001"
	otpChallengeID = "90000000-0000-4000-8000-000000000001"
)

type otpRecorder struct {
	mu          sync.Mutex
	sendInput   otp.SendInput
	verifyInput otp.VerifyInput
	sendResult  otp.SendResult
	verify      otp.Verification
	sendErr     error
	verifyErr   error
	sendCalls   int
	verifyCalls int
	codeValid   bool
}

func (recorder *otpRecorder) Send(_ context.Context, input otp.SendInput) (otp.SendResult, error) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.sendInput = input
	recorder.sendCalls++
	return recorder.sendResult, recorder.sendErr
}

func (recorder *otpRecorder) Verify(_ context.Context, input otp.VerifyInput) (otp.Verification, error) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.verifyInput = input
	recorder.verifyCalls++
	if input.Code != nil {
		recorder.codeValid = input.Code.ValidNumericLength(6)
		input.Code.Destroy()
	}
	return recorder.verify, recorder.verifyErr
}

func newOTPServer(t testing.TB, service OTPService) *Server {
	t.Helper()
	authenticator, err := authhttp.NewAuthenticator(authhttp.AuthenticatorConfig{
		AuthSessions: authhttp.AuthSessionReaderFunc(liveAuthSessionFixture),
		Verifier:     verifier{}, Sessions: sessions{}, APIKeys: apiKeys{},
		MembershipResolver: resolver{}, RemoteIP: staticRemoteIP{},
	})
	if err != nil {
		t.Fatal(err)
	}
	authHandler, err := authhttp.NewHandler(authhttp.HandlerConfig{
		Authenticator: authenticator, Sessions: sessions{}, Memberships: memberships{},
		AllowedOrigins: []string{"https://panel.example.test"}, Production: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{
		DeploymentID: testDeployment, Auth: authHandler,
		Submitter: &submitRecorder{}, Previewer: &previewRecorder{}, Queries: &queryRecorder{},
		StepUp: stepUp{}, OTP: service, RemoteIP: authhttp.DirectRemoteIPResolver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func otpBearerRequest(method, target, body string) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer valid-user-token")
	request.Header.Set("X-Tenant-ID", testTenantA)
	request.Header.Set("Content-Type", "application/json")
	return request
}

func TestOTPSendUsesAuthenticatedScopeAndDirectPeer(t *testing.T) {
	t.Parallel()
	recorder := &otpRecorder{sendResult: otp.SendResult{
		ChallengeID: otpChallengeID, Status: "accepted", ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
	}}
	server := newOTPServer(t, recorder)
	request := otpBearerRequest(http.MethodPost, "/v1/otp/send",
		`{"template_id":"`+otpTemplateID+`","header_id":"`+otpHeaderID+`","recipient":"+905551112233","purpose":"login","device_id":"browser-device-001"}`)
	request.Header.Set("Idempotency-Key", "otp-request-key-0001")
	request.Header.Set("X-Forwarded-For", "203.0.113.77")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("send status=%d body=%s", response.Code, response.Body.String())
	}
	if bytes.Contains(response.Body.Bytes(), []byte("+905551112233")) || bytes.Contains(response.Body.Bytes(), []byte("code")) {
		t.Fatalf("sensitive request data escaped into response: %s", response.Body.String())
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if recorder.sendCalls != 1 || recorder.sendInput.Identity.TenantID != testTenantA ||
		recorder.sendInput.Identity.PrincipalID != testSubject ||
		recorder.sendInput.RemoteIP != netip.MustParseAddr("192.0.2.1") ||
		recorder.sendInput.IdempotencyKey != "otp-request-key-0001" {
		t.Fatalf("unsafe OTP send input: %#v calls=%d", recorder.sendInput, recorder.sendCalls)
	}
}

func TestOTPSendRateLimitAndUnavailableFailClosed(t *testing.T) {
	t.Parallel()
	rate := &otpRecorder{sendErr: otp.ErrRateLimited, sendResult: otp.SendResult{RetryAt: time.Now().Add(time.Minute)}}
	server := newOTPServer(t, rate)
	request := otpBearerRequest(http.MethodPost, "/v1/otp/send",
		`{"template_id":"`+otpTemplateID+`","header_id":"`+otpHeaderID+`","recipient":"+905551112233","purpose":"login","device_id":"browser-device-001"}`)
	request.Header.Set("Idempotency-Key", "otp-request-key-0002")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	seconds, err := strconv.Atoi(response.Header().Get("Retry-After"))
	if response.Code != http.StatusTooManyRequests || err != nil || seconds < 1 ||
		!strings.Contains(response.Body.String(), `"code":"rate_limited"`) {
		t.Fatalf("rate limit contract missing: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}

	unavailable := newOTPServer(t, nil)
	request = otpBearerRequest(http.MethodPost, "/v1/otp/send",
		`{"template_id":"`+otpTemplateID+`","header_id":"`+otpHeaderID+`","recipient":"+905551112233","purpose":"login","device_id":"browser-device-001"}`)
	request.Header.Set("Idempotency-Key", "otp-request-key-0003")
	response = httptest.NewRecorder()
	unavailable.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing adapter did not fail closed: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOTPVerifyKeepsCodeOutOfResponseAndRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	recorder := &otpRecorder{verifyErr: otp.ErrVerificationFailed}
	server := newOTPServer(t, recorder)
	request := otpBearerRequest(http.MethodPost, "/v1/otp/verify",
		`{"challenge_id":"`+otpChallengeID+`","purpose":"login","code":"123456","device_id":"browser-device-001"}`)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || bytes.Contains(response.Body.Bytes(), []byte("123456")) ||
		!strings.Contains(response.Body.String(), `"code":"verification_failed"`) {
		t.Fatalf("unsafe verification response: status=%d body=%s", response.Code, response.Body.String())
	}
	recorder.mu.Lock()
	if recorder.verifyCalls != 1 || !recorder.codeValid || recorder.verifyInput.Identity.TenantID != testTenantA {
		t.Fatalf("verification input mismatch: calls=%d valid=%v", recorder.verifyCalls, recorder.codeValid)
	}
	recorder.mu.Unlock()

	request = otpBearerRequest(http.MethodPost, "/v1/otp/verify",
		`{"challenge_id":"`+otpChallengeID+`","purpose":"login","code":"123456","device_id":"browser-device-001","debug_code":true}`)
	response = httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown OTP field accepted: status=%d body=%s", response.Code, response.Body.String())
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if recorder.verifyCalls != 1 {
		t.Fatalf("invalid request reached OTP service: calls=%d", recorder.verifyCalls)
	}
}

func TestOTPRejectsAPIKeysEvenWithOTPTextScope(t *testing.T) {
	t.Parallel()
	recorder := &otpRecorder{sendErr: errors.New("must not be called")}
	server := newOTPServer(t, recorder)
	request := httptest.NewRequest(http.MethodPost, "/v1/otp/send", strings.NewReader(`{}`))
	request.Header.Set("X-API-Key", "secret-test-api-key")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "otp-request-key-0004")
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("API key reached OTP workflow: status=%d body=%s", response.Code, response.Body.String())
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if recorder.sendCalls != 0 {
		t.Fatalf("API key OTP request reached service: calls=%d", recorder.sendCalls)
	}
}
