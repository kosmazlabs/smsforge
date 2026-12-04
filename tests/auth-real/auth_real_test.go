package authreal_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	platformauth "github.com/kosmazlabs/smsforge/internal/auth"
	authpostgres "github.com/kosmazlabs/smsforge/internal/auth/postgres"
	authruntime "github.com/kosmazlabs/smsforge/internal/auth/runtime"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

const deployment = "30000000-0000-4000-8000-000000000001"
const tenantA = "40000000-0000-4000-8000-00000000000a"
const tenantB = "40000000-0000-4000-8000-00000000000b"

type testConfig struct {
	AuthURL    string `json:"auth_url"`
	AdminToken string `json:"admin_token"`
	AdminDSN   string `json:"admin_dsn"`
	ControlDSN string `json:"control_dsn"`
}
type account struct {
	id, email, password, factorID, secret string
	lastTOTP                              int64
}
type response struct {
	status  int
	body    map[string]any
	cookies []*http.Cookie
}
type environment struct {
	t      *testing.T
	cfg    testConfig
	db     *pgx.Conn
	server *httptest.Server
	client *http.Client
}

func TestRealGoTrueAuthAndBFFLifecycle(t *testing.T) {
	if os.Getenv("SMS_REAL_AUTH_TEST") != "1" {
		t.Skip("requires scripts/test-rls.sh with RLS_AUTH_E2E=1; not a fixture-only acceptance")
	}
	info, err := os.Stat("/run/auth-real/config.json")
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private disposable Auth configuration required")
	}
	raw, err := os.ReadFile("/run/auth-real/config.json")
	if err != nil {
		t.Fatal("test configuration unavailable")
	}
	var cfg testConfig
	if json.Unmarshal(raw, &cfg) != nil || cfg.AuthURL != "http://127.0.0.1:9999" {
		t.Fatal("invalid isolated Auth configuration")
	}
	ctx := t.Context()
	db, err := pgx.Connect(ctx, cfg.AdminDSN)
	if err != nil {
		t.Fatal("fixture administrator connection failed")
	}
	defer db.Close(context.Background())
	pool, err := platformpostgres.Open(ctx, platformpostgres.Config{
		ConnectionString: cfg.ControlDSN, DeploymentID: deployment, RequiredRole: "svc_control_api",
		ApplicationName: "sms-auth-real-acceptance", MaxConnections: 4,
	})
	if err != nil {
		t.Fatal("normal runtime refused database role")
	}
	defer pool.Close()
	if err := authpostgres.VerifyRuntimeSurface(ctx, pool, deployment); err != nil {
		t.Fatal("normal Auth runtime readiness failed")
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	runtime, err := authruntime.New(authruntime.Config{Pool: pool, DeploymentID: deployment,
		Issuer: cfg.AuthURL, JWKSURL: cfg.AuthURL + "/.well-known/jwks.json", AllowedOrigins: []string{origin},
		APIKeyMaterial: authruntime.UnavailableKeyMaterial{},
	})
	if err != nil {
		server.Close()
		t.Fatal("normal Auth runtime composition failed")
	}
	server.Config.Handler = runtime.Handler
	server.StartTLS()
	defer server.Close()
	e := environment{t: t, cfg: cfg, db: db, server: server, client: server.Client()}
	e.client.Timeout = 10 * time.Second
	healthClient := &http.Client{Timeout: time.Second}
	ready := false
	for i := 0; i < 100; i++ {
		r, err := healthClient.Get(cfg.AuthURL + "/health")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				ready = true
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("Auth startup cancelled")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !ready {
		t.Fatal("pinned real GoTrue did not become healthy")
	}

	user := e.createAccount("owner")
	e.exec("INSERT INTO iam.profiles(id) VALUES ($1)", user.id)
	e.exec("INSERT INTO iam.memberships(user_id,tenant_id,role_id,status,valid_from) VALUES ($1,$2,'20000000-0000-4000-8000-000000000001','active',statement_timestamp()-interval '1 minute')", user.id, tenantA)
	e.exec("INSERT INTO iam.subject_security_state(user_id,password_change_required) VALUES ($1,true)", user.id)
	token := e.signIn(user)
	setup := e.api("GET", "/v1/auth/setup", token, nil, "", "")
	e.want(setup, 200, "first password setup status")
	if setup.body["password_change_required"] != true || setup.body["mfa_required"] != true {
		t.Fatal("first setup gates missing")
	}
	e.want(e.api("POST", "/v1/auth/session/exchange", token, nil, "", ""), 403, "first password cannot mint BFF")
	oldPassword := user.password
	user.password = "Renewed-" + randomHex(t)
	e.want(e.auth("PUT", "/user", token, map[string]any{"password": user.password}), 200, "real first password change")
	e.want(e.api("GET", "/v1/auth/setup", token, nil, "", ""), 401, "old Auth session invalid after password epoch")
	e.want(e.auth("POST", "/token?grant_type=password", "", map[string]any{"email": user.email, "password": oldPassword}), 400, "old password rejected")
	token = e.signIn(user)
	e.want(e.api("POST", "/v1/auth/session/exchange", token, nil, "", ""), 403, "AAL1 cannot mint BFF")
	token = e.elevate(&user, token)
	cookie, csrf := e.exchange(token)
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 200, "real tenant owner session")
	e.want(e.api("GET", "/v1/me", "", cookie, tenantB, ""), 403, "cross-tenant BFF denied")
	e.want(e.api("GET", "/v1/me", token, nil, tenantB, ""), 403, "cross-tenant bearer denied")
	t.Log("real password grant, first-password epoch, TOTP, ES256/JWKS, durable BFF and tenant isolation: passed")

	e.exec("UPDATE iam.memberships SET status='suspended' WHERE user_id=$1", user.id)
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 403, "membership revocation is immediate")
	e.exec("UPDATE iam.memberships SET status='active' WHERE user_id=$1", user.id)
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 200, "current membership restored")
	rotated := e.api("POST", "/v1/auth/session/refresh", "", cookie, "", "")
	e.want(rotated, 200, "durable BFF rotation")
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 401, "old BFF consumed")
	cookie = e.cookie(rotated)
	csrf = stringField(t, rotated.body, "csrf_token")
	e.want(e.api("POST", "/v1/auth/session/logout", "", cookie, "", csrf), 204, "BFF logout")
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 401, "logged-out BFF denied")
	cookie, _ = e.exchange(token)
	user.password = "Changed-" + randomHex(t)
	e.want(e.auth("PUT", "/user", token, map[string]any{"password": user.password}), 200, "MFA-authenticated password change")
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 401, "password change revokes persisted BFF")
	e.want(e.api("GET", "/v1/memberships", token, nil, "", ""), 401, "password change rejects retained GoTrue session")
	t.Log("membership recheck, atomic BFF rotation/logout and real password-change revocation: passed")

	token = e.elevate(&user, e.signIn(user))
	cookie, _ = e.exchange(token)
	e.want(e.auth("POST", "/logout?scope=global", token, nil), 204, "real GoTrue global signout")
	e.want(e.api("GET", "/v1/me", "", cookie, tenantA, ""), 401, "global signout denies BFF")
	e.want(e.api("GET", "/v1/memberships", token, nil, "", ""), 401, "global signout denies unexpired JWT")
	token = e.elevate(&user, e.signIn(user))
	cookie, _ = e.exchange(token)
	e.want(e.auth("DELETE", "/factors/"+user.factorID, token, nil), 200, "real MFA factor removal")
	for _, denied := range []response{e.api("GET", "/v1/me", "", cookie, tenantA, ""), e.api("GET", "/v1/memberships", token, nil, "", "")} {
		e.want(denied, 403, "GoTrue AAL1 downgrade denies stale BFF/JWT")
		errorBody, ok := denied.body["error"].(map[string]any)
		if !ok || errorBody["code"] != "mfa_required" {
			t.Fatal("MFA removal did not produce exact mfa_required denial")
		}
	}
	setup = e.api("GET", "/v1/auth/setup", token, nil, "", "")
	e.want(setup, 200, "removed MFA can only inspect own setup requirement")
	if setup.body["mfa_required"] != true {
		t.Fatal("stale JWT masked real GoTrue AAL1 downgrade")
	}
	t.Log("real Auth global signout and factor deletion invalidate old JWT/BFF authority: passed")

	admin := e.createAccount("platform")
	e.exec("INSERT INTO iam.profiles(id) VALUES ($1)", admin.id)
	e.exec("INSERT INTO iam.platform_memberships(deployment_id,user_id,role_id,status,valid_from,reason_code) VALUES ($1,$2,'20000000-0000-4000-8000-000000000302','active',statement_timestamp()-interval '1 minute','local_auth_acceptance')", deployment, admin.id)
	adminToken := e.elevate(&admin, e.signIn(admin))
	adminCookie, _ := e.exchange(adminToken)
	memberships := e.api("GET", "/v1/memberships", "", adminCookie, "", "")
	e.want(memberships, 200, "platform-only BFF")
	if list, ok := memberships.body["memberships"].([]any); !ok || len(list) != 0 {
		t.Fatal("platform role manufactured tenant membership")
	}
	e.want(e.api("GET", "/v1/me", "", adminCookie, tenantA, ""), 403, "platform role does not grant tenant data")
	e.want(e.auth("PUT", "/admin/users/"+admin.id, cfg.AdminToken, map[string]any{"ban_duration": "1h"}), 200, "real Auth user ban")
	e.want(e.api("GET", "/v1/memberships", "", adminCookie, "", ""), 401, "Auth ban denies persisted BFF")
	orphan := e.createAccount("no-iam")
	e.want(e.api("GET", "/v1/auth/setup", e.signIn(orphan), nil, "", ""), 401, "Auth-only account has no app access")
	t.Log("platform-only login without implicit tenant authority, Auth ban and Auth-only denial: passed")
	// Verify SQL IAM decisions through the same exported runtime authorizer too.
	_, err = runtime.Authorizer.Authorize(ctx, platformauth.Principal{}, tenantA, "tenant.read")
	if err == nil {
		t.Fatal("invalid principal authorized")
	}
}

func (e environment) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.db.Exec(e.t.Context(), sql, args...); err != nil {
		e.t.Fatalf("disposable IAM fixture SQL failed (%T)", err)
	}
}
func (e environment) createAccount(label string) account {
	e.t.Helper()
	a := account{email: label + "-" + randomHex(e.t) + "@example.invalid", password: "Initial-" + randomHex(e.t)}
	r := e.auth("POST", "/admin/users", e.cfg.AdminToken, map[string]any{"email": a.email, "password": a.password, "email_confirm": true})
	e.want(r, 200, "real GoTrue Admin API create user")
	a.id = stringField(e.t, r.body, "id")
	return a
}
func (e environment) signIn(a account) string {
	e.t.Helper()
	r := e.auth("POST", "/token?grant_type=password", "", map[string]any{"email": a.email, "password": a.password})
	e.want(r, 200, "real password grant")
	return stringField(e.t, r.body, "access_token")
}
func (e environment) elevate(a *account, token string) string {
	e.t.Helper()
	if a.factorID == "" {
		r := e.auth("POST", "/factors", token, map[string]any{"factor_type": "totp", "friendly_name": "Local acceptance"})
		e.want(r, 200, "real TOTP enrollment")
		a.factorID = stringField(e.t, r.body, "id")
		totp, ok := r.body["totp"].(map[string]any)
		if !ok {
			e.t.Fatal("TOTP enrollment response shape invalid")
		}
		a.secret = stringField(e.t, totp, "secret")
	}
	// Never reuse a TOTP time step; real replay protection must remain enabled.
	for time.Now().Unix()/30 <= a.lastTOTP {
		select {
		case <-e.t.Context().Done():
			e.t.Fatal("TOTP step cancelled")
		case <-time.After(200 * time.Millisecond):
		}
	}
	challenge := e.auth("POST", "/factors/"+a.factorID+"/challenge", token, map[string]any{})
	e.want(challenge, 200, "real TOTP challenge")
	step := time.Now().Unix() / 30
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(a.secret)
	if err != nil {
		e.t.Fatal("invalid real TOTP secret")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 15
	code := fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)%1000000)
	r := e.auth("POST", "/factors/"+a.factorID+"/verify", token, map[string]any{"challenge_id": stringField(e.t, challenge.body, "id"), "code": code})
	e.want(r, 200, "real TOTP verification")
	a.lastTOTP = step
	return stringField(e.t, r.body, "access_token")
}
func (e environment) exchange(token string) (*http.Cookie, string) {
	e.t.Helper()
	r := e.api("POST", "/v1/auth/session/exchange", token, nil, "", "")
	e.want(r, 201, "normal runtime BFF exchange")
	return e.cookie(r), stringField(e.t, r.body, "csrf_token")
}
func (e environment) cookie(r response) *http.Cookie {
	e.t.Helper()
	if len(r.cookies) != 1 {
		e.t.Fatal("expected exact BFF cookie")
	}
	c := r.cookies[0]
	if c.Name != "__Host-sms_session" || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteStrictMode {
		e.t.Fatal("unsafe BFF cookie")
	}
	return c
}
func (e environment) auth(method, path, token string, body map[string]any) response {
	e.t.Helper()
	return e.request(&http.Client{Timeout: 10 * time.Second}, method, e.cfg.AuthURL+path, token, nil, "", "", body)
}
func (e environment) api(method, path, token string, cookie *http.Cookie, tenant, csrf string) response {
	e.t.Helper()
	return e.request(e.client, method, e.server.URL+path, token, cookie, tenant, csrf, nil)
}
func (e environment) request(client *http.Client, method, url, token string, cookie *http.Cookie, tenant, csrf string, body map[string]any) response {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal("invalid request body")
		}
		reader = bytes.NewReader(encoded)
	}
	r, err := http.NewRequestWithContext(e.t.Context(), method, url, reader)
	if err != nil {
		e.t.Fatal("invalid test request")
	}
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if tenant != "" {
		r.Header.Set("X-Tenant-Id", tenant)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	if strings.HasPrefix(url, e.server.URL) && method != "GET" {
		r.Header.Set("Origin", e.server.URL)
	}
	res, err := client.Do(r)
	if err != nil {
		e.t.Fatal("real integration HTTP request failed")
	}
	defer res.Body.Close()
	out := response{status: res.StatusCode, cookies: res.Cookies()}
	maxBytes := int64(256 * 1024)
	if r.URL.Path == "/factors" && method == "POST" {
		maxBytes = 1024 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		e.t.Fatalf("bounded HTTP response failed: status=%d bytes=%d content_length=%d read_error=%v", res.StatusCode, len(data), res.ContentLength, err)
	}
	if r.URL.Path == "/factors" && method == "POST" {
		e.t.Logf("real GoTrue TOTP enrollment response bytes=%d, cap=%d (QR never rendered)", len(data), maxBytes)
	}
	if len(data) > 0 && json.Unmarshal(data, &out.body) != nil {
		e.t.Fatal("real integration response is not a JSON object")
	}
	return out
}
func (e environment) want(r response, status int, label string) {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("%s: HTTP %d, expected %d (response/credentials deliberately not logged)", label, r.status, status)
	}
}
func stringField(t *testing.T, body map[string]any, key string) string {
	t.Helper()
	v, ok := body[key].(string)
	if !ok || v == "" {
		t.Fatalf("missing typed response field %s", key)
	}
	return v
}
func randomHex(t *testing.T) string {
	t.Helper()
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal("test entropy unavailable")
	}
	return hex.EncodeToString(b[:])
}
