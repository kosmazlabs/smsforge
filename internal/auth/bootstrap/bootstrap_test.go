package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeAuthClient struct {
	calls  int
	userID string
	err    error
}

func (f *fakeAuthClient) CreateUser(_ context.Context, _, _ string) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	return f.userID, nil
}

type fakeStore struct {
	exists      bool
	roleID      string
	roleErr     error
	commitErr   error
	commitCalls int
	lastRecord  CommitRecord
}

func (s *fakeStore) HasActivePlatformAdmin(_ context.Context, _ string) (bool, error) {
	return s.exists, nil
}

func (s *fakeStore) LookupActivePlatformRole(_ context.Context, _, _ string) (string, error) {
	if s.roleErr != nil {
		return "", s.roleErr
	}
	return s.roleID, nil
}

func (s *fakeStore) CommitPlatformAdmin(_ context.Context, rec CommitRecord) error {
	s.commitCalls++
	s.lastRecord = rec
	return s.commitErr
}

func TestExecuteBootstrapsFirstAdmin(t *testing.T) {
	auth := &fakeAuthClient{userID: "70000000-0000-4000-8000-000000000099"}
	store := &fakeStore{roleID: "20000000-0000-4000-8000-000000000301"}

	res, err := Execute(t.Context(), auth, store, Options{
		DeploymentID:          "30000000-0000-4000-8000-000000000001",
		Email:                 "admin@example.invalid",
		Password:              "StrongInitialPassword#2026!",
		RequirePasswordChange: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != "bootstrapped" || !res.AuditRecorded || !res.PasswordChangeRequired {
		t.Fatalf("unexpected result: %+v", res)
	}
	if auth.calls != 1 || store.commitCalls != 1 {
		t.Fatalf("expected 1 auth & 1 commit call, got %d/%d", auth.calls, store.commitCalls)
	}
	if store.lastRecord.RoleCode != DefaultRoleCode || store.lastRecord.Locale != DefaultLocale {
		t.Fatalf("defaults not applied: %+v", store.lastRecord)
	}
}

func TestExecuteIdempotentWhenAlreadyBootstrapped(t *testing.T) {
	auth := &fakeAuthClient{userID: "70000000-0000-4000-8000-000000000099"}
	store := &fakeStore{exists: true, roleID: "20000000-0000-4000-8000-000000000301"}

	res, err := Execute(t.Context(), auth, store, Options{
		DeploymentID:          "30000000-0000-4000-8000-000000000001",
		Email:                 "admin@example.invalid",
		Password:              "StrongInitialPassword#2026!",
		RequirePasswordChange: true,
	})
	if err != nil {
		t.Fatalf("expected idempotent nil error, got %v", err)
	}
	if res.Status != "already_bootstrapped" || res.AuditRecorded {
		t.Fatalf("unexpected result: %+v", res)
	}
	if auth.calls != 0 || store.commitCalls != 0 {
		t.Fatalf("existing admin must never trigger auth/db writes, got auth=%d commit=%d", auth.calls, store.commitCalls)
	}

	_, err = Execute(t.Context(), auth, store, Options{
		DeploymentID: "30000000-0000-4000-8000-000000000001",
		Email:        "admin@example.invalid",
		Password:     "StrongInitialPassword#2026!",
		FailIfExists: true,
	})
	if !errors.Is(err, ErrAlreadyBootstrapped) {
		t.Fatalf("expected ErrAlreadyBootstrapped, got %v", err)
	}
}

func TestExecuteRejectsWeakInputs(t *testing.T) {
	auth := &fakeAuthClient{userID: "70000000-0000-4000-8000-000000000099"}
	store := &fakeStore{roleID: "20000000-0000-4000-8000-000000000301"}

	cases := []Options{
		{DeploymentID: "not-a-uuid", Email: "admin@example.invalid", Password: "StrongInitialPassword#2026!"},
		{DeploymentID: "30000000-0000-4000-8000-000000000001", Email: "bad-email", Password: "StrongInitialPassword#2026!"},
		{DeploymentID: "30000000-0000-4000-8000-000000000001", Email: "admin@example.invalid", Password: "short"},
		{DeploymentID: "30000000-0000-4000-8000-000000000001", Email: "admin@example.invalid", Password: "StrongInitialPassword#2026!", RoleCode: "tenant_owner"},
	}
	for i, tc := range cases {
		if _, err := Execute(t.Context(), auth, store, tc); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("case %d: expected ErrInvalidInput, got %v", i, err)
		}
	}
}

func TestGoTrueAdminClientCreateUser(t *testing.T) {
	var gotAuthHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/users" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "70000000-0000-4000-8000-000000000099"})
	}))
	defer srv.Close()

	client := &GoTrueAdminClient{BaseURL: srv.URL, AdminToken: "service-role-token", HTTPClient: srv.Client()}
	id, err := client.CreateUser(t.Context(), "admin@example.invalid", "StrongInitialPassword#2026!")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id != "70000000-0000-4000-8000-000000000099" {
		t.Fatalf("unexpected user id: %s", id)
	}
	if gotAuthHeader != "Bearer service-role-token" {
		t.Fatalf("unexpected Authorization header: %q", gotAuthHeader)
	}
}

func TestExecutePassesOptionalTenantOwnerMembership(t *testing.T) {
	auth := &fakeAuthClient{userID: "70000000-0000-4000-8000-000000000099"}
	store := &fakeStore{roleID: "20000000-0000-4000-8000-000000000301"}

	res, err := Execute(t.Context(), auth, store, Options{
		DeploymentID: "30000000-0000-4000-8000-000000000001",
		TenantID:     "40000000-0000-4000-8000-00000000000a",
		Email:        "admin@example.invalid",
		Password:     "StrongInitialPassword#2026!",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.TenantID != "40000000-0000-4000-8000-00000000000a" || res.TenantRoleCode != DefaultTenantRoleCode {
		t.Fatalf("expected tenant_owner assignment, got %+v", res)
	}
	if store.lastRecord.TenantID != res.TenantID || store.lastRecord.TenantRoleCode != DefaultTenantRoleCode {
		t.Fatalf("store did not receive tenant assignment: %+v", store.lastRecord)
	}
}

func TestCreateAPIKeyOptionsFailsClosedOutsideLocalEnv(t *testing.T) {
	opts := CreateAPIKeyOptions{
		AppEnv:           "production-primary",
		DeploymentID:     "30000000-0000-4000-8000-000000000001",
		TenantID:         "40000000-0000-4000-8000-00000000000a",
		ServiceAccountID: "50000000-0000-4000-8000-00000000000a",
		APISecret:        "0123456789abcdef0123456789abcdef",
		IncludeSendScope: true,
	}
	if _, _, err := opts.Validate(); !errors.Is(err, ErrLocalOnlyOperation) {
		t.Fatalf("expected ErrLocalOnlyOperation outside local, got %v", err)
	}
	opts.AppEnv = "local"
	scopes, cidrs, err := opts.Validate()
	if err != nil || len(scopes) != 3 || len(cidrs) != len(DefaultLocalAPIKeyCIDRs) {
		t.Fatalf("local validation failed: scopes=%v cidrs=%v err=%v", scopes, cidrs, err)
	}
}
