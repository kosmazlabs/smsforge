package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	authhttp "github.com/kosmazlabs/smsforge/internal/auth/httpapi"
	"github.com/jackc/pgx/v5"
)

func TestAuthSessionReaderUsesOnlyExactScopedRPC(t *testing.T) {
	now := time.Now().UTC()
	runner := &recordingRunner{rowFunc: func(sql string, args []any) Row {
		if !strings.Contains(sql, "FROM iam.control_auth_session_state_v1($1,$2,$3)") ||
			len(args) != 3 || args[0] != testSubjectA || args[1] != testSessionID || args[2] != now {
			t.Fatal("live Auth read escaped narrow RPC or exact subject/session/time scope")
		}
		return valueRow{values: []any{testSubjectA, testSessionID, "aal2", true, now.Add(time.Hour)}}
	}}
	reader := &AuthSessionReader{runner: runner, deploymentID: testDeployment}
	ctx, err := WithRequestScope(context.Background(), RequestScope{ActorID: testSubjectA, RequestID: testRequestID})
	if err != nil {
		t.Fatal(err)
	}
	state, err := reader.ReadAuthSession(ctx, testSubjectA, testSessionID, now)
	if err != nil || !state.PasswordChangeRequired || state.AssuranceLevel != "aal2" {
		t.Fatalf("invalid live projection: %+v %v", state, err)
	}
	if len(runner.scopes) != 1 || runner.scopes[0].ActorID != testSubjectA || runner.scopes[0].DeploymentID != testDeployment || runner.scopes[0].RequestID != testRequestID || runner.scopes[0].TenantID != "" {
		t.Fatal("live Auth scope must be exact subject/deployment, never an untrusted tenant")
	}
	wrong, err := WithRequestScope(context.Background(), RequestScope{ActorID: testSubjectB})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadAuthSession(wrong, testSubjectA, testSessionID, now); !errors.Is(err, ErrInvalidScope) || len(runner.calls) != 1 {
		t.Fatal("actor substitution reached database")
	}
}

func TestAuthSessionReaderRejectsBadProjectionsAndMissingSessions(t *testing.T) {
	now := time.Now().UTC()
	for _, tt := range []struct {
		name              string
		values            []any
		rowErr, errorWant error
	}{
		{"absent", nil, pgx.ErrNoRows, authhttp.ErrUnauthorized},
		{"database unavailable", nil, errors.New("private database detail"), ErrUnavailable},
		{"wrong subject", []any{testSubjectB, testSessionID, "aal2", false, now.Add(time.Hour)}, nil, authhttp.ErrUnauthorized},
		{"wrong session", []any{testSubjectA, testSubjectB, "aal2", false, now.Add(time.Hour)}, nil, authhttp.ErrUnauthorized},
		{"invalid AAL", []any{testSubjectA, testSessionID, "aal3", false, now.Add(time.Hour)}, nil, authhttp.ErrUnauthorized},
		{"expired", []any{testSubjectA, testSessionID, "aal2", false, now}, nil, authhttp.ErrUnauthorized},
		{"unbounded", []any{testSubjectA, testSessionID, "aal2", false, now.Add(25 * time.Hour)}, nil, authhttp.ErrUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			runner := &recordingRunner{rowFunc: func(string, []any) Row { return valueRow{values: tt.values, err: tt.rowErr} }}
			reader := &AuthSessionReader{runner: runner, deploymentID: testDeployment}
			if _, err := reader.ReadAuthSession(context.Background(), testSubjectA, testSessionID, now); !errors.Is(err, tt.errorWant) {
				t.Fatalf("projection error: %v", err)
			}
		})
	}
}
