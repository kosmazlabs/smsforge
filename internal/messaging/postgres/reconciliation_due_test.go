package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/messaging/worker"
)

const (
	dueCaseID    = "a3100000-0000-4000-8000-000000000001"
	dueAttemptID = "a3100000-0000-4000-8000-000000000002"
	dueMessageID = "a3100000-0000-4000-8000-000000000003"
	dueProvider  = "provider-a"
	dueEventID   = "a3100000-0000-4000-8000-000000000004"
)

func intPointer(value int) *int { return &value }

func dueIdentity() worker.Identity {
	return worker.Identity{
		DeploymentID: postgresDeployment,
		TenantID:     postgresTenant,
		PrincipalID:  postgresActor,
		RequestID:    postgresRequest,
	}
}

func dueWork() worker.ReconciliationWork {
	return worker.ReconciliationWork{
		CaseID:      dueCaseID,
		TenantID:    postgresTenant,
		AttemptID:   dueAttemptID,
		MessageID:   dueMessageID,
		ProviderID:  dueProvider,
		RequestHash: sha256.Sum256([]byte("ambiguous-provider-request")),
		CheckCount:  4,
	}
}

func dueAcceptedSettlement() worker.ReconciliationSettlement {
	work := dueWork()
	raw, normalized := "0x2a", "42"
	return worker.ReconciliationSettlement{
		Expected: work,
		Resolution: &worker.ReconciliationResolution{
			TenantID:                    work.TenantID,
			AttemptID:                   work.AttemptID,
			Resolution:                  "accepted",
			ProviderMessageIDRaw:        &raw,
			ProviderMessageIDNormalized: &normalized,
			EvidenceRef:                 "evidence://provider/reconciliation/accepted",
			EventID:                     dueEventID,
		},
	}
}

func dueDeferralSettlement() worker.ReconciliationSettlement {
	work := dueWork()
	evidence := "evidence://provider/reconciliation/inconclusive"
	return worker.ReconciliationSettlement{
		Expected: work,
		Deferral: &worker.ReconciliationDeferral{
			TenantID:    work.TenantID,
			AttemptID:   work.AttemptID,
			NextCheck:   time.Date(2026, 8, 25, 12, 1, 0, 0, time.FixedZone("test", 3*60*60)),
			ErrorCode:   "OUTCOME_UNKNOWN",
			EvidenceRef: &evidence,
		},
	}
}

func claimedDueRow(work worker.ReconciliationWork) Row {
	caseID, messageID, providerID, checkCount := work.CaseID, work.MessageID, work.ProviderID, work.CheckCount
	return valueRow{values: []any{
		true, &caseID, &messageID, &providerID, work.RequestHash[:], &checkCount,
	}}
}

func unclaimedDueRow() Row {
	return valueRow{values: []any{
		false, (*string)(nil), (*string)(nil), (*string)(nil), []byte(nil), (*int)(nil),
	}}
}

func TestFindDueReconciliationUsesExactReadOnlyTenantQuery(t *testing.T) {
	t.Parallel()
	want := dueWork()
	runner := &recordingRunner{rowFunc: func(query string, arguments []any) Row {
		canonical := strings.Join(strings.Fields(query), " ")
		for _, fragment := range []string{
			"FROM messaging.reconciliation_cases AS candidate",
			"JOIN messaging.submit_attempts AS attempt ON attempt.deployment_id = candidate.deployment_id",
			"AND attempt.tenant_id = candidate.tenant_id",
			"AND attempt.id = candidate.attempt_id",
			"AND attempt.message_id = candidate.message_id",
			"JOIN messaging.messages AS message ON message.deployment_id = candidate.deployment_id",
			"AND message.tenant_id = candidate.tenant_id",
			"AND message.id = candidate.message_id",
			"WHERE candidate.deployment_id = $1",
			"AND candidate.tenant_id = $2",
			"AND candidate.state = 'open'",
			"AND candidate.next_check_at <= statement_timestamp()",
			"AND candidate.check_count < 100",
			"AND attempt.state = 'AMBIGUOUS'",
			"AND attempt.provider_id = $3",
			"AND message.state = 'SUBMITTING'",
			"ORDER BY candidate.next_check_at, candidate.id LIMIT 1",
		} {
			if !strings.Contains(canonical, fragment) {
				t.Fatalf("due query is missing %q: %s", fragment, canonical)
			}
		}
		upper := strings.ToUpper(canonical)
		if strings.Contains(upper, "FOR UPDATE") || strings.Contains(upper, "UPDATE ") ||
			strings.Contains(upper, "INSERT ") || strings.Contains(upper, "DELETE ") {
			t.Fatalf("due discovery must be read-only and lock-free: %s", canonical)
		}
		for _, forbiddenRPC := range []string{"claim_reconciliation", "resolve_reconciliation", "defer_reconciliation"} {
			if strings.Contains(canonical, forbiddenRPC) {
				t.Fatalf("due discovery called mutating RPC %q: %s", forbiddenRPC, canonical)
			}
		}
		if len(arguments) != 3 || arguments[0] != postgresDeployment || arguments[1] != postgresTenant || arguments[2] != dueProvider {
			t.Fatalf("unsafe due query arguments: %#v", arguments)
		}
		return valueRow{values: []any{
			want.CaseID, want.AttemptID, want.MessageID, want.ProviderID, want.RequestHash[:], want.CheckCount,
		}}
	}}
	repository, err := newProviderRepository(runner, postgresDeployment)
	if err != nil {
		t.Fatal(err)
	}

	got, found, err := repository.FindDueReconciliation(context.Background(), dueIdentity(), dueProvider)
	if err != nil || !found || got != want {
		t.Fatalf("work=%+v found=%v err=%v", got, found, err)
	}
	if len(runner.scopes) != 1 || runner.scopes[0].DeploymentID != postgresDeployment ||
		runner.scopes[0].TenantID != postgresTenant || runner.scopes[0].ActorID != postgresActor ||
		runner.scopes[0].RequestID != postgresRequest || len(runner.queries) != 1 || len(runner.execs) != 0 {
		t.Fatalf("scopes=%+v queries=%+v execs=%+v", runner.scopes, runner.queries, runner.execs)
	}
}

func TestFindDueReconciliationMapsNoRowsToNoWork(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowFunc: func(string, []any) Row {
		return valueRow{err: pgx.ErrNoRows}
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)

	work, found, err := repository.FindDueReconciliation(context.Background(), dueIdentity(), dueProvider)
	if err != nil || found || work != (worker.ReconciliationWork{}) {
		t.Fatalf("work=%+v found=%v err=%v", work, found, err)
	}
}

func TestFindDueReconciliationRejectsCorruptRows(t *testing.T) {
	t.Parallel()
	valid := dueWork()
	tests := map[string][]any{
		"case id":        {"not-a-uuid", valid.AttemptID, valid.MessageID, valid.ProviderID, valid.RequestHash[:], valid.CheckCount},
		"attempt id":     {valid.CaseID, "not-a-uuid", valid.MessageID, valid.ProviderID, valid.RequestHash[:], valid.CheckCount},
		"message id":     {valid.CaseID, valid.AttemptID, "not-a-uuid", valid.ProviderID, valid.RequestHash[:], valid.CheckCount},
		"provider":       {valid.CaseID, valid.AttemptID, valid.MessageID, "provider-b", valid.RequestHash[:], valid.CheckCount},
		"short hash":     {valid.CaseID, valid.AttemptID, valid.MessageID, valid.ProviderID, valid.RequestHash[:31], valid.CheckCount},
		"zero hash":      {valid.CaseID, valid.AttemptID, valid.MessageID, valid.ProviderID, make([]byte, sha256.Size), valid.CheckCount},
		"generation 0":   {valid.CaseID, valid.AttemptID, valid.MessageID, valid.ProviderID, valid.RequestHash[:], 0},
		"generation 101": {valid.CaseID, valid.AttemptID, valid.MessageID, valid.ProviderID, valid.RequestHash[:], 101},
	}
	for name, values := range tests {
		name, values := name, values
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := &recordingRunner{rowFunc: func(string, []any) Row { return valueRow{values: values} }}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			_, found, err := repository.FindDueReconciliation(context.Background(), dueIdentity(), dueProvider)
			if found || !errors.Is(err, ErrCorruptRecord) {
				t.Fatalf("found=%v err=%v", found, err)
			}
		})
	}
}

func TestSettleReconciliationClaimsAndResolvesInOneTenantTransaction(t *testing.T) {
	t.Parallel()
	settlement := dueAcceptedSettlement()
	runner := &recordingRunner{rowFunc: func(query string, arguments []any) Row {
		switch {
		case strings.Contains(query, "claim_reconciliation"):
			if len(arguments) != 2 || arguments[0] != postgresTenant || arguments[1] != dueAttemptID {
				t.Fatalf("unsafe claim: %#v", arguments)
			}
			return claimedDueRow(settlement.Expected)
		case strings.Contains(query, "resolve_reconciliation"):
			if len(arguments) != 12 || arguments[0] != postgresTenant || arguments[1] != dueAttemptID {
				t.Fatalf("unsafe resolution: %#v", arguments)
			}
			return valueRow{values: []any{"applied"}}
		default:
			return valueRow{err: errors.New("unexpected query")}
		}
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)

	decision, err := repository.SettleReconciliation(context.Background(), dueIdentity(), settlement)
	if err != nil || decision != "applied" {
		t.Fatalf("decision=%q err=%v", decision, err)
	}
	assertAtomicSettlementCalls(t, runner, "resolve_reconciliation")
}

func TestSettleReconciliationClaimsAndDefersInOneTenantTransaction(t *testing.T) {
	t.Parallel()
	settlement := dueDeferralSettlement()
	runner := &recordingRunner{rowFunc: func(query string, arguments []any) Row {
		switch {
		case strings.Contains(query, "claim_reconciliation"):
			return claimedDueRow(settlement.Expected)
		case strings.Contains(query, "defer_reconciliation"):
			if len(arguments) != 5 || arguments[0] != postgresTenant || arguments[1] != dueAttemptID {
				t.Fatalf("unsafe deferral: %#v", arguments)
			}
			if nextCheck, ok := arguments[2].(time.Time); !ok || nextCheck.Location() != time.UTC {
				t.Fatalf("next check was not normalized to UTC: %#v", arguments[2])
			}
			return valueRow{values: []any{true}}
		default:
			return valueRow{err: errors.New("unexpected query")}
		}
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)

	decision, err := repository.SettleReconciliation(context.Background(), dueIdentity(), settlement)
	if err != nil || decision != "applied" {
		t.Fatalf("decision=%q err=%v", decision, err)
	}
	assertAtomicSettlementCalls(t, runner, "defer_reconciliation")
}

func assertAtomicSettlementCalls(t *testing.T, runner *recordingRunner, secondRPC string) {
	t.Helper()
	if len(runner.scopes) != 1 || len(runner.queries) != 2 || len(runner.execs) != 0 {
		t.Fatalf("settlement escaped one transaction: scopes=%+v queries=%+v execs=%+v", runner.scopes, runner.queries, runner.execs)
	}
	if !strings.Contains(runner.queries[0].query, "claim_reconciliation") ||
		!strings.Contains(runner.queries[1].query, secondRPC) {
		t.Fatalf("unexpected settlement order: %+v", runner.queries)
	}
	for _, call := range runner.queries {
		upper := strings.ToUpper(strings.Join(strings.Fields(call.query), " "))
		if strings.Contains(upper, "UPDATE ") || strings.Contains(upper, "INSERT ") || strings.Contains(upper, "DELETE ") {
			t.Fatalf("repository used direct DML instead of approved RPC: %s", call.query)
		}
	}
}

func TestSettleReconciliationRejectsStaleClaimBeforeSecondRPC(t *testing.T) {
	t.Parallel()
	tests := map[string]func(*worker.ReconciliationWork){
		"generation":   func(work *worker.ReconciliationWork) { work.CheckCount++ },
		"request hash": func(work *worker.ReconciliationWork) { work.RequestHash = sha256.Sum256([]byte("different request")) },
	}
	for name, mutateClaim := range tests {
		name, mutateClaim := name, mutateClaim
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			settlement := dueAcceptedSettlement()
			claimed := settlement.Expected
			mutateClaim(&claimed)
			runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
				if !strings.Contains(query, "claim_reconciliation") {
					t.Fatalf("second RPC ran after stale claim: %s", query)
				}
				return claimedDueRow(claimed)
			}}
			repository, _ := newProviderRepository(runner, postgresDeployment)

			decision, err := repository.SettleReconciliation(context.Background(), dueIdentity(), settlement)
			if decision != "" || !errors.Is(err, ErrCorruptRecord) {
				t.Fatalf("decision=%q err=%v", decision, err)
			}
			if len(runner.scopes) != 1 || len(runner.queries) != 1 || len(runner.execs) != 0 {
				t.Fatalf("stale claim was not rejected atomically: scopes=%+v queries=%+v execs=%+v", runner.scopes, runner.queries, runner.execs)
			}
		})
	}
}

func TestSettleReconciliationRejectsCorruptClaimShapeBeforeSecondRPC(t *testing.T) {
	t.Parallel()
	valid := dueWork()
	caseID, messageID, providerID, checkCount := valid.CaseID, valid.MessageID, valid.ProviderID, valid.CheckCount
	tests := map[string][]any{
		"unclaimed data": {false, &caseID, (*string)(nil), (*string)(nil), []byte(nil), (*int)(nil)},
		"missing case":   {true, (*string)(nil), &messageID, &providerID, valid.RequestHash[:], &checkCount},
		"short hash":     {true, &caseID, &messageID, &providerID, valid.RequestHash[:31], &checkCount},
		"zero hash":      {true, &caseID, &messageID, &providerID, make([]byte, sha256.Size), &checkCount},
		"generation 0":   {true, &caseID, &messageID, &providerID, valid.RequestHash[:], intPointer(0)},
		"generation 101": {true, &caseID, &messageID, &providerID, valid.RequestHash[:], intPointer(101)},
	}
	for name, values := range tests {
		name, values := name, values
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
				if !strings.Contains(query, "claim_reconciliation") {
					t.Fatalf("second RPC ran after corrupt claim: %s", query)
				}
				return valueRow{values: values}
			}}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			decision, err := repository.SettleReconciliation(context.Background(), dueIdentity(), dueAcceptedSettlement())
			if decision != "" || !errors.Is(err, ErrCorruptRecord) {
				t.Fatalf("decision=%q err=%v", decision, err)
			}
			if len(runner.scopes) != 1 || len(runner.queries) != 1 || len(runner.execs) != 0 {
				t.Fatalf("corrupt claim was not rejected atomically: scopes=%+v queries=%+v execs=%+v", runner.scopes, runner.queries, runner.execs)
			}
		})
	}
}

func TestSettleReconciliationReturnsNotClaimedWithoutSecondRPC(t *testing.T) {
	t.Parallel()
	runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
		if !strings.Contains(query, "claim_reconciliation") {
			t.Fatalf("unexpected second RPC: %s", query)
		}
		return unclaimedDueRow()
	}}
	repository, _ := newProviderRepository(runner, postgresDeployment)

	decision, err := repository.SettleReconciliation(context.Background(), dueIdentity(), dueAcceptedSettlement())
	if err != nil || decision != "not_claimed" {
		t.Fatalf("decision=%q err=%v", decision, err)
	}
	if len(runner.scopes) != 1 || len(runner.queries) != 1 || len(runner.execs) != 0 {
		t.Fatalf("unclaimed work was mutated: scopes=%+v queries=%+v execs=%+v", runner.scopes, runner.queries, runner.execs)
	}
}

func TestSettleReconciliationAcceptsOnlyAppliedResolutionOrTrueDeferral(t *testing.T) {
	t.Parallel()
	for _, decision := range []string{"replay", "not_applied", "unknown"} {
		decision := decision
		t.Run("resolution_"+decision, func(t *testing.T) {
			t.Parallel()
			settlement := dueAcceptedSettlement()
			runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
				if strings.Contains(query, "claim_reconciliation") {
					return claimedDueRow(settlement.Expected)
				}
				return valueRow{values: []any{decision}}
			}}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			got, err := repository.SettleReconciliation(context.Background(), dueIdentity(), settlement)
			if got != "" || !errors.Is(err, ErrCorruptRecord) {
				t.Fatalf("decision=%q err=%v", got, err)
			}
			assertAtomicSettlementCalls(t, runner, "resolve_reconciliation")
		})
	}

	t.Run("deferral_false", func(t *testing.T) {
		t.Parallel()
		settlement := dueDeferralSettlement()
		runner := &recordingRunner{rowFunc: func(query string, _ []any) Row {
			if strings.Contains(query, "claim_reconciliation") {
				return claimedDueRow(settlement.Expected)
			}
			return valueRow{values: []any{false}}
		}}
		repository, _ := newProviderRepository(runner, postgresDeployment)
		got, err := repository.SettleReconciliation(context.Background(), dueIdentity(), settlement)
		if got != "" || !errors.Is(err, ErrCorruptRecord) {
			t.Fatalf("decision=%q err=%v", got, err)
		}
		assertAtomicSettlementCalls(t, runner, "defer_reconciliation")
	})
}

func TestDueReconciliationValidatesIdentityAndOptionalRequestScope(t *testing.T) {
	t.Parallel()
	validIdentity := dueIdentity()
	invalidIdentities := map[string]worker.Identity{
		"deployment mismatch": func() worker.Identity {
			value := validIdentity
			value.DeploymentID = "30000000-0000-4000-8000-000000000002"
			return value
		}(),
		"tenant":    func() worker.Identity { value := validIdentity; value.TenantID = "invalid"; return value }(),
		"principal": func() worker.Identity { value := validIdentity; value.PrincipalID = "invalid"; return value }(),
		"request":   func() worker.Identity { value := validIdentity; value.RequestID = "invalid"; return value }(),
	}
	for name, identity := range invalidIdentities {
		name, identity := name, identity
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := &recordingRunner{}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			if _, _, err := repository.FindDueReconciliation(context.Background(), identity, dueProvider); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("find err=%v", err)
			}
			if _, err := repository.SettleReconciliation(context.Background(), identity, dueAcceptedSettlement()); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("settle err=%v", err)
			}
			if len(runner.scopes) != 0 || len(runner.queries) != 0 {
				t.Fatalf("invalid identity reached database: scopes=%+v queries=%+v", runner.scopes, runner.queries)
			}
		})
	}

	t.Run("invalid provider", func(t *testing.T) {
		t.Parallel()
		runner := &recordingRunner{}
		repository, _ := newProviderRepository(runner, postgresDeployment)
		if _, _, err := repository.FindDueReconciliation(context.Background(), validIdentity, "provider with spaces"); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("find err=%v", err)
		}
		if len(runner.scopes) != 0 || len(runner.queries) != 0 {
			t.Fatalf("invalid provider reached database: scopes=%+v queries=%+v", runner.scopes, runner.queries)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		runner := &recordingRunner{}
		repository, _ := newProviderRepository(runner, postgresDeployment)
		if _, _, err := repository.FindDueReconciliation(ctx, validIdentity, dueProvider); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("find err=%v", err)
		}
		if _, err := repository.SettleReconciliation(ctx, validIdentity, dueAcceptedSettlement()); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("settle err=%v", err)
		}
		if len(runner.scopes) != 0 || len(runner.queries) != 0 {
			t.Fatalf("cancelled context reached database: scopes=%+v queries=%+v", runner.scopes, runner.queries)
		}
	})

	t.Run("settlement identity binding", func(t *testing.T) {
		t.Parallel()
		invalid := []worker.ReconciliationSettlement{
			{},
			func() worker.ReconciliationSettlement {
				value := dueAcceptedSettlement()
				value.Expected.TenantID = "40000000-0000-4000-8000-00000000000b"
				return value
			}(),
			func() worker.ReconciliationSettlement {
				value := dueAcceptedSettlement()
				value.Expected.RequestHash = [sha256.Size]byte{}
				return value
			}(),
			func() worker.ReconciliationSettlement {
				value := dueAcceptedSettlement()
				deferral := dueDeferralSettlement().Deferral
				value.Deferral = deferral
				return value
			}(),
		}
		for index, settlement := range invalid {
			runner := &recordingRunner{}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			if _, err := repository.SettleReconciliation(context.Background(), validIdentity, settlement); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("case %d err=%v", index, err)
			}
			if len(runner.scopes) != 0 || len(runner.queries) != 0 {
				t.Fatalf("case %d reached database: scopes=%+v queries=%+v", index, runner.scopes, runner.queries)
			}
		}
	})

	t.Run("matching request scope", func(t *testing.T) {
		t.Parallel()
		want := dueWork()
		runner := &recordingRunner{rowFunc: func(string, []any) Row {
			return valueRow{values: []any{want.CaseID, want.AttemptID, want.MessageID, want.ProviderID, want.RequestHash[:], want.CheckCount}}
		}}
		repository, _ := newProviderRepository(runner, postgresDeployment)
		got, found, err := repository.FindDueReconciliation(scopedContext(t), validIdentity, dueProvider)
		if err != nil || !found || got != want {
			t.Fatalf("work=%+v found=%v err=%v", got, found, err)
		}
	})

	for name, scope := range map[string]RequestScope{
		"tenant mismatch":  {TenantID: "40000000-0000-4000-8000-00000000000b", ActorID: postgresActor, RequestID: postgresRequest},
		"actor mismatch":   {TenantID: postgresTenant, ActorID: "50000000-0000-4000-8000-00000000000b", RequestID: postgresRequest},
		"request mismatch": {TenantID: postgresTenant, ActorID: postgresActor, RequestID: "a0000000-0000-4000-8000-000000000002"},
	} {
		name, scope := name, scope
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, err := WithRequestScope(context.Background(), scope)
			if err != nil {
				t.Fatal(err)
			}
			runner := &recordingRunner{}
			repository, _ := newProviderRepository(runner, postgresDeployment)
			if _, _, err = repository.FindDueReconciliation(ctx, validIdentity, dueProvider); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("find err=%v", err)
			}
			if _, err = repository.SettleReconciliation(ctx, validIdentity, dueAcceptedSettlement()); !errors.Is(err, ErrInvalidScope) {
				t.Fatalf("settle err=%v", err)
			}
			if len(runner.scopes) != 0 || len(runner.queries) != 0 {
				t.Fatalf("mismatched scope reached database: scopes=%+v queries=%+v", runner.scopes, runner.queries)
			}
		})
	}
}
