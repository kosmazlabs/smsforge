package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

type fakeScanTransactor struct {
	database         DBTX
	mu               sync.Mutex
	tenantScopes     []platformpostgres.Scope
	deploymentScopes []platformpostgres.Scope
}

func (transaction *fakeScanTransactor) WithinTenantTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.mu.Lock()
	transaction.tenantScopes = append(transaction.tenantScopes, scope)
	transaction.mu.Unlock()
	return callback(transaction.database)
}

func (transaction *fakeScanTransactor) WithinDeploymentTx(
	_ context.Context,
	scope platformpostgres.Scope,
	callback func(DBTX) error,
) error {
	transaction.mu.Lock()
	transaction.deploymentScopes = append(transaction.deploymentScopes, scope)
	transaction.mu.Unlock()
	return callback(transaction.database)
}

func TestLifecycleRepositoryCallsBoundedCreateRPCWithActorContext(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("opaque"))
	key, _ := objectstore.BuildKey(tenantA, "documents", objectA)
	database := &fakeDB{row: objectRow(objectA, tenantA, key, "upload_pending", "pending", "", digest, 6)}
	transactions := &fakeTransactor{database: database}
	repository, err := NewRepositoryWithTransactor(transactions, deploymentA)
	if err != nil {
		t.Fatal(err)
	}
	created, err := repository.CreateUpload(context.Background(), objectstore.LifecycleScope{
		DeploymentID: deploymentA, TenantID: tenantA, ActorID: actorA, RequestID: requestA,
	}, objectstore.CreateUpload{
		ID: objectA, Bucket: "tenant-documents", Category: "documents",
		DeclaredMIME: "application/pdf", SizeBytes: 6, ContentHash: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.Key != key || created.ContentHash != digest ||
		!strings.Contains(database.query, "objectstore.create_upload") ||
		strings.Contains(database.query, "INSERT INTO objectstore.objects") {
		t.Fatalf("create bypassed bounded RPC: %#v query=%s", created, database.query)
	}
	scopes, _ := transactions.snapshot()
	if len(scopes) != 1 || scopes[0].TenantID != tenantA || scopes[0].ActorID != actorA ||
		scopes[0].RequestID != requestA || len(database.queryArgs) != 10 ||
		database.queryArgs[0] != deploymentA || database.queryArgs[1] != tenantA ||
		database.queryArgs[2] != actorA || database.queryArgs[3] != requestA {
		t.Fatalf("create RPC lost context: scopes=%#v args=%#v", scopes, database.queryArgs)
	}
}

func TestScanRepositoryUsesDeploymentClaimAndTenantCompletion(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("opaque"))
	key, _ := objectstore.BuildKey(tenantA, "documents", objectA)
	leaseToken := "60000000-0000-4000-8000-000000000001"
	database := &fakeDB{row: scanRow(func(values ...any) error {
		*values[0].(*string) = objectA
		*values[1].(*string) = tenantA
		*values[2].(*string) = "tenant-documents"
		*values[3].(*string) = key
		*values[4].(*string) = "quarantined"
		*values[5].(*string) = "pending"
		*values[6].(*string) = "application/pdf"
		*values[7].(*string) = "application/pdf"
		*values[8].(*int64) = 6
		*values[9].(*[]byte) = append([]byte(nil), digest[:]...)
		*values[10].(*string) = leaseToken
		*values[11].(*int) = 1
		return nil
	})}
	transactions := &fakeScanTransactor{database: database}
	repository, err := NewScanRepositoryWithTransactor(transactions, deploymentA, 5)
	if err != nil {
		t.Fatal(err)
	}
	claim, found, err := repository.Claim(
		context.Background(), "scan-worker", actorA, 30*time.Second,
	)
	if err != nil || !found || claim.LeaseToken != leaseToken ||
		!strings.Contains(database.query, "objectstore.claim_scan") {
		t.Fatalf("claim failed: %#v found=%v err=%v query=%s", claim, found, err, database.query)
	}
	if len(transactions.deploymentScopes) != 1 || transactions.deploymentScopes[0].TenantID != "" ||
		transactions.deploymentScopes[0].ActorID != actorA {
		t.Fatalf("claim was not deployment-scoped: %#v", transactions.deploymentScopes)
	}

	database.row = scanRow(func(values ...any) error {
		*values[0].(*bool) = false
		return nil
	})
	err = repository.Complete(context.Background(), "scan-worker", actorA, claim, objectstore.ScanResult{
		Status: "clean", Engine: "clamav", EngineVersion: "1",
		SignatureVersion: "2", ResultCode: "clean",
	}, false, time.Second, 5)
	if !errors.Is(err, objectstore.ErrLeaseLost) ||
		!strings.Contains(database.query, "objectstore.complete_scan") ||
		len(transactions.tenantScopes) != 1 || transactions.tenantScopes[0].TenantID != tenantA ||
		transactions.tenantScopes[0].ActorID != actorA {
		t.Fatalf("stale completion was accepted or unscoped: err=%v scopes=%#v query=%s",
			err, transactions.tenantScopes, database.query)
	}
}

func objectRow(
	id, tenant, key, state, scan, detected string,
	digest [32]byte,
	size int64,
) Row {
	return scanRow(func(values ...any) error {
		*values[0].(*string) = id
		*values[1].(*string) = tenant
		*values[2].(*string) = "tenant-documents"
		*values[3].(*string) = key
		*values[4].(*string) = state
		*values[5].(*string) = scan
		*values[6].(*string) = "application/pdf"
		*values[7].(*string) = detected
		*values[8].(*int64) = size
		*values[9].(*[]byte) = append([]byte(nil), digest[:]...)
		return nil
	})
}
