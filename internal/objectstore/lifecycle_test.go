package objectstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

const (
	lifecycleDeployment = "10000000-0000-4000-8000-000000000001"
	lifecycleTenant     = "20000000-0000-4000-8000-000000000001"
	lifecycleActor      = "30000000-0000-4000-8000-000000000001"
	lifecycleObject     = "40000000-0000-4000-8000-000000000001"
	lifecycleRequest    = "50000000-0000-4000-8000-000000000001"
)

type lifecycleRepositoryFake struct {
	object    Object
	marked    int
	markInput UploadInspection
}

func (repository *lifecycleRepositoryFake) CreateUpload(
	_ context.Context,
	scope LifecycleScope,
	input CreateUpload,
) (Object, error) {
	key, _ := BuildKey(scope.TenantID, input.Category, input.ID)
	return Object{
		ID: input.ID, TenantID: scope.TenantID, Bucket: input.Bucket, Key: key,
		State: "upload_pending", ScanStatus: "pending", DeclaredMIME: input.DeclaredMIME,
		SizeBytes: input.SizeBytes, ContentHash: input.ContentHash,
	}, nil
}

func (repository *lifecycleRepositoryFake) GetUpload(
	context.Context,
	LifecycleScope,
	string,
) (Object, error) {
	return repository.object, nil
}

func (repository *lifecycleRepositoryFake) MarkQuarantined(
	_ context.Context,
	_ LifecycleScope,
	_ string,
	inspection UploadInspection,
) (Object, error) {
	repository.marked++
	repository.markInput = inspection
	result := repository.object
	result.State = "quarantined"
	result.DetectedMIME = inspection.DetectedMIME
	return result, nil
}

type inspectorFake struct {
	inspection UploadInspection
	err        error
	calls      int
}

func (inspector *inspectorFake) InspectUploaded(
	context.Context,
	Object,
) (UploadInspection, error) {
	inspector.calls++
	return inspector.inspection, inspector.err
}

func TestLifecycleRequiresExactInspectionBeforeQuarantine(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("opaque"))
	key, _ := BuildKey(lifecycleTenant, "documents", lifecycleObject)
	repository := &lifecycleRepositoryFake{object: Object{
		ID: lifecycleObject, TenantID: lifecycleTenant, Bucket: "tenant-documents", Key: key,
		State: "upload_pending", ScanStatus: "pending", DeclaredMIME: "application/pdf",
		SizeBytes: 6, ContentHash: digest,
	}}
	inspector := &inspectorFake{inspection: UploadInspection{
		SizeBytes: 6, ContentHash: digest, DetectedMIME: "application/pdf",
	}}
	lifecycle, err := NewLifecycle(repository, inspector, 1024)
	if err != nil {
		t.Fatal(err)
	}
	result, err := lifecycle.Complete(context.Background(), validLifecycleTestScope(), lifecycleObject)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != "quarantined" || repository.marked != 1 || inspector.calls != 1 {
		t.Fatalf("unexpected lifecycle completion: %#v marked=%d inspected=%d", result, repository.marked, inspector.calls)
	}

	inspector.inspection.SizeBytes++
	if _, err := lifecycle.Complete(context.Background(), validLifecycleTestScope(), lifecycleObject); !errors.Is(err, ErrInspectionFailed) {
		t.Fatalf("mismatched HEAD metadata accepted: %v", err)
	}
	if repository.marked != 1 {
		t.Fatal("mismatched inspection reached quarantine transition")
	}
}

func TestLifecycleRejectsUnsafeMetadataBeforeRepository(t *testing.T) {
	t.Parallel()
	repository := &lifecycleRepositoryFake{}
	lifecycle, _ := NewLifecycle(repository, &inspectorFake{}, 1024)
	digest := sha256.Sum256([]byte("opaque"))
	valid := CreateUpload{
		ID: lifecycleObject, Bucket: "tenant-documents", Category: "documents",
		DeclaredMIME: "application/pdf", SizeBytes: 6, ContentHash: digest,
	}
	mutations := []func(*CreateUpload){
		func(input *CreateUpload) { input.Bucket = "audit-evidence" },
		func(input *CreateUpload) { input.Category = "../escape" },
		func(input *CreateUpload) { input.DeclaredMIME = "application/pdf; charset=utf-8" },
		func(input *CreateUpload) { input.SizeBytes = 0 },
		func(input *CreateUpload) { input.ContentHash = [32]byte{} },
	}
	for index, mutate := range mutations {
		candidate := valid
		mutate(&candidate)
		if _, err := lifecycle.Create(context.Background(), validLifecycleTestScope(), candidate); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("unsafe metadata case %d accepted: %v", index, err)
		}
	}
}

type scanQueueFake struct {
	mu          sync.Mutex
	claim       ScanClaim
	found       bool
	result      ScanResult
	retryable   bool
	completions int
}

func (queue *scanQueueFake) Claim(
	context.Context,
	string,
	string,
	time.Duration,
) (ScanClaim, bool, error) {
	return queue.claim, queue.found, nil
}

func (queue *scanQueueFake) Complete(
	_ context.Context,
	_, _ string,
	_ ScanClaim,
	result ScanResult,
	retryable bool,
	_ time.Duration,
	_ int,
) error {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	queue.result = result
	queue.retryable = retryable
	queue.completions++
	return nil
}

type malwareScannerFake struct {
	result ScanResult
	err    error
}

func (scanner malwareScannerFake) Scan(context.Context, Object) (ScanResult, error) {
	return scanner.result, scanner.err
}

func TestScanWorkerCompletesRetryEvidenceAndNeverInventsSuccess(t *testing.T) {
	t.Parallel()
	digest := sha256.Sum256([]byte("opaque"))
	key, _ := BuildKey(lifecycleTenant, "documents", lifecycleObject)
	queue := &scanQueueFake{found: true, claim: ScanClaim{
		Object: Object{
			ID: lifecycleObject, TenantID: lifecycleTenant, Bucket: "tenant-documents",
			Key: key, State: "quarantined", ScanStatus: "pending",
			SizeBytes: 6, ContentHash: digest,
		},
		LeaseToken: "60000000-0000-4000-8000-000000000001", Attempt: 1,
	}}
	scanner := malwareScannerFake{
		result: ScanResult{
			Status: "error", Engine: "clamav", EngineVersion: "1",
			SignatureVersion: "2", ResultCode: "transport_error",
		},
		err: errors.New("sensitive transport diagnostic"),
	}
	worker, err := NewScanWorker(queue, scanner, ScanWorkerOptions{
		WorkerID: "scan-worker", ActorID: lifecycleActor,
	})
	if err != nil {
		t.Fatal(err)
	}
	processed, err := worker.RunOnce(context.Background())
	if err != nil || !processed || queue.completions != 1 || !queue.retryable ||
		queue.result.Status != "error" {
		t.Fatalf("scan evidence was not fail-closed: processed=%v err=%v queue=%#v", processed, err, queue)
	}
}

func validLifecycleTestScope() LifecycleScope {
	return LifecycleScope{
		DeploymentID: lifecycleDeployment, TenantID: lifecycleTenant,
		ActorID: lifecycleActor, RequestID: lifecycleRequest,
	}
}
