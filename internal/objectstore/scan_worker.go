package objectstore

import (
	"context"
	"errors"
	"regexp"
	"time"
)

var ErrInvalidWorker = errors.New("objectstore: invalid scan worker configuration")

var workerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type ScanClaim struct {
	Object     Object
	LeaseToken string
	Attempt    int
}

type ScanQueue interface {
	Claim(context.Context, string, string, time.Duration) (ScanClaim, bool, error)
	Complete(context.Context, string, string, ScanClaim, ScanResult, bool, time.Duration, int) error
}

type ScanWorkerOptions struct {
	WorkerID       string
	ActorID        string
	Lease          time.Duration
	MaxAttempts    int
	ActiveDelay    time.Duration
	IdleDelay      time.Duration
	ErrorDelay     time.Duration
	CleanupTimeout time.Duration
}

type ScanWorker struct {
	queue          ScanQueue
	scanner        MalwareScanner
	workerID       string
	actorID        string
	lease          time.Duration
	maxAttempts    int
	activeDelay    time.Duration
	idleDelay      time.Duration
	errorDelay     time.Duration
	cleanupTimeout time.Duration
}

func NewScanWorker(
	queue ScanQueue,
	scanner MalwareScanner,
	options ScanWorkerOptions,
) (*ScanWorker, error) {
	applyScanWorkerDefaults(&options)
	if queue == nil || scanner == nil || !workerNamePattern.MatchString(options.WorkerID) ||
		!uuidPattern.MatchString(options.ActorID) || options.Lease < 5*time.Second ||
		options.Lease > 10*time.Minute || options.MaxAttempts < 1 || options.MaxAttempts > 20 ||
		options.ActiveDelay < time.Millisecond || options.ActiveDelay > time.Second ||
		options.IdleDelay < options.ActiveDelay || options.IdleDelay > time.Minute ||
		options.ErrorDelay < options.ActiveDelay || options.ErrorDelay > time.Minute ||
		options.CleanupTimeout < 100*time.Millisecond || options.CleanupTimeout > 10*time.Second {
		return nil, ErrInvalidWorker
	}
	return &ScanWorker{
		queue: queue, scanner: scanner, workerID: options.WorkerID,
		actorID: options.ActorID, lease: options.Lease, maxAttempts: options.MaxAttempts,
		activeDelay: options.ActiveDelay, idleDelay: options.IdleDelay,
		errorDelay: options.ErrorDelay, cleanupTimeout: options.CleanupTimeout,
	}, nil
}

func (worker *ScanWorker) Run(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return ErrInvalidWorker
	}
	for {
		processed, err := worker.RunOnce(ctx)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		delay := worker.idleDelay
		if err != nil {
			delay = worker.errorDelay
		} else if processed {
			delay = worker.activeDelay
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (worker *ScanWorker) RunOnce(ctx context.Context) (bool, error) {
	if worker == nil || worker.queue == nil || worker.scanner == nil || ctx == nil {
		return false, ErrInvalidWorker
	}
	claim, found, err := worker.queue.Claim(ctx, worker.workerID, worker.actorID, worker.lease)
	if err != nil || !found {
		return false, err
	}
	if !validClaim(claim) {
		return true, ErrInvalidWorker
	}
	result, scanErr := worker.scanner.Scan(ctx, claim.Object)
	if ctxErr := ctx.Err(); ctxErr != nil {
		// Do not mutate evidence after cancellation. The bounded lease makes the
		// claim recoverable by another worker.
		return true, ctxErr
	}
	retryable := scanErr != nil && retryableScanResult(result)
	retryAfter := worker.retryDelay(claim.Attempt)
	cleanupContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), worker.cleanupTimeout)
	defer cancel()
	if err := worker.queue.Complete(
		cleanupContext, worker.workerID, worker.actorID, claim, result,
		retryable, retryAfter, worker.maxAttempts,
	); err != nil {
		return true, err
	}
	return true, nil
}

func validClaim(claim ScanClaim) bool {
	parsed, err := ParseKey(claim.Object.Key)
	return err == nil && parsed.ObjectID == claim.Object.ID &&
		parsed.TenantID == claim.Object.TenantID &&
		ValidMediaObjectMetadata(claim.Object.Bucket, parsed.Category, claim.Object.DeclaredMIME, claim.Object.DetectedMIME) && uuidPattern.MatchString(claim.LeaseToken) &&
		claim.Attempt >= 1 && claim.Attempt <= 20 && claim.Object.State == "quarantined" &&
		claim.Object.ScanStatus == "pending" && claim.Object.SizeBytes >= 1 &&
		!zeroContentHash(claim.Object.ContentHash)
}

func retryableScanResult(result ScanResult) bool {
	if result.Status != "error" {
		return false
	}
	switch result.ResultCode {
	case "source_unavailable", "transport_error", "scan_timeout", "engine_error":
		return true
	default:
		return false
	}
}

func (worker *ScanWorker) retryDelay(attempt int) time.Duration {
	shift := attempt - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 8 {
		shift = 8
	}
	delay := time.Second << shift
	if delay > time.Hour {
		return time.Hour
	}
	return delay
}

func applyScanWorkerDefaults(options *ScanWorkerOptions) {
	if options.Lease == 0 {
		options.Lease = 3 * time.Minute
	}
	if options.MaxAttempts == 0 {
		options.MaxAttempts = 5
	}
	if options.ActiveDelay == 0 {
		options.ActiveDelay = 25 * time.Millisecond
	}
	if options.IdleDelay == 0 {
		options.IdleDelay = 500 * time.Millisecond
	}
	if options.ErrorDelay == 0 {
		options.ErrorDelay = time.Second
	}
	if options.CleanupTimeout == 0 {
		options.CleanupTimeout = 3 * time.Second
	}
}
