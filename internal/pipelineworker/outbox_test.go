package pipelineworker

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
)

func TestOutboxWorkerModeAndSiteRoleFailClosed(t *testing.T) {
	t.Parallel()
	base := config.Config{Service: service.PipelineWorker, WorkerMode: "outbox",
		Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary}
	if err := validateOutboxWorker(base); err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		mutate func(*config.Config)
		want   error
	}{
		{func(candidate *config.Config) { candidate.WorkerMode = "routing" }, ErrUnsupportedMode},
		{func(candidate *config.Config) { candidate.Service = service.MessageAPI }, ErrUnsupportedMode},
		{func(candidate *config.Config) { candidate.SiteRole = config.SiteRoleWarmStandby }, ErrInactiveSite},
		{func(candidate *config.Config) {
			candidate.Environment = config.EnvironmentProductionDR
			candidate.SiteRole = config.SiteRolePrimary
		}, ErrInactiveSite},
		{func(candidate *config.Config) {
			candidate.Environment = config.EnvironmentRestore
			candidate.SiteRole = config.SiteRolePrimary
		}, ErrInactiveSite},
	}
	for index, test := range mutations {
		candidate := base
		test.mutate(&candidate)
		if err := validateOutboxWorker(candidate); !errors.Is(err, test.want) {
			t.Errorf("case %d error = %v, want %v", index, err, test.want)
		}
	}
}

type outboxWorkerTestIDs struct {
	value string
	err   error
	calls int
}

func (ids *outboxWorkerTestIDs) NewID() (string, error) {
	ids.calls++
	return ids.value, ids.err
}

func outboxWorkerLookup(values map[string]string) config.LookupEnv {
	return func(key string) (string, bool) {
		value, found := values[key]
		return value, found
	}
}

func TestOutboxWorkerRuntimeUsesExplicitCanonicalPodUID(t *testing.T) {
	t.Parallel()
	const podUID = "a1000000-0000-4000-8000-000000000001"
	loaded := config.Config{Environment: config.EnvironmentProductionPrimary}
	ids := &outboxWorkerTestIDs{value: "a1000000-0000-4000-8000-000000000099"}
	runtime, err := loadOutboxWorkerRuntime(loaded, outboxWorkerLookup(map[string]string{
		outboxWorkerInstanceIDEnvironment: podUID,
	}), ids)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.instanceID != podUID || runtime.workerID() != "outbox:"+podUID || ids.calls != 0 {
		t.Fatalf("runtime=%#v workerID=%q generator calls=%d", runtime, runtime.workerID(), ids.calls)
	}
}

func TestOutboxWorkerRuntimeFailsClosedWithoutTrustedNonLocalIdentity(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		environment string
		values      map[string]string
	}{
		{name: "production missing", environment: config.EnvironmentProductionPrimary, values: map[string]string{}},
		{name: "staging missing", environment: config.EnvironmentStaging, values: map[string]string{}},
		{name: "empty", environment: config.EnvironmentProductionPrimary, values: map[string]string{outboxWorkerInstanceIDEnvironment: ""}},
		{name: "uppercase", environment: config.EnvironmentProductionPrimary, values: map[string]string{outboxWorkerInstanceIDEnvironment: "A1000000-0000-4000-8000-000000000001"}},
		{name: "arbitrary", environment: config.EnvironmentProductionPrimary, values: map[string]string{outboxWorkerInstanceIDEnvironment: "tenant-a"}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ids := &outboxWorkerTestIDs{value: "a1000000-0000-4000-8000-000000000099"}
			_, err := loadOutboxWorkerRuntime(
				config.Config{Environment: test.environment},
				outboxWorkerLookup(test.values),
				ids,
			)
			if !errors.Is(err, ErrOutboxWorkerIdentity) || ids.calls != 0 {
				t.Fatalf("error=%v generator calls=%d", err, ids.calls)
			}
		})
	}
}

func TestOutboxWorkerRuntimeGeneratesDistinctLocalProcessIdentities(t *testing.T) {
	t.Parallel()
	loaded := config.Config{Environment: config.EnvironmentLocal}
	firstIDs := &outboxWorkerTestIDs{value: "a1000000-0000-4000-8000-000000000001"}
	secondIDs := &outboxWorkerTestIDs{value: "a1000000-0000-4000-8000-000000000002"}
	first, firstErr := loadOutboxWorkerRuntime(loaded, outboxWorkerLookup(map[string]string{}), firstIDs)
	second, secondErr := loadOutboxWorkerRuntime(loaded, outboxWorkerLookup(map[string]string{}), secondIDs)
	if firstErr != nil || secondErr != nil {
		t.Fatalf("first error=%v second error=%v", firstErr, secondErr)
	}
	if first.workerID() == second.workerID() || firstIDs.calls != 1 || secondIDs.calls != 1 {
		t.Fatalf("first=%q second=%q generator calls=%d/%d",
			first.workerID(), second.workerID(), firstIDs.calls, secondIDs.calls)
	}

	generationFailure := errors.New("entropy unavailable")
	_, err := loadOutboxWorkerRuntime(
		loaded,
		outboxWorkerLookup(map[string]string{}),
		&outboxWorkerTestIDs{err: generationFailure},
	)
	if !errors.Is(err, ErrOutboxWorkerIdentity) || !errors.Is(err, generationFailure) {
		t.Fatalf("generation error=%v", err)
	}
}

func TestCryptoIDsAreCanonicalUniqueV4(t *testing.T) {
	t.Parallel()
	pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := make(map[string]struct{}, 100)
	for index := 0; index < 100; index++ {
		value, err := (cryptoIDs{}).NewID()
		if err != nil {
			t.Fatal(err)
		}
		if !pattern.MatchString(value) {
			t.Fatalf("ID = %q", value)
		}
		if _, duplicate := seen[value]; duplicate {
			t.Fatalf("duplicate ID = %q", value)
		}
		seen[value] = struct{}{}
	}
}

func TestRetryBackoffIsExponentialAndCapped(t *testing.T) {
	t.Parallel()
	backoff := retryBackoff{base: time.Second, maximum: 8 * time.Second}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second}
	for index, expected := range want {
		if got := backoff.Delay(index + 1); got != expected {
			t.Errorf("attempt %d = %v, want %v", index+1, got, expected)
		}
	}
}

type controlledPing struct {
	started chan<- struct{}
	release <-chan struct{}
	err     error
	once    sync.Once
}

func (ping *controlledPing) Ping(ctx context.Context) error {
	ping.once.Do(func() { ping.started <- struct{}{} })
	select {
	case <-ping.release:
		return ping.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestReadinessChecksDependenciesConcurrentlyAndFailsClosed(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	first := &controlledPing{started: started, release: release}
	second := &controlledPing{started: started, release: release}
	done := make(chan error, 1)
	go func() { done <- dependenciesReady(context.Background(), first, second) }()
	for index := 0; index < 2; index++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("readiness dependencies did not start concurrently")
		}
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	failureRelease := make(chan struct{})
	close(failureRelease)
	if err := dependenciesReady(context.Background(),
		&controlledPing{started: make(chan struct{}, 1), release: failureRelease, err: errors.New("sensitive db diagnostic")}); !errors.Is(err, ErrReadiness) || err.Error() != ErrReadiness.Error() {
		t.Fatalf("readiness failure = %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := dependenciesReady(canceled, first); !errors.Is(err, ErrReadiness) {
		t.Fatalf("canceled readiness = %v", err)
	}
}
