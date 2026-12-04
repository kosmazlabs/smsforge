package loadacceptance

import (
	"encoding/json"
	"math"
	"sort"
	"sync"
	"time"
)

const latencyBucketCount = 160

type Evidence struct {
	SchemaVersion           int               `json:"schema_version"`
	EvidenceState           string            `json:"evidence_state"`
	OverallResult           string            `json:"overall_result"`
	AcceptancePass          bool              `json:"acceptance_pass"`
	RunID                   string            `json:"run_id"`
	Profile                 string            `json:"profile"`
	ProfileSHA256           string            `json:"profile_sha256"`
	RateUnit                string            `json:"rate_unit"`
	EndpointClass           string            `json:"endpoint_class"`
	EndpointPath            string            `json:"endpoint_path"`
	CredentialSource        string            `json:"credential_source"`
	AuthoritativeLane       string            `json:"authoritative_lane"`
	AuthoritativeClassBasis string            `json:"authoritative_class_basis"`
	RecipientData           string            `json:"recipient_data"`
	StartedAt               time.Time         `json:"started_at"`
	EndedAt                 time.Time         `json:"ended_at"`
	Stages                  []StageEvidence   `json:"stages"`
	AcceptanceBlockers      []string          `json:"acceptance_blockers"`
	ReleaseIdentity         *IdentityEvidence `json:"release_identity,omitempty"`
}

type IdentityEvidence struct {
	SourceRevision            string `json:"source_revision"`
	MigrationReleaseSHA256    string `json:"migration_release_sha256"`
	ImageSetSHA256            string `json:"image_set_sha256"`
	DeploymentManifestSHA256  string `json:"deployment_manifest_sha256"`
	EnvironmentManifestSHA256 string `json:"environment_manifest_sha256"`
	DriverSourceSHA256        string `json:"driver_source_sha256"`
}

type StageEvidence struct {
	Name                          string            `json:"name"`
	ScheduledDurationSeconds      int               `json:"scheduled_duration_seconds"`
	RampFromSegmentsPerSecond     float64           `json:"ramp_from_segments_per_second,omitempty"`
	TargetSegmentsPerSecond       float64           `json:"target_segments_per_second"`
	MaxInFlightRequests           int               `json:"max_in_flight_requests"`
	BacklogCapacityRequests       int               `json:"backlog_capacity_requests"`
	StartedAt                     time.Time         `json:"started_at"`
	SchedulingEndedAt             time.Time         `json:"scheduling_ended_at"`
	HTTPDrainEndedAt              time.Time         `json:"http_drain_ended_at"`
	OfferedSegments               uint64            `json:"offered_segments"`
	SubmittedSegments             uint64            `json:"submitted_segments"`
	AuthoritativeAcceptedSegments uint64            `json:"authoritative_accepted_segments"`
	AcceptedRecipients            uint64            `json:"accepted_recipients"`
	RejectedRecipients            uint64            `json:"rejected_recipients"`
	DriverLimitedSegments         uint64            `json:"driver_limited_segments"`
	LogicalRequests               uint64            `json:"logical_requests"`
	CompletedRequests             uint64            `json:"completed_requests"`
	FailedLogicalRequests         uint64            `json:"failed_logical_requests"`
	RetryAttempts                 uint64            `json:"retry_attempts"`
	NetworkRetryAttempts          uint64            `json:"network_retry_attempts"`
	NetworkErrors                 uint64            `json:"network_errors"`
	HTTP429Attempts               uint64            `json:"http_429_attempts"`
	HTTP503Attempts               uint64            `json:"http_503_attempts"`
	ResponseContractErrors        uint64            `json:"response_contract_errors"`
	HTTPAttemptStatuses           map[string]uint64 `json:"http_attempt_statuses"`
	PayloadVariantRequests        map[string]uint64 `json:"payload_variant_requests"`
	Latency                       LatencyEvidence   `json:"logical_request_latency"`
	AcceptedSegmentsPerSecond     float64           `json:"accepted_segments_per_second"`
	HTTPInFlightDrainMilliseconds int64             `json:"http_in_flight_drain_milliseconds"`
	RecoveryScope                 string            `json:"recovery_scope"`
}

type LatencyEvidence struct {
	Samples                   uint64  `json:"samples"`
	P50MillisecondsUpperBound float64 `json:"p50_milliseconds_upper_bound"`
	P95MillisecondsUpperBound float64 `json:"p95_milliseconds_upper_bound"`
	P99MillisecondsUpperBound float64 `json:"p99_milliseconds_upper_bound"`
}

func (evidence Evidence) Marshal() ([]byte, error) {
	return json.MarshalIndent(evidence, "", "  ")
}

type latencyHistogram struct {
	counts [latencyBucketCount]uint64
	total  uint64
}

func (histogram *latencyHistogram) Observe(duration time.Duration) {
	milliseconds := float64(duration) / float64(time.Millisecond)
	index := latencyBucket(milliseconds)
	histogram.counts[index]++
	histogram.total++
}

func latencyBucket(milliseconds float64) int {
	if milliseconds <= 1 {
		return 0
	}
	index := int(math.Ceil(math.Log(milliseconds) / math.Log(1.10)))
	if index < 0 {
		return 0
	}
	if index >= latencyBucketCount {
		return latencyBucketCount - 1
	}
	return index
}

func latencyUpperBound(index int) float64 {
	if index <= 0 {
		return 1
	}
	return math.Pow(1.10, float64(index))
}

func (histogram latencyHistogram) evidence() LatencyEvidence {
	return LatencyEvidence{
		Samples:                   histogram.total,
		P50MillisecondsUpperBound: histogram.quantile(0.50),
		P95MillisecondsUpperBound: histogram.quantile(0.95),
		P99MillisecondsUpperBound: histogram.quantile(0.99),
	}
}

func (histogram latencyHistogram) quantile(value float64) float64 {
	if histogram.total == 0 {
		return 0
	}
	wanted := uint64(math.Ceil(float64(histogram.total) * value))
	var seen uint64
	for index, count := range histogram.counts {
		seen += count
		if seen >= wanted {
			return math.Round(latencyUpperBound(index)*1000) / 1000
		}
	}
	return math.Round(latencyUpperBound(latencyBucketCount-1)*1000) / 1000
}

type stageAccumulator struct {
	mu                 sync.Mutex
	offered            uint64
	submitted          uint64
	acceptedSegments   uint64
	acceptedRecipients uint64
	rejectedRecipients uint64
	driverLimited      uint64
	logicalRequests    uint64
	completedRequests  uint64
	failedRequests     uint64
	retryAttempts      uint64
	networkRetries     uint64
	networkErrors      uint64
	http429            uint64
	http503            uint64
	contractErrors     uint64
	statuses           map[string]uint64
	variants           map[string]uint64
	latency            latencyHistogram
}

func newStageAccumulator() *stageAccumulator {
	return &stageAccumulator{statuses: make(map[string]uint64), variants: make(map[string]uint64)}
}

func (accumulator *stageAccumulator) offer(segments uint64, variant string, submitted bool) {
	accumulator.mu.Lock()
	defer accumulator.mu.Unlock()
	accumulator.offered += segments
	accumulator.logicalRequests++
	accumulator.variants[variant]++
	if submitted {
		accumulator.submitted += segments
	} else {
		accumulator.driverLimited += segments
		accumulator.failedRequests++
	}
}

type logicalResult struct {
	acceptedSegments   uint64
	acceptedRecipients uint64
	rejectedRecipients uint64
	retries            uint64
	networkRetries     uint64
	networkErrors      uint64
	http429            uint64
	http503            uint64
	contractError      bool
	failed             bool
	latency            time.Duration
	statuses           map[string]uint64
}

func (accumulator *stageAccumulator) add(result logicalResult) {
	accumulator.mu.Lock()
	defer accumulator.mu.Unlock()
	accumulator.completedRequests++
	accumulator.acceptedSegments += result.acceptedSegments
	accumulator.acceptedRecipients += result.acceptedRecipients
	accumulator.rejectedRecipients += result.rejectedRecipients
	accumulator.retryAttempts += result.retries
	accumulator.networkRetries += result.networkRetries
	accumulator.networkErrors += result.networkErrors
	accumulator.http429 += result.http429
	accumulator.http503 += result.http503
	if result.contractError {
		accumulator.contractErrors++
	}
	if result.failed {
		accumulator.failedRequests++
	}
	for status, count := range result.statuses {
		accumulator.statuses[status] += count
	}
	accumulator.latency.Observe(result.latency)
}

func (accumulator *stageAccumulator) snapshot(phase Phase, started, schedulingEnded, drainEnded time.Time) StageEvidence {
	accumulator.mu.Lock()
	defer accumulator.mu.Unlock()
	duration := schedulingEnded.Sub(started).Seconds()
	rate := float64(0)
	if duration > 0 {
		rate = float64(accumulator.acceptedSegments) / duration
	}
	statuses := sortedCopy(accumulator.statuses)
	variants := sortedCopy(accumulator.variants)
	drain := drainEnded.Sub(schedulingEnded)
	if drain < 0 {
		drain = 0
	}
	return StageEvidence{
		Name: phase.Name, ScheduledDurationSeconds: phase.DurationSeconds,
		RampFromSegmentsPerSecond: phase.RampFromSegmentsPerSecond,
		TargetSegmentsPerSecond:   phase.TargetSegmentsPerSecond,
		MaxInFlightRequests:       phase.MaxInFlightRequests, BacklogCapacityRequests: 0,
		StartedAt: started.UTC(), SchedulingEndedAt: schedulingEnded.UTC(), HTTPDrainEndedAt: drainEnded.UTC(),
		OfferedSegments: accumulator.offered, SubmittedSegments: accumulator.submitted,
		AuthoritativeAcceptedSegments: accumulator.acceptedSegments,
		AcceptedRecipients:            accumulator.acceptedRecipients, RejectedRecipients: accumulator.rejectedRecipients,
		DriverLimitedSegments: accumulator.driverLimited,
		LogicalRequests:       accumulator.logicalRequests, CompletedRequests: accumulator.completedRequests,
		FailedLogicalRequests: accumulator.failedRequests, RetryAttempts: accumulator.retryAttempts,
		NetworkRetryAttempts: accumulator.networkRetries, HTTP429Attempts: accumulator.http429,
		NetworkErrors:   accumulator.networkErrors,
		HTTP503Attempts: accumulator.http503, ResponseContractErrors: accumulator.contractErrors,
		HTTPAttemptStatuses: statuses, PayloadVariantRequests: variants, Latency: accumulator.latency.evidence(),
		AcceptedSegmentsPerSecond:     math.Round(rate*1000) / 1000,
		HTTPInFlightDrainMilliseconds: drain.Milliseconds(),
		RecoveryScope:                 "HTTP in-flight drain only; downstream queue recovery requires companion evidence",
	}
}

func sortedCopy(source map[string]uint64) map[string]uint64 {
	keys := make([]string, 0, len(source))
	for key := range source {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make(map[string]uint64, len(source))
	for _, key := range keys {
		result[key] = source[key]
	}
	return result
}
