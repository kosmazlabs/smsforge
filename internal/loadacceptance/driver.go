package loadacceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maximumResponseBytes = 8 << 20
	maximumRetries       = 3
	maximumRetryDelay    = 2 * time.Second
)

var ErrInvalidDriverConfig = errors.New("phase8 load: invalid driver configuration")

type Config struct {
	ProfileName          string
	ProfileSHA256        string
	Profile              RunProfile
	Endpoint             Endpoint
	Credential           []byte
	TenantID             string
	BrandID              string
	HeaderID             string
	RecipientsPerRequest int
	Client               *http.Client
	ReleaseIdentity      ReleaseIdentity
}

type Driver struct {
	config Config
}

func New(config Config) (*Driver, error) {
	if (config.ProfileName != "preflight" && config.ProfileName != "plan") ||
		!hex64Pattern.MatchString(config.ProfileSHA256) || len(config.Profile.Phases) == 0 ||
		config.Endpoint.URL == nil || config.Client == nil || len(config.Credential) < 32 ||
		!validUUID(config.TenantID) || !validUUID(config.BrandID) || !validUUID(config.HeaderID) ||
		config.RecipientsPerRequest < 1 || config.RecipientsPerRequest > 1000 {
		return nil, ErrInvalidDriverConfig
	}
	if (config.ProfileName == "preflight" && (config.Profile.AcceptanceEvidence || !config.ReleaseIdentity.empty())) ||
		(config.ProfileName == "plan" && (!config.Profile.AcceptanceEvidence || !config.ReleaseIdentity.valid())) {
		return nil, ErrInvalidDriverConfig
	}
	return &Driver{config: config}, nil
}

func (driver *Driver) Run(ctx context.Context) (Evidence, bool, error) {
	if driver == nil || ctx == nil || ctx.Err() != nil {
		return Evidence{}, false, ErrInvalidDriverConfig
	}
	variants, err := payloadVariants()
	if err != nil {
		return Evidence{}, false, err
	}
	recipients, err := newRecipientGenerator()
	if err != nil {
		return Evidence{}, false, ErrInvalidDriverConfig
	}
	runID, err := randomUUID()
	if err != nil {
		return Evidence{}, false, ErrInvalidDriverConfig
	}
	started := time.Now().UTC()
	evidence := Evidence{
		SchemaVersion: 1, EvidenceState: "DIAGNOSTIC_ONLY", OverallResult: "DIAGNOSTIC_FAILED",
		AcceptancePass: false, RunID: runID, Profile: driver.config.ProfileName,
		ProfileSHA256: driver.config.ProfileSHA256, RateUnit: RateUnit,
		EndpointClass: "remote_https", EndpointPath: "/v1/messages",
		CredentialSource:        "owned regular mode-0600 file; path omitted",
		AuthoritativeLane:       "commercial",
		AuthoritativeClassBasis: "server-owned WorkflowGeneral contract; requested message_class is not authority",
		RecipientData:           "synthetic +905 E.164; unique within run; blocked/RET fixture suffixes excluded",
		StartedAt:               started,
		AcceptanceBlockers: []string{
			"driver output is not authoritative store reconciliation",
			"campaign, DLR, webhook, control-plane, N+1 and downstream recovery evidence is separate",
			"reviewer approval is absent from driver output",
		},
	}
	if driver.config.Endpoint.Loopback {
		evidence.EndpointClass = "loopback"
	}
	if driver.config.ProfileName == "preflight" {
		evidence.AcceptanceBlockers = append(evidence.AcceptanceBlockers,
			"preflight duration and rate are not T39-T41 acceptance stages",
			"transactional and OTP server-owned lanes are unavailable; 60/30/10 mix was not run",
		)
	} else {
		evidence.EvidenceState = "INCOMPLETE_RECONCILIATION_REQUIRED"
		evidence.ReleaseIdentity = identityEvidence(driver.config.ReleaseIdentity)
	}

	allSuccessful := true
	variantCursor := 0
	requestSequence := uint64(0)
	for _, phase := range driver.config.Profile.Phases {
		stage, nextVariant, nextSequence, runErr := driver.runStage(
			ctx, phase, variants, variantCursor, recipients, requestSequence, runID,
		)
		variantCursor, requestSequence = nextVariant, nextSequence
		evidence.Stages = append(evidence.Stages, stage)
		if runErr != nil {
			evidence.EndedAt = time.Now().UTC()
			return evidence, false, runErr
		}
		if stage.FailedLogicalRequests > 0 || stage.ResponseContractErrors > 0 ||
			stage.DriverLimitedSegments > 0 || stage.AuthoritativeAcceptedSegments == 0 {
			allSuccessful = false
		}
	}
	evidence.EndedAt = time.Now().UTC()
	if allSuccessful {
		evidence.OverallResult = "DIAGNOSTIC_COMPLETED"
	}
	return evidence, allSuccessful, nil
}

func identityEvidence(identity ReleaseIdentity) *IdentityEvidence {
	if identity.empty() {
		return nil
	}
	return &IdentityEvidence{
		SourceRevision:            identity.SourceRevision,
		MigrationReleaseSHA256:    identity.MigrationReleaseSHA256,
		ImageSetSHA256:            identity.ImageSetSHA256,
		DeploymentManifestSHA256:  identity.DeploymentManifestSHA256,
		EnvironmentManifestSHA256: identity.EnvironmentManifestSHA256,
		DriverSourceSHA256:        identity.DriverSourceSHA256,
	}
}

func (driver *Driver) runStage(
	ctx context.Context,
	phase Phase,
	variants []payloadVariant,
	variantCursor int,
	recipients *recipientGenerator,
	requestSequence uint64,
	runID string,
) (StageEvidence, int, uint64, error) {
	started := time.Now()
	deadline := started.Add(time.Duration(phase.DurationSeconds) * time.Second)
	accumulator := newStageAccumulator()
	semaphore := make(chan struct{}, phase.MaxInFlightRequests)
	var group sync.WaitGroup
	next := started

	for {
		if err := ctx.Err(); err != nil {
			group.Wait()
			now := time.Now()
			return accumulator.snapshot(phase, started, now, now), variantCursor, requestSequence, err
		}
		variant := variants[variantCursor%len(variants)]
		offered := uint64(driver.config.RecipientsPerRequest) * uint64(variant.ExpectedSegments)
		rate := phaseRate(phase, next.Sub(started))
		interval := time.Duration(float64(time.Second) * float64(offered) / rate)
		if interval < time.Microsecond {
			interval = time.Microsecond
		}
		next = next.Add(interval)
		if next.After(deadline) {
			break
		}
		variantCursor++
		if err := waitUntil(ctx, next); err != nil {
			group.Wait()
			now := time.Now()
			return accumulator.snapshot(phase, started, now, now), variantCursor, requestSequence, err
		}
		requestSequence++
		job, err := driver.buildJob(variant, recipients, runID, requestSequence)
		if err != nil {
			group.Wait()
			now := time.Now()
			return accumulator.snapshot(phase, started, now, now), variantCursor, requestSequence, err
		}
		select {
		case semaphore <- struct{}{}:
			accumulator.offer(offered, variant.Name, true)
			group.Add(1)
			go func(current requestJob) {
				defer group.Done()
				defer func() { <-semaphore }()
				defer zero(current.body)
				accumulator.add(driver.execute(ctx, current))
			}(job)
		default:
			accumulator.offer(offered, variant.Name, false)
			zero(job.body)
		}
	}
	if err := waitUntil(ctx, deadline); err != nil {
		group.Wait()
		now := time.Now()
		return accumulator.snapshot(phase, started, now, now), variantCursor, requestSequence, err
	}
	schedulingEnded := time.Now()
	group.Wait()
	drainEnded := time.Now()
	return accumulator.snapshot(phase, started, schedulingEnded, drainEnded), variantCursor, requestSequence, nil
}

func phaseRate(phase Phase, elapsed time.Duration) float64 {
	if phase.RampFromSegmentsPerSecond <= 0 || phase.RampFromSegmentsPerSecond == phase.TargetSegmentsPerSecond {
		return phase.TargetSegmentsPerSecond
	}
	fraction := elapsed.Seconds() / float64(phase.DurationSeconds)
	if fraction < 0 {
		fraction = 0
	}
	if fraction > 1 {
		fraction = 1
	}
	return phase.RampFromSegmentsPerSecond +
		(phase.TargetSegmentsPerSecond-phase.RampFromSegmentsPerSecond)*fraction
}

func waitUntil(ctx context.Context, target time.Time) error {
	delay := time.Until(target)
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type requestJob struct {
	body           []byte
	idempotencyKey string
	requestID      string
	variant        payloadVariant
	recipientCount int
}

type requestRecipient struct {
	MSISDN string `json:"msisdn"`
}

type requestSubmission struct {
	BrandID         string             `json:"brand_id"`
	HeaderID        string             `json:"header_id"`
	MessageClass    string             `json:"message_class"`
	Body            string             `json:"body"`
	Recipients      []requestRecipient `json:"recipients"`
	DuplicatePolicy string             `json:"duplicate_policy"`
}

func (driver *Driver) buildJob(variant payloadVariant, generator *recipientGenerator, runID string, sequence uint64) (requestJob, error) {
	recipients := make([]requestRecipient, driver.config.RecipientsPerRequest)
	for index := range recipients {
		msisdn, err := generator.Next()
		if err != nil {
			return requestJob{}, err
		}
		recipients[index] = requestRecipient{MSISDN: msisdn}
	}
	body, err := json.Marshal(requestSubmission{
		BrandID: driver.config.BrandID, HeaderID: driver.config.HeaderID,
		MessageClass: "commercial", Body: variant.Body, Recipients: recipients,
		DuplicatePolicy: "prefer_no_duplicate",
	})
	for index := range recipients {
		recipients[index].MSISDN = ""
	}
	if err != nil || len(body) == 0 || len(body) > 1<<20 {
		zero(body)
		return requestJob{}, ErrInvalidDriverConfig
	}
	requestID, err := randomUUID()
	if err != nil {
		zero(body)
		return requestJob{}, ErrInvalidDriverConfig
	}
	return requestJob{
		body: body, idempotencyKey: fmt.Sprintf("phase8-%s-%012d", runID, sequence),
		requestID: requestID, variant: variant, recipientCount: len(recipients),
	}, nil
}

type responseMoney struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
}

type responseRejection struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type responseItem struct {
	Index         int                `json:"index"`
	Status        string             `json:"status"`
	MessageID     *string            `json:"message_id"`
	Encoding      *string            `json:"encoding"`
	Segments      *uint32            `json:"segments"`
	EstimatedCost *responseMoney     `json:"estimated_cost"`
	Rejection     *responseRejection `json:"rejection"`
}

type acceptanceResponse struct {
	BatchID        string         `json:"batch_id"`
	AcceptedCount  int            `json:"accepted_count"`
	RejectedCount  int            `json:"rejected_count"`
	EstimatedTotal responseMoney  `json:"estimated_total"`
	Items          []responseItem `json:"items"`
}

func (driver *Driver) execute(ctx context.Context, job requestJob) (result logicalResult) {
	result.statuses = make(map[string]uint64)
	started := time.Now()
	defer func() { result.latency = time.Since(started) }()

	for attempt := 0; attempt <= maximumRetries; attempt++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, driver.config.Endpoint.URL.String(), bytes.NewReader(job.body))
		if err != nil {
			result.failed = true
			return result
		}
		request.Header.Set("Authorization", "Bearer "+string(driver.config.Credential))
		request.Header.Set("X-Tenant-Id", driver.config.TenantID)
		request.Header.Set("Idempotency-Key", job.idempotencyKey)
		request.Header.Set("X-Request-Id", job.requestID)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", "sms-phase8-load-driver/1")

		response, requestErr := driver.config.Client.Do(request)
		if requestErr != nil {
			result.networkErrors++
			if ctx.Err() != nil || attempt == maximumRetries {
				result.failed = true
				return result
			}
			result.retries++
			result.networkRetries++
			if !waitRetry(ctx, retryDelay(attempt, "")) {
				result.failed = true
				return result
			}
			continue
		}
		status := strconv.Itoa(response.StatusCode)
		result.statuses[status]++
		if response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable {
			if response.StatusCode == http.StatusTooManyRequests {
				result.http429++
			} else {
				result.http503++
			}
			drainAndClose(response.Body)
			if attempt == maximumRetries {
				result.failed = true
				return result
			}
			result.retries++
			if !waitRetry(ctx, retryDelay(attempt, response.Header.Get("Retry-After"))) {
				result.failed = true
				return result
			}
			continue
		}
		if response.StatusCode != http.StatusAccepted {
			drainAndClose(response.Body)
			result.failed = true
			return result
		}
		accepted, rejected, segments, contractErr := decodeAcceptance(response, job)
		if contractErr != nil {
			result.failed = true
			result.contractError = true
			return result
		}
		result.acceptedRecipients = uint64(accepted)
		result.rejectedRecipients = uint64(rejected)
		result.acceptedSegments = segments
		return result
	}
	result.failed = true
	return result
}

func decodeAcceptance(response *http.Response, job requestJob) (int, int, uint64, error) {
	defer response.Body.Close()
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return 0, 0, 0, ErrInvalidDriverConfig
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, maximumResponseBytes+1))
	decoder.DisallowUnknownFields()
	var payload acceptanceResponse
	if err := decoder.Decode(&payload); err != nil {
		return 0, 0, 0, ErrInvalidDriverConfig
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return 0, 0, 0, ErrInvalidDriverConfig
	}
	if !validUUID(payload.BatchID) || payload.AcceptedCount < 0 || payload.RejectedCount < 0 ||
		payload.AcceptedCount+payload.RejectedCount != job.recipientCount || len(payload.Items) != job.recipientCount {
		return 0, 0, 0, ErrInvalidDriverConfig
	}
	seen := make([]bool, job.recipientCount)
	accepted, rejected := 0, 0
	segments := uint64(0)
	for _, item := range payload.Items {
		if item.Index < 0 || item.Index >= job.recipientCount || seen[item.Index] {
			return 0, 0, 0, ErrInvalidDriverConfig
		}
		seen[item.Index] = true
		switch item.Status {
		case "accepted":
			if item.MessageID == nil || !validUUID(*item.MessageID) || item.Encoding == nil ||
				*item.Encoding != job.variant.ExpectedEncoding || item.Segments == nil ||
				*item.Segments != job.variant.ExpectedSegments || item.EstimatedCost == nil || item.Rejection != nil {
				return 0, 0, 0, ErrInvalidDriverConfig
			}
			segments += uint64(*item.Segments)
			accepted++
		case "rejected":
			if item.MessageID != nil || item.Encoding != nil || item.Segments != nil || item.EstimatedCost != nil || item.Rejection == nil {
				return 0, 0, 0, ErrInvalidDriverConfig
			}
			rejected++
		default:
			return 0, 0, 0, ErrInvalidDriverConfig
		}
	}
	if accepted != payload.AcceptedCount || rejected != payload.RejectedCount {
		return 0, 0, 0, ErrInvalidDriverConfig
	}
	return accepted, rejected, segments, nil
}

func retryDelay(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if seconds, err := strconv.Atoi(retryAfter); err == nil && seconds >= 0 {
			delay := time.Duration(seconds) * time.Second
			if delay <= maximumRetryDelay {
				return delay
			}
		}
	}
	delay := 50 * time.Millisecond * time.Duration(1<<attempt)
	if delay > maximumRetryDelay {
		return maximumRetryDelay
	}
	return delay
}

func waitRetry(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	_ = body.Close()
}

func randomUUID() (string, error) {
	var buffer [16]byte
	if _, err := io.ReadFull(rand.Reader, buffer[:]); err != nil {
		return "", err
	}
	buffer[6] = (buffer[6] & 0x0f) | 0x40
	buffer[8] = (buffer[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(buffer[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32], nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdef", character) {
			return false
		}
	}
	return value[14] >= '1' && value[14] <= '8' && strings.ContainsRune("89ab", rune(value[19]))
}
