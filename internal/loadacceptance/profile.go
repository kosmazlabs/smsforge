// Package loadacceptance implements the fail-closed Phase 8 HTTP load driver.
// It deliberately cannot produce an acceptance PASS: authoritative store
// reconciliation and the companion scenarios are separate evidence gates.
package loadacceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	SupportedSchemaVersion = 2
	RateUnit               = "accepted_segments_per_second"
	DefaultEndpoint        = "http://api.sms.localhost:8080/v1/messages"
	DefaultTenantID        = "40000000-0000-4000-8000-00000000000a"
	DefaultBrandID         = "80000000-0000-4000-8000-000000000001"
	DefaultHeaderID        = "81000000-0000-4000-8000-000000000001"

	RemoteAuthorization = "I_AUTHORIZE_PHASE8_SYNTHETIC_LOAD_TO_THIS_REMOTE_HTTPS_ENDPOINT"
	PlanAuthorization   = "I_AUTHORIZE_THE_FULL_PHASE8_PLAN_FOR_THIS_IMMUTABLE_RELEASE"
)

var (
	ErrInvalidProfile = errors.New("phase8 load: invalid profile")
	ErrUnsupportedMix = errors.New("phase8 load: required server-owned lane is unavailable")
	hex40Pattern      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hex64Pattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type ProfileDocument struct {
	SchemaVersion      int                   `json:"schema_version"`
	RateUnit           string                `json:"rate_unit"`
	RequestContract    RequestContract       `json:"request_contract"`
	DriverContract     DriverContract        `json:"driver_contract"`
	TrafficMix         TrafficMix            `json:"traffic_mix"`
	Profiles           map[string]RunProfile `json:"profiles"`
	CompanionScenarios json.RawMessage       `json:"companion_scenarios"`
}

type RequestContract struct {
	Endpoint                string `json:"endpoint"`
	MaxRecipientsPerRequest int    `json:"max_recipients_per_request"`
	CredentialSource        string `json:"credential_source"`
	Idempotency             string `json:"idempotency"`
}

type DriverContract struct {
	DefaultProfile          string                  `json:"default_profile"`
	DefaultEndpoint         string                  `json:"default_endpoint"`
	AcceptedSegmentSource   string                  `json:"accepted_segment_source"`
	RemoteAuthorization     string                  `json:"remote_authorization"`
	PlanAuthorization       string                  `json:"plan_authorization"`
	PlanIdentityFields      []string                `json:"plan_identity_fields"`
	AuthoritativeLanes      map[string]LaneContract `json:"authoritative_lanes"`
	FullPassPolicy          string                  `json:"full_pass_policy"`
	RetryableConditions     []string                `json:"retryable_conditions"`
	EvidenceForbiddenFields []string                `json:"evidence_forbidden_fields"`
}

type LaneContract struct {
	Endpoint           string `json:"endpoint"`
	ServerWorkflow     string `json:"server_workflow"`
	AuthoritativeClass string `json:"authoritative_class"`
	Implemented        bool   `json:"implemented"`
}

type TrafficMix struct {
	MessageClassPercent map[string]int `json:"message_class_percent"`
	PayloadVariants     []string       `json:"payload_variants"`
	RecipientData       string         `json:"recipient_data"`
}

type RunProfile struct {
	AcceptanceEvidence bool     `json:"acceptance_evidence"`
	RequiredLanes      []string `json:"required_lanes"`
	Phases             []Phase  `json:"phases"`
}

type Phase struct {
	Name                          string  `json:"name"`
	DurationSeconds               int     `json:"duration_seconds"`
	RampFromSegmentsPerSecond     float64 `json:"ramp_from_segments_per_second,omitempty"`
	TargetSegmentsPerSecond       float64 `json:"target_segments_per_second"`
	MaxInFlightRequests           int     `json:"max_in_flight_requests"`
	NPlusOneRequired              bool    `json:"n_plus_one_required,omitempty"`
	ControlledBackpressureAllowed bool    `json:"controlled_backpressure_allowed,omitempty"`
	RecoveryMeasurementRequired   bool    `json:"recovery_measurement_required,omitempty"`
}

type ReleaseIdentity struct {
	SourceRevision            string
	MigrationReleaseSHA256    string
	ImageSetSHA256            string
	DeploymentManifestSHA256  string
	EnvironmentManifestSHA256 string
	DriverSourceSHA256        string
}

func LoadProfile(path string) (ProfileDocument, string, error) {
	if path == "" || strings.ContainsAny(path, "\x00\r\n") {
		return ProfileDocument{}, "", ErrInvalidProfile
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return ProfileDocument{}, "", fmt.Errorf("%w: profile cannot be read", ErrInvalidProfile)
	}
	if len(encoded) == 0 || len(encoded) > 1<<20 {
		return ProfileDocument{}, "", ErrInvalidProfile
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var document ProfileDocument
	if err := decoder.Decode(&document); err != nil {
		return ProfileDocument{}, "", fmt.Errorf("%w: malformed JSON", ErrInvalidProfile)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return ProfileDocument{}, "", fmt.Errorf("%w: trailing JSON value", ErrInvalidProfile)
	}
	if err := document.Validate(); err != nil {
		return ProfileDocument{}, "", err
	}
	digest := sha256.Sum256(encoded)
	return document, hex.EncodeToString(digest[:]), nil
}

func (document ProfileDocument) Validate() error {
	if document.SchemaVersion != SupportedSchemaVersion || document.RateUnit != RateUnit ||
		document.RequestContract.Endpoint != "POST /v1/messages" ||
		document.RequestContract.MaxRecipientsPerRequest != 1000 ||
		document.DriverContract.DefaultProfile != "preflight" ||
		document.DriverContract.DefaultEndpoint != DefaultEndpoint ||
		document.DriverContract.RemoteAuthorization != RemoteAuthorization ||
		document.DriverContract.PlanAuthorization != PlanAuthorization ||
		!strings.Contains(document.RequestContract.CredentialSource, "mode-0600 file") ||
		!strings.Contains(document.RequestContract.CredentialSource, "never a CLI argument") ||
		!strings.Contains(document.RequestContract.Idempotency, "retries reuse the exact key and body") ||
		!strings.Contains(document.DriverContract.AcceptedSegmentSource, "response.items[].segments") ||
		!strings.Contains(document.DriverContract.FullPassPolicy, "impossible") {
		return ErrInvalidProfile
	}
	if !exactStrings(document.DriverContract.PlanIdentityFields, []string{
		"source_revision", "migration_release_sha256", "image_set_sha256",
		"deployment_manifest_sha256", "environment_manifest_sha256", "driver_source_sha256",
	}) || !exactStrings(document.DriverContract.RetryableConditions, []string{"network_error", "http_429", "http_503"}) {
		return ErrInvalidProfile
	}
	for _, forbidden := range []string{"credential", "token", "password", "message_body", "msisdn", "provider_payload"} {
		if !contains(document.DriverContract.EvidenceForbiddenFields, forbidden) {
			return ErrInvalidProfile
		}
	}
	commercial, ok := document.DriverContract.AuthoritativeLanes["commercial"]
	if !ok || !commercial.Implemented || commercial.Endpoint != "POST /v1/messages" ||
		commercial.ServerWorkflow != "general" || commercial.AuthoritativeClass != "commercial" {
		return ErrInvalidProfile
	}
	for _, name := range []string{"transactional", "otp"} {
		lane, exists := document.DriverContract.AuthoritativeLanes[name]
		if !exists || lane.Implemented || lane.Endpoint != "UNAVAILABLE" || lane.ServerWorkflow != "UNAVAILABLE" {
			return ErrInvalidProfile
		}
	}
	if !exactClassMix(document.TrafficMix.MessageClassPercent) ||
		!exactStrings(document.TrafficMix.PayloadVariants, []string{
			"gsm7_single", "gsm7_multipart", "ucs2_single", "ucs2_multipart",
		}) {
		return ErrInvalidProfile
	}
	preflight, ok := document.Profiles["preflight"]
	if !ok || preflight.AcceptanceEvidence || !exactStrings(preflight.RequiredLanes, []string{"commercial"}) || len(preflight.Phases) != 1 {
		return ErrInvalidProfile
	}
	if phase := preflight.Phases[0]; phase.Name != "preflight" || phase.DurationSeconds != 10 ||
		phase.TargetSegmentsPerSecond != 100 || phase.RampFromSegmentsPerSecond != 0 || phase.MaxInFlightRequests != 32 {
		return ErrInvalidProfile
	}
	plan, ok := document.Profiles["plan"]
	if !ok || !plan.AcceptanceEvidence ||
		!exactStrings(plan.RequiredLanes, []string{"commercial", "transactional", "otp"}) || len(plan.Phases) != 3 {
		return ErrInvalidProfile
	}
	warmup, sustained, peak := plan.Phases[0], plan.Phases[1], plan.Phases[2]
	if warmup.Name != "warmup" || warmup.DurationSeconds != 900 || warmup.RampFromSegmentsPerSecond != 300 ||
		warmup.TargetSegmentsPerSecond != 3000 || warmup.MaxInFlightRequests != 512 ||
		sustained.Name != "sustained" || sustained.DurationSeconds != 7200 || sustained.TargetSegmentsPerSecond != 3000 ||
		sustained.MaxInFlightRequests != 512 || !sustained.NPlusOneRequired ||
		peak.Name != "peak" || peak.DurationSeconds != 600 || peak.TargetSegmentsPerSecond != 8000 ||
		peak.MaxInFlightRequests != 1024 || !peak.ControlledBackpressureAllowed || !peak.RecoveryMeasurementRequired {
		return ErrInvalidProfile
	}
	for name, profile := range document.Profiles {
		if name != "preflight" && name != "plan" {
			return ErrInvalidProfile
		}
		for _, phase := range profile.Phases {
			if phase.Name == "" || phase.DurationSeconds < 1 || phase.TargetSegmentsPerSecond <= 0 ||
				phase.MaxInFlightRequests < 1 || phase.MaxInFlightRequests > 4096 ||
				phase.RampFromSegmentsPerSecond < 0 || phase.RampFromSegmentsPerSecond > phase.TargetSegmentsPerSecond {
				return ErrInvalidProfile
			}
		}
	}
	return nil
}

func (document ProfileDocument) Select(name, authorization string, identity ReleaseIdentity) (RunProfile, error) {
	profile, ok := document.Profiles[name]
	if !ok {
		return RunProfile{}, ErrInvalidProfile
	}
	if name == "plan" {
		if authorization != PlanAuthorization || !identity.valid() {
			return RunProfile{}, fmt.Errorf("%w: plan authorization or immutable identity is missing", ErrInvalidProfile)
		}
	} else if authorization != "" || !identity.empty() {
		return RunProfile{}, fmt.Errorf("%w: plan-only input supplied to preflight", ErrInvalidProfile)
	}
	for _, laneName := range profile.RequiredLanes {
		lane, exists := document.DriverContract.AuthoritativeLanes[laneName]
		if !exists || !lane.Implemented {
			return RunProfile{}, fmt.Errorf("%w: %s", ErrUnsupportedMix, laneName)
		}
	}
	return profile, nil
}

func (identity ReleaseIdentity) valid() bool {
	return hex40Pattern.MatchString(identity.SourceRevision) &&
		hex64Pattern.MatchString(identity.MigrationReleaseSHA256) &&
		hex64Pattern.MatchString(identity.ImageSetSHA256) &&
		hex64Pattern.MatchString(identity.DeploymentManifestSHA256) &&
		hex64Pattern.MatchString(identity.EnvironmentManifestSHA256) &&
		hex64Pattern.MatchString(identity.DriverSourceSHA256)
}

func (identity ReleaseIdentity) empty() bool {
	return identity == (ReleaseIdentity{})
}

func exactClassMix(classes map[string]int) bool {
	return len(classes) == 3 && classes["commercial"] == 60 && classes["transactional"] == 30 && classes["otp"] == 10
}

func exactStrings(actual, expected []string) bool {
	if len(actual) != len(expected) {
		return false
	}
	left, right := append([]string(nil), actual...), append([]string(nil), expected...)
	sort.Strings(left)
	sort.Strings(right)
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
