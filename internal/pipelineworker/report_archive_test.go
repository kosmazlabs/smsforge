package pipelineworker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kosmazlabs/smsforge/internal/archive"
	"github.com/kosmazlabs/smsforge/internal/objectstore/s3"
	"github.com/kosmazlabs/smsforge/internal/platform/config"
	"github.com/kosmazlabs/smsforge/internal/platform/service"
	"github.com/kosmazlabs/smsforge/internal/reporting"
)

const (
	artifactTenant = "40000000-0000-4000-8000-00000000000a"
	artifactObject = "a4700000-0000-4000-8000-000000000130"
)

func TestReportArchiveModesAndInactiveSitesFailClosed(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"report", "archive"} {
		candidate := config.Config{
			Service: service.PipelineWorker, WorkerMode: mode,
			Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary,
		}
		if err := validateReportArchiveWorker(candidate); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		candidate.SiteRole = config.SiteRoleWarmStandby
		if err := validateReportArchiveWorker(candidate); !errors.Is(err, ErrInactiveSite) {
			t.Fatalf("%s warm standby error=%v", mode, err)
		}
	}
	invalid := config.Config{
		Service: service.PipelineWorker, WorkerMode: "routing",
		Environment: config.EnvironmentProductionPrimary, SiteRole: config.SiteRolePrimary,
	}
	if err := validateReportArchiveWorker(invalid); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatalf("unsupported mode error=%v", err)
	}
}

func TestProductionReportArchivePortsFailBeforeDatabase(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"report", "archive"} {
		loaded := config.Config{
			Service: service.PipelineWorker, WorkerMode: mode,
			Environment: config.EnvironmentStaging, SiteRole: config.SiteRolePrimary,
			DeploymentID:  "30000000-0000-4000-8000-000000000001",
			ClickHouseDSN: "https://clickhouse.data.svc.cluster.local:8443/sms",
		}
		_, err := buildReportArchive(context.Background(), loaded, ReportArchivePorts{},
			func(key string) (string, bool) {
				if key == "PIPELINE_WORKER_ACTOR_ID" {
					return "95000000-0000-4000-8000-00000000000a", true
				}
				return "", false
			})
		if !errors.Is(err, ErrReportArchiveSecurityPorts) {
			t.Fatalf("%s missing ports error=%v", mode, err)
		}
	}
}

func TestReportClickHouseCompositionUsesRealHTTPByDefault(t *testing.T) {
	t.Parallel()
	local := config.Config{
		Environment:   config.EnvironmentLocal,
		ClickHouseDSN: "http://sms:local-password@clickhouse:8123/sms",
	}
	sink, owned, err := configureReportClickHouse(local, nil, time.Now)
	if err != nil || owned == nil || sink != owned {
		t.Fatalf("local ClickHouse composition = %#v %#v, err=%v", sink, owned, err)
	}
	owned.Close()

	production := config.Config{
		Environment:   config.EnvironmentProductionPrimary,
		ClickHouseDSN: "https://sms:projected-password@clickhouse.data.svc.cluster.local:8443/sms",
	}
	sink, owned, err = configureReportClickHouse(production, nil, time.Now)
	if err != nil || owned == nil || sink != owned {
		t.Fatalf("production ClickHouse composition = %#v %#v, err=%v", sink, owned, err)
	}
	owned.Close()

	invalid := local
	invalid.ClickHouseDSN = "clickhouse://sms:secret@clickhouse:9000/sms"
	if _, _, err := configureReportClickHouse(invalid, nil, time.Now); !errors.Is(err, ErrReportArchiveConfig) ||
		strings.Contains(err.Error(), "secret") {
		t.Fatalf("native DSN fail-closed error=%v", err)
	}

	fake, err := reporting.NewFakeClickHouse("local", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	sink, owned, err = configureReportClickHouse(local, fake, time.Now)
	if err != nil || sink != fake || owned != nil {
		t.Fatalf("explicit local fake = %#v %#v, err=%v", sink, owned, err)
	}
	if _, _, err := configureReportClickHouse(production, fake, time.Now); !errors.Is(err, ErrReportArchiveSecurityPorts) {
		t.Fatalf("production fake error=%v", err)
	}
	if _, _, err := configureReportClickHouse(local, nil, nil); !errors.Is(err, ErrReportArchiveConfig) {
		t.Fatalf("nil clock error=%v", err)
	}
}
func TestLocalS3ArtifactsBindReportAndWORMHeaders(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	requests := make(chan *http.Request, 2)
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(io.LimitReader(request.Body, 1<<20))
		if err != nil {
			http.Error(writer, "read", http.StatusBadRequest)
			return
		}
		clone := request.Clone(context.Background())
		clone.Body = io.NopCloser(strings.NewReader(string(body)))
		requests <- clone
		writer.Header().Set("X-Amz-Version-Id", "immutable-version-0001")
		writer.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	serverURL := server.URL
	endpoint, _ := url.Parse(serverURL)
	client, err := s3.New(s3.Config{
		Endpoint: serverURL, Region: "local", AccessKeyID: "fixture-access",
		SecretAccessKey: "fixture-secret-value-32-bytes-long", AllowedHosts: []string{endpoint.Hostname()},
		PathStyle: true, AllowPrivateIPs: true, HTTPTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The production transport keeps its rebinding-resistant resolver and
	// rejects loopback even when private endpoints are enabled. This test-only
	// client is already bound to httptest and replaces only its dial function so
	// the unit gate remains hermetic under Docker --network none.
	transport, ok := client.HTTPClient().Transport.(*http.Transport)
	if !ok {
		t.Fatal("unexpected S3 HTTP transport")
	}
	transport.DialContext = (&net.Dialer{Timeout: time.Second}).DialContext
	store := &localS3Artifacts{client: client, endpoint: serverURL, now: func() time.Time { return now }}
	defer store.Close()

	reportBody := []byte("currency,amount_minor\r\nTRY,25\r\n")
	reportHash := sha256.Sum256(reportBody)
	if _, err := store.Put(context.Background(), reporting.GeneratedArtifact{
		ObjectID: artifactObject, TenantID: artifactTenant, Bucket: "exports",
		Category: "report-export", ContentType: "text/csv", Body: reportBody,
		ContentHash: reportHash,
	}); err != nil {
		t.Fatal(err)
	}
	reportRequest := <-requests
	if reportRequest.URL.Path != "/exports/"+artifactTenant+"/report-export/"+artifactObject ||
		reportRequest.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(reportHash[:]) ||
		reportRequest.Header.Get("X-Amz-Sdk-Checksum-Algorithm") != "" ||
		strings.Contains(reportRequest.URL.Query().Get("X-Amz-SignedHeaders"), "x-amz-sdk-checksum-algorithm") ||
		reportRequest.Header.Get("X-Amz-Object-Lock-Mode") != "" {
		t.Fatalf("report request policy mismatch: %s %#v", reportRequest.URL.Path, reportRequest.Header)
	}

	wormBody := []byte(`{"schema":"sms.audit.manifest.v1"}`)
	wormHash := sha256.Sum256(wormBody)
	retention := now.AddDate(3, 0, 2)
	proof, err := store.PutWORM(context.Background(), archive.WORMArtifact{
		TenantID: artifactTenant, ObjectID: artifactObject, Body: wormBody,
		ContentHash: wormHash, ContentType: "application/json",
		RetentionUntil: retention, LegalHold: true,
		EncryptionMetadata: json.RawMessage(`{"mode":"local_fixture"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	wormRequest := <-requests
	if wormRequest.URL.Path != "/audit-evidence/"+artifactTenant+"/audit-manifest/"+artifactObject ||
		wormRequest.Header.Get("X-Amz-Sdk-Checksum-Algorithm") != "SHA256" ||
		wormRequest.Header.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" ||
		wormRequest.Header.Get("X-Amz-Object-Lock-Legal-Hold") != "ON" ||
		wormRequest.Header.Get("X-Amz-Object-Lock-Retain-Until-Date") != retention.Format(time.RFC3339) ||
		proof.VersionTokenHash == ([sha256.Size]byte{}) || proof.KMSProtected {
		t.Fatalf("WORM request/proof policy mismatch: %#v %#v", wormRequest.Header, proof)
	}
	wormSignedHeaders := wormRequest.URL.Query().Get("X-Amz-SignedHeaders")
	for _, name := range []string{"x-amz-checksum-sha256", "x-amz-sdk-checksum-algorithm",
		"x-amz-object-lock-mode", "x-amz-object-lock-retain-until-date",
		"x-amz-object-lock-legal-hold"} {
		if !strings.Contains(wormSignedHeaders, name) {
			t.Fatalf("WORM header %s was not signed: %s", name, wormSignedHeaders)
		}
	}
}
