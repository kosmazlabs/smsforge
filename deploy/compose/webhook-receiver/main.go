package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
	"github.com/kosmazlabs/smsforge/internal/webhook"
)

const (
	listenAddress      = "127.0.0.1:18088"
	workerReadinessURL = "http://127.0.0.1:8083/health/ready"
	deliveryPath       = "/hooks/local-message"
	observationPrefix  = "/__fixture/events/"
	secretDirectory    = "/var/run/secrets/sms-platform/webhook"
	secretReference    = "secret://local/webhooks/tenant-a/message-flow-v1"
	endpointID         = "91800000-0000-4000-8000-000000000002"
	maximumEntries     = 1024
	maximumConcurrency = 16
	maximumConnections = 32
	maximumProbeBytes  = 1024
)

var (
	errCapacity = errors.New("fixture receipt capacity reached")
	errConflict = errors.New("fixture event body changed")
)

type receipt struct {
	EventID       string `json:"event_id"`
	DeliveryCount uint32 `json:"delivery_count"`
	BodySHA256    string `json:"body_sha256"`
}

type receiptState struct {
	bodySHA256    [sha256.Size]byte
	deliveryCount uint32
	pending       bool
}

type fixture struct {
	mu         sync.RWMutex
	receipts   map[string]*receiptState
	maxEntries int
	inFlight   chan struct{}
	replay     *webhook.MemoryReplayStore
	resolver   *webhook.DirectorySecretResolver
	now        func() time.Time
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

type limitedConnection struct {
	net.Conn
	once    sync.Once
	release func()
}

func (listener *limitedListener) Accept() (net.Conn, error) {
	listener.slots <- struct{}{}
	connection, err := listener.Listener.Accept()
	if err != nil {
		<-listener.slots
		return nil, err
	}
	return &limitedConnection{
		Conn: connection,
		release: func() {
			<-listener.slots
		},
	}, nil
}

func (connection *limitedConnection) Close() error {
	err := connection.Conn.Close()
	connection.once.Do(connection.release)
	return err
}

func newFixture(directory string, maxEntries int, now func() time.Time) (*fixture, error) {
	if maxEntries < 1 || maxEntries > maximumEntries || now == nil {
		return nil, errors.New("invalid fixture configuration")
	}
	replay, err := webhook.NewMemoryReplayStore(core.EnvironmentLocal)
	if err != nil {
		return nil, errors.New("fixture replay store unavailable")
	}
	resolver, err := webhook.NewDirectorySecretResolver(directory)
	if err != nil {
		return nil, errors.New("fixture secret resolver unavailable")
	}
	return &fixture{
		receipts:   make(map[string]*receiptState, maxEntries),
		maxEntries: maxEntries,
		inFlight:   make(chan struct{}, maximumConcurrency),
		replay:     replay,
		resolver:   resolver,
		now:        now,
	}, nil
}

func (f *fixture) close() {
	if f != nil && f.resolver != nil {
		_ = f.resolver.Close()
	}
}

func (f *fixture) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/ready", f.handleHealth)
	mux.HandleFunc("GET "+observationPrefix+"{eventID}", f.handleObservation)
	mux.HandleFunc("POST "+deliveryPath, f.handleDelivery)
	return mux
}

func (f *fixture) handleHealth(response http.ResponseWriter, request *http.Request) {
	if request.Host != listenAddress || request.URL.RawQuery != "" {
		reject(response, http.StatusBadRequest)
		return
	}
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(http.StatusNoContent)
}

func (f *fixture) handleObservation(response http.ResponseWriter, request *http.Request) {
	if request.Host != listenAddress || request.URL.RawQuery != "" {
		reject(response, http.StatusBadRequest)
		return
	}
	eventID := request.PathValue("eventID")
	if !safeFixtureID(eventID) {
		reject(response, http.StatusBadRequest)
		return
	}
	f.mu.RLock()
	state, found := f.receipts[eventID]
	if !found || state.pending || state.deliveryCount == 0 {
		f.mu.RUnlock()
		reject(response, http.StatusNotFound)
		return
	}
	observation := receipt{
		EventID:       eventID,
		DeliveryCount: state.deliveryCount,
		BodySHA256:    hex.EncodeToString(state.bodySHA256[:]),
	}
	f.mu.RUnlock()

	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(response).Encode(observation)
}

func (f *fixture) handleDelivery(response http.ResponseWriter, request *http.Request) {
	select {
	case f.inFlight <- struct{}{}:
		defer func() { <-f.inFlight }()
	default:
		reject(response, http.StatusServiceUnavailable)
		return
	}
	if request.Host != listenAddress || request.URL.RawQuery != "" ||
		request.Header.Get("Content-Type") != "application/json" ||
		len(request.Header.Values("Content-Type")) != 1 {
		reject(response, http.StatusBadRequest)
		return
	}
	if mediaType, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type")); err != nil || mediaType != "application/json" || len(parameters) != 0 {
		reject(response, http.StatusBadRequest)
		return
	}
	eventID, ok := exactHeader(request, "X-Webhook-ID")
	if !ok || !safeFixtureID(eventID) {
		reject(response, http.StatusUnauthorized)
		return
	}
	timestamp, ok := exactHeader(request, "X-Webhook-Timestamp")
	if !ok {
		reject(response, http.StatusUnauthorized)
		return
	}
	signature, ok := exactHeader(request, "X-Webhook-Signature")
	if !ok {
		reject(response, http.StatusUnauthorized)
		return
	}
	if request.ContentLength > webhook.MaxWebhookBodyBytes {
		reject(response, http.StatusRequestEntityTooLarge)
		return
	}
	request.Body = http.MaxBytesReader(response, request.Body, webhook.MaxWebhookBodyBytes+1)
	body, err := io.ReadAll(request.Body)
	if err != nil || len(body) > webhook.MaxWebhookBodyBytes {
		reject(response, http.StatusRequestEntityTooLarge)
		return
	}
	if len(body) < 2 {
		reject(response, http.StatusBadRequest)
		return
	}
	bodySHA256 := sha256.Sum256(body)
	reserved, err := f.reserve(eventID, bodySHA256)
	if errors.Is(err, errCapacity) {
		reject(response, http.StatusInsufficientStorage)
		return
	}
	if errors.Is(err, errConflict) {
		reject(response, http.StatusConflict)
		return
	}
	if err != nil {
		reject(response, http.StatusServiceUnavailable)
		return
	}
	if reserved {
		defer f.releasePending(eventID, bodySHA256)
	}

	now := f.now().UTC()
	secret, err := f.resolver.Resolve(request.Context(), secretReference, now)
	if err != nil {
		reject(response, http.StatusServiceUnavailable)
		return
	}
	defer zero(secret.Key)
	err = webhook.Verify(request.Context(), f.replay, webhook.VerifyRequest{
		EndpointID: endpointID,
		Headers: webhook.Headers{
			ID:        eventID,
			Timestamp: timestamp,
			Signature: signature,
		},
		RawBody: body,
		Now:     now,
		Secrets: []webhook.Secret{secret},
	})
	if errors.Is(err, webhook.ErrReplay) {
		reject(response, http.StatusConflict)
		return
	}
	if err != nil {
		reject(response, http.StatusUnauthorized)
		return
	}
	if !f.commit(eventID, bodySHA256) {
		reject(response, http.StatusServiceUnavailable)
		return
	}
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(http.StatusNoContent)
}

func (f *fixture) reserve(eventID string, bodySHA256 [sha256.Size]byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if state, found := f.receipts[eventID]; found {
		if state.bodySHA256 != bodySHA256 {
			return false, errConflict
		}
		return false, nil
	}
	if len(f.receipts) >= f.maxEntries {
		return false, errCapacity
	}
	f.receipts[eventID] = &receiptState{bodySHA256: bodySHA256, pending: true}
	return true, nil
}

func (f *fixture) releasePending(eventID string, bodySHA256 [sha256.Size]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, found := f.receipts[eventID]
	if found && state.pending && state.bodySHA256 == bodySHA256 {
		delete(f.receipts, eventID)
	}
}

func (f *fixture) commit(eventID string, bodySHA256 [sha256.Size]byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, found := f.receipts[eventID]
	if !found || !state.pending || state.bodySHA256 != bodySHA256 {
		return false
	}
	state.pending = false
	state.deliveryCount = 1
	return true
}

func exactHeader(request *http.Request, name string) (string, bool) {
	values := request.Header.Values(name)
	returnValue := ""
	if len(values) == 1 {
		returnValue = values[0]
	}
	return returnValue, len(values) == 1 && returnValue != "" && strings.TrimSpace(returnValue) == returnValue
}

func safeFixtureID(value string) bool {
	if value == "" || len(value) > webhook.MaxWebhookIDBytes {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if !((character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' || character == '.' || character == ':') {
			return false
		}
	}
	return true
}

func reject(response http.ResponseWriter, status int) {
	response.Header().Set("Cache-Control", "no-store")
	http.Error(response, "request rejected", status)
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func serve() error {
	fixture, err := newFixture(secretDirectory, maximumEntries, time.Now)
	if err != nil {
		return err
	}
	defer fixture.close()
	server := &http.Server{
		Handler:           fixture.handler(),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	listener, err := net.Listen("tcp4", listenAddress)
	if err != nil {
		return errors.New("fixture listener unavailable")
	}
	defer listener.Close()
	boundedListener := &limitedListener{
		Listener: listener,
		slots:    make(chan struct{}, maximumConnections),
	}
	if err := server.Serve(boundedListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return errors.New("fixture listener unavailable")
	}
	return nil
}

func probe(eventID string, output io.Writer) error {
	path := "/health/ready"
	if eventID != "" {
		if !safeFixtureID(eventID) {
			return errors.New("invalid fixture event ID")
		}
		path = observationPrefix + url.PathEscape(eventID)
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("fixture redirect denied")
		},
	}
	response, err := client.Get("http://" + listenAddress + path)
	if err != nil {
		return errors.New("fixture probe failed")
	}
	defer response.Body.Close()
	if eventID == "" {
		if response.StatusCode != http.StatusNoContent {
			return errors.New("fixture is not ready")
		}
		return probeWorkerReadiness(client, workerReadinessURL)
	}
	if response.StatusCode != http.StatusOK {
		return errors.New("fixture event was not observed")
	}
	limited := io.LimitReader(response.Body, maximumProbeBytes+1)
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var observation receipt
	if err := decoder.Decode(&observation); err != nil || observation.EventID != eventID ||
		observation.DeliveryCount == 0 || len(observation.BodySHA256) != sha256.Size*2 ||
		strings.ToLower(observation.BodySHA256) != observation.BodySHA256 {
		return errors.New("fixture observation is invalid")
	}
	if _, err := hex.DecodeString(observation.BodySHA256); err != nil {
		return errors.New("fixture observation is invalid")
	}
	if err := json.NewEncoder(output).Encode(observation); err != nil {
		return errors.New("fixture observation output failed")
	}
	return nil
}

func probeWorkerReadiness(client *http.Client, endpoint string) error {
	if client == nil || endpoint == "" {
		return errors.New("fixture worker readiness probe failed")
	}
	response, err := client.Get(endpoint)
	if err != nil {
		return errors.New("fixture worker readiness probe failed")
	}
	defer response.Body.Close()
	mediaType, parameters, contentTypeErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || contentTypeErr != nil ||
		mediaType != "application/json" || !strings.EqualFold(parameters["charset"], "utf-8") ||
		response.Header.Get("Cache-Control") != "no-store" {
		return errors.New("fixture worker is not ready")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximumProbeBytes+1))
	if err != nil || len(raw) > maximumProbeBytes {
		return errors.New("fixture worker readiness response is invalid")
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Status != "ok" {
		return errors.New("fixture worker readiness response is invalid")
	}
	return nil
}

func run(arguments []string, output io.Writer) error {
	if len(arguments) == 1 && arguments[0] == "serve" {
		return serve()
	}
	if len(arguments) == 1 && arguments[0] == "probe" {
		return probe("", output)
	}
	if len(arguments) == 2 && arguments[0] == "probe" {
		return probe(arguments[1], output)
	}
	return errors.New("usage: receiver serve | receiver probe [event-id]")
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "webhook receiver command failed")
		os.Exit(1)
	}
}
