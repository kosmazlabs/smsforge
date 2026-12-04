package reporting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrClickHouseConfig      = errors.New("reporting: invalid ClickHouse configuration")
	ErrClickHouseUnavailable = errors.New("reporting: ClickHouse unavailable")
	ErrClickHouseLimit       = errors.New("reporting: ClickHouse I/O limit exceeded")
)

const (
	defaultClickHouseTimeout          = 10 * time.Second
	defaultClickHouseMaxRequestBytes  = int64(16 << 20)
	defaultClickHouseMaxResponseBytes = int64(16 << 20)
	clickHouseProjectionTable         = "reporting_projections_v1"
)

const (
	clickHouseInsertSQL = "INSERT INTO " + clickHouseProjectionTable +
		" (tenant_id,`projection`,projection_version,insert_id,batch_hash,row_count,row_kind,row_key,occurred_at,values_json,inserted_at) FORMAT JSONEachRow"
	clickHouseReceiptSQL = "SELECT batch_hash,toUInt64(row_count) AS row_count," +
		"toUnixTimestamp64Nano(min(inserted_at)) AS inserted_at_unix_nano FROM " + clickHouseProjectionTable +
		" WHERE tenant_id={tenant_id:String} AND insert_id={insert_id:String} AND row_kind='receipt'" +
		" GROUP BY batch_hash,row_count ORDER BY batch_hash LIMIT 2 FORMAT JSONEachRow"
	clickHouseRowsSQL = "SELECT row_key,toUnixTimestamp64Nano(occurred_at) AS occurred_at_unix_nano," +
		"argMax(values_json,inserted_at) AS values_json FROM " + clickHouseProjectionTable +
		" WHERE tenant_id={tenant_id:String} AND `projection`={projection:String} AND row_kind='data'" +
		" AND occurred_at>=parseDateTime64BestEffort({from:String},9,'UTC')" +
		" AND occurred_at<parseDateTime64BestEffort({until:String},9,'UTC')" +
		" GROUP BY row_key,occurred_at ORDER BY occurred_at,row_key LIMIT {limit:UInt32} FORMAT JSONEachRow"
	clickHouseReadinessSQL = "SELECT count() FROM system.tables" +
		" WHERE database={database_name:String} AND name='" + clickHouseProjectionTable + "' FORMAT TabSeparated"
)

// HTTPClickHouseConfig is intentionally closed around the native ClickHouse HTTP
// protocol. Plaintext HTTP and custom clients are explicit local/test-only
// capabilities; the zero-value network policy requires verified HTTPS.
type HTTPClickHouseConfig struct {
	DSN                string
	AllowPlaintextHTTP bool
	Timeout            time.Duration
	MaxRequestBytes    int64
	MaxResponseBytes   int64
	HTTPClient         *http.Client
	Clock              func() time.Time
}

// HTTPClickHouse is a bounded analytical projection adapter. It stores a receipt
// marker and all data rows in one insert block. PostgreSQL remains authoritative.
type HTTPClickHouse struct {
	endpoint         url.URL
	database         string
	username         string
	password         string
	client           *http.Client
	timeout          time.Duration
	maxRequestBytes  int64
	maxResponseBytes int64
	clock            func() time.Time
	insertMu         sync.Mutex
}

type clickHouseWireRow struct {
	TenantID          string `json:"tenant_id"`
	Projection        string `json:"projection"`
	ProjectionVersion uint32 `json:"projection_version"`
	InsertID          string `json:"insert_id"`
	BatchHash         string `json:"batch_hash"`
	RowCount          uint32 `json:"row_count"`
	RowKind           string `json:"row_kind"`
	RowKey            string `json:"row_key"`
	OccurredAt        string `json:"occurred_at"`
	ValuesJSON        string `json:"values_json"`
	InsertedAt        string `json:"inserted_at"`
}

type clickHouseReceiptRow struct {
	BatchHash    string `json:"batch_hash"`
	RowCount     uint64 `json:"row_count"`
	InsertedAtNS int64  `json:"inserted_at_unix_nano"`
}

type clickHouseQueryRow struct {
	RowKey       string `json:"row_key"`
	OccurredAtNS int64  `json:"occurred_at_unix_nano"`
	ValuesJSON   string `json:"values_json"`
}

func NewHTTPClickHouse(config HTTPClickHouseConfig) (*HTTPClickHouse, error) {
	timeout := config.Timeout
	if timeout == 0 {
		timeout = defaultClickHouseTimeout
	}
	maxRequestBytes := config.MaxRequestBytes
	if maxRequestBytes == 0 {
		maxRequestBytes = defaultClickHouseMaxRequestBytes
	}
	maxResponseBytes := config.MaxResponseBytes
	if maxResponseBytes == 0 {
		maxResponseBytes = defaultClickHouseMaxResponseBytes
	}
	if timeout < 100*time.Millisecond || timeout > 30*time.Second ||
		maxRequestBytes < 1024 || maxRequestBytes > 64<<20 ||
		maxResponseBytes < 1024 || maxResponseBytes > 64<<20 ||
		(config.HTTPClient != nil && !config.AllowPlaintextHTTP) {
		return nil, ErrClickHouseConfig
	}
	endpoint, database, username, password, err := parseClickHouseDSN(config.DSN, config.AllowPlaintextHTTP)
	if err != nil {
		return nil, ErrClickHouseConfig
	}
	clock := config.Clock
	if clock == nil {
		clock = time.Now
	}
	client := secureClickHouseHTTPClient(timeout)
	if config.HTTPClient != nil {
		copyOf := *config.HTTPClient
		copyOf.Timeout = timeout
		copyOf.CheckRedirect = rejectClickHouseRedirect
		client = &copyOf
	}
	return &HTTPClickHouse{
		endpoint: endpoint, database: database, username: username, password: password,
		client: client, timeout: timeout, maxRequestBytes: maxRequestBytes,
		maxResponseBytes: maxResponseBytes, clock: clock,
	}, nil
}

func (client *HTTPClickHouse) Insert(ctx context.Context, batch InsertBatch) (InsertReceipt, error) {
	if client == nil || ctx == nil {
		return InsertReceipt{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return InsertReceipt{}, err
	}
	expectedHash, err := canonicalBatchHash(batch)
	if err != nil || batch.Hash == ([sha256.Size]byte{}) || batch.Hash != expectedHash {
		return InsertReceipt{}, ErrInvalidInput
	}
	client.insertMu.Lock()
	defer client.insertMu.Unlock()

	existing, found, err := client.receipt(ctx, batch.TenantID, batch.InsertID)
	if err != nil {
		return InsertReceipt{}, err
	}
	if found {
		return checkedInsertReceipt(batch, existing, true)
	}
	insertedAt := client.clock().UTC()
	if insertedAt.IsZero() {
		return InsertReceipt{}, ErrClickHouseUnavailable
	}
	body, err := encodeClickHouseBatch(batch, insertedAt, client.maxRequestBytes)
	if err != nil {
		return InsertReceipt{}, err
	}
	params := url.Values{
		"insert_deduplicate":         {"1"},
		"insert_deduplication_token": {clickHouseDeduplicationToken(batch)},
		"date_time_input_format":     {"best_effort"},
	}
	if _, err = client.execute(ctx, clickHouseInsertSQL, params, body); err != nil {
		return InsertReceipt{}, err
	}
	stored, found, err := client.receipt(ctx, batch.TenantID, batch.InsertID)
	if err != nil {
		return InsertReceipt{}, err
	}
	if !found {
		return InsertReceipt{}, ErrClickHouseUnavailable
	}
	return checkedInsertReceipt(batch, stored, false)
}

func (client *HTTPClickHouse) Query(ctx context.Context, query Query) ([]ProjectionRow, error) {
	if client == nil || ctx == nil || !safeToken(query.TenantID) || !safeProjection(query.Projection) ||
		query.Limit < 1 || query.Limit > 10000 || query.From.IsZero() || !query.Until.After(query.From) {
		return nil, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	params := url.Values{
		"param_tenant_id":  {query.TenantID},
		"param_projection": {query.Projection},
		"param_from":       {query.From.UTC().Format(time.RFC3339Nano)},
		"param_until":      {query.Until.UTC().Format(time.RFC3339Nano)},
		"param_limit":      {strconv.Itoa(query.Limit)},
		"max_result_rows":  {strconv.Itoa(query.Limit)},
	}
	response, err := client.execute(ctx, clickHouseRowsSQL, params, nil)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(response))
	decoder.DisallowUnknownFields()
	rows := make([]ProjectionRow, 0, min(query.Limit, 256))
	for {
		var wire clickHouseQueryRow
		if err := decoder.Decode(&wire); errors.Is(err, io.EOF) {
			break
		} else if err != nil || len(rows) == query.Limit || wire.OccurredAtNS == 0 ||
			len(wire.ValuesJSON) == 0 || len(wire.ValuesJSON) > maxProjectionDataBytes {
			return nil, ErrClickHouseUnavailable
		}
		var values map[string]string
		valuesDecoder := json.NewDecoder(strings.NewReader(wire.ValuesJSON))
		if valuesDecoder.Decode(&values) != nil {
			return nil, ErrClickHouseUnavailable
		}
		var trailing any
		if err := valuesDecoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, ErrClickHouseUnavailable
		}
		row := ProjectionRow{
			TenantID: query.TenantID, Key: wire.RowKey,
			OccurredAt: time.Unix(0, wire.OccurredAtNS).UTC(), Values: values,
		}
		var aggregate int64
		if !validProjectionRow(query.TenantID, row, &aggregate) ||
			row.OccurredAt.Before(query.From) || !row.OccurredAt.Before(query.Until) {
			return nil, ErrClickHouseUnavailable
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (client *HTTPClickHouse) Ping(ctx context.Context) error {
	if client == nil || ctx == nil || ctx.Err() != nil {
		return ErrClickHouseUnavailable
	}
	response, err := client.execute(ctx, clickHouseReadinessSQL, url.Values{
		"param_database_name": {client.database},
		"max_result_rows":     {"1"},
	}, nil)
	if err != nil || string(response) != "1\n" {
		return ErrClickHouseUnavailable
	}
	return nil
}

func (client *HTTPClickHouse) Close() {
	if client != nil && client.client != nil {
		client.client.CloseIdleConnections()
	}
}

func (client *HTTPClickHouse) receipt(
	ctx context.Context, tenantID, insertID string,
) (InsertReceipt, bool, error) {
	response, err := client.execute(ctx, clickHouseReceiptSQL, url.Values{
		"param_tenant_id": {tenantID},
		"param_insert_id": {insertID},
		"max_result_rows": {"2"},
	}, nil)
	if err != nil {
		return InsertReceipt{}, false, err
	}
	decoder := json.NewDecoder(bytes.NewReader(response))
	decoder.DisallowUnknownFields()
	var rows []clickHouseReceiptRow
	for {
		var row clickHouseReceiptRow
		if err := decoder.Decode(&row); errors.Is(err, io.EOF) {
			break
		} else if err != nil || len(rows) == 2 {
			return InsertReceipt{}, false, ErrClickHouseUnavailable
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return InsertReceipt{}, false, nil
	}
	if len(rows) != 1 || len(rows[0].BatchHash) != sha256.Size*2 ||
		rows[0].RowCount > 10000 || rows[0].InsertedAtNS <= 0 {
		return InsertReceipt{}, false, ErrIdempotencyConflict
	}
	decoded, decodeErr := hex.DecodeString(rows[0].BatchHash)
	if decodeErr != nil || len(decoded) != sha256.Size {
		return InsertReceipt{}, false, ErrClickHouseUnavailable
	}
	var batchHash [sha256.Size]byte
	copy(batchHash[:], decoded)
	return InsertReceipt{
		TenantID: tenantID, InsertID: insertID, BatchHash: batchHash,
		RowCount: int(rows[0].RowCount), InsertedAt: time.Unix(0, rows[0].InsertedAtNS).UTC(),
	}, true, nil
}

func checkedInsertReceipt(batch InsertBatch, receipt InsertReceipt, replayed bool) (InsertReceipt, error) {
	if receipt.TenantID != batch.TenantID || receipt.InsertID != batch.InsertID ||
		receipt.BatchHash != batch.Hash || receipt.RowCount != len(batch.Rows) || receipt.InsertedAt.IsZero() {
		return InsertReceipt{}, ErrIdempotencyConflict
	}
	receipt.Replayed = replayed
	return receipt, nil
}

func encodeClickHouseBatch(batch InsertBatch, insertedAt time.Time, limit int64) ([]byte, error) {
	if len(batch.Rows) > int(^uint32(0)) {
		return nil, ErrInvalidInput
	}
	buffer := &boundedClickHouseBuffer{limit: limit}
	encoder := json.NewEncoder(buffer)
	hash := hex.EncodeToString(batch.Hash[:])
	common := clickHouseWireRow{
		TenantID: batch.TenantID, Projection: batch.Projection,
		ProjectionVersion: batch.ProjectionVersion, InsertID: batch.InsertID,
		BatchHash: hash, RowCount: uint32(len(batch.Rows)), RowKind: "receipt",
		OccurredAt: insertedAt.Format(time.RFC3339Nano), ValuesJSON: "{}",
		InsertedAt: insertedAt.Format(time.RFC3339Nano),
	}
	if err := encoder.Encode(common); err != nil {
		return nil, classifyClickHouseEncodeError(err)
	}
	for _, row := range batch.Rows {
		values, err := json.Marshal(row.Values)
		if err != nil {
			return nil, ErrInvalidInput
		}
		wire := common
		wire.RowKind = "data"
		wire.RowKey = row.Key
		wire.OccurredAt = row.OccurredAt.UTC().Format(time.RFC3339Nano)
		wire.ValuesJSON = string(values)
		if err := encoder.Encode(wire); err != nil {
			return nil, classifyClickHouseEncodeError(err)
		}
	}
	return append([]byte(nil), buffer.Bytes()...), nil
}

func classifyClickHouseEncodeError(err error) error {
	if errors.Is(err, ErrClickHouseLimit) {
		return ErrClickHouseLimit
	}
	return ErrInvalidInput
}

type boundedClickHouseBuffer struct {
	bytes.Buffer
	limit int64
}

func (buffer *boundedClickHouseBuffer) Write(value []byte) (int, error) {
	if buffer == nil || buffer.limit < 0 || int64(len(value)) > buffer.limit-int64(buffer.Len()) {
		return 0, ErrClickHouseLimit
	}
	return buffer.Buffer.Write(value)
}

func (client *HTTPClickHouse) execute(
	ctx context.Context, statement string, parameters url.Values, body []byte,
) ([]byte, error) {
	if client == nil || client.client == nil || ctx == nil || ctx.Err() != nil ||
		statement == "" || int64(len(body)) > client.maxRequestBytes {
		if body != nil && int64(len(body)) > client.maxRequestBytes {
			return nil, ErrClickHouseLimit
		}
		return nil, ErrClickHouseUnavailable
	}
	endpoint := client.endpoint
	values := endpoint.Query()
	values.Set("database", client.database)
	values.Set("query", statement)
	values.Set("max_execution_time", strconv.Itoa(int((client.timeout+time.Second-1)/time.Second)))
	values.Set("max_result_bytes", strconv.FormatInt(client.maxResponseBytes, 10))
	values.Set("result_overflow_mode", "throw")
	values.Set("wait_end_of_query", "1")
	for name, items := range parameters {
		if len(items) != 1 || name == "" || strings.ContainsAny(name, "\x00\r\n") {
			return nil, ErrClickHouseConfig
		}
		values.Set(name, items[0])
	}
	endpoint.RawQuery = values.Encode()
	var reader io.Reader = http.NoBody
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), reader)
	if err != nil {
		return nil, ErrClickHouseUnavailable
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Content-Type", "text/plain; charset=utf-8")
	request.Header.Set("User-Agent", "sms-platform-reporting/1")
	if client.username != "" {
		request.SetBasicAuth(client.username, client.password)
	}
	response, err := client.client.Do(request)
	if err != nil {
		return nil, ErrClickHouseUnavailable
	}
	defer response.Body.Close()
	payload, err := readBoundedClickHouseResponse(response.Body, client.maxResponseBytes)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return nil, ErrClickHouseUnavailable
	}
	return payload, nil
}

func readBoundedClickHouseResponse(reader io.Reader, limit int64) ([]byte, error) {
	if reader == nil || limit < 1 {
		return nil, ErrClickHouseUnavailable
	}
	payload, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, ErrClickHouseUnavailable
	}
	if int64(len(payload)) > limit {
		return nil, ErrClickHouseLimit
	}
	return payload, nil
}

func parseClickHouseDSN(
	raw string, allowPlaintextHTTP bool,
) (url.URL, string, string, string, error) {
	if raw == "" || len(raw) > 4096 || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n") {
		return url.URL{}, "", "", "", ErrClickHouseConfig
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Opaque != "" || parsed.Host == "" ||
		parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" {
		return url.URL{}, "", "", "", ErrClickHouseConfig
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "https" && !(allowPlaintextHTTP && scheme == "http")) ||
		!validClickHouseHost(parsed.Hostname(), allowPlaintextHTTP) {
		return url.URL{}, "", "", "", ErrClickHouseConfig
	}
	if port := parsed.Port(); port != "" {
		value, portErr := strconv.Atoi(port)
		if portErr != nil || value < 1 || value > 65535 {
			return url.URL{}, "", "", "", ErrClickHouseConfig
		}
	}
	database := strings.TrimPrefix(parsed.Path, "/")
	if database == "" {
		database = "default"
	}
	if strings.Contains(database, "/") || !safeClickHouseIdentifier(database) {
		return url.URL{}, "", "", "", ErrClickHouseConfig
	}
	var username, password string
	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
		if username == "" || len(username) > 128 || len(password) > 4096 ||
			strings.ContainsAny(username, ":\x00\r\n") || strings.ContainsAny(password, "\x00\r\n") {
			return url.URL{}, "", "", "", ErrClickHouseConfig
		}
	}
	return url.URL{Scheme: scheme, Host: parsed.Host, Path: "/"}, database, username, password, nil
}

func validClickHouseHost(host string, allowLocal bool) bool {
	if host == "" || len(host) > 253 || strings.TrimSpace(host) != host || strings.ContainsAny(host, "\x00\r\n%") {
		return false
	}
	if address := net.ParseIP(host); address != nil {
		if address.IsUnspecified() || address.IsMulticast() {
			return false
		}
		return allowLocal || (!address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast())
	}
	lower := strings.ToLower(host)
	if !allowLocal && (lower == "localhost" || strings.HasSuffix(lower, ".localhost")) {
		return false
	}
	for _, label := range strings.Split(lower, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func safeClickHouseIdentifier(value string) bool {
	if len(value) < 1 || len(value) > 63 {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			character == '_' || (index > 0 && character >= '0' && character <= '9') {
			continue
		}
		return false
	}
	return true
}

func secureClickHouseHTTPClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.MaxIdleConns = 8
	transport.MaxIdleConnsPerHost = 4
	transport.MaxConnsPerHost = 8
	transport.ResponseHeaderTimeout = timeout
	transport.ExpectContinueTimeout = time.Second
	transport.MaxResponseHeaderBytes = 32 << 10
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: rejectClickHouseRedirect}
}

func rejectClickHouseRedirect(_ *http.Request, _ []*http.Request) error {
	return ErrClickHouseUnavailable
}

func clickHouseDeduplicationToken(batch InsertBatch) string {
	digest := sha256.Sum256([]byte(batch.TenantID + "\x00" + batch.InsertID))
	return hex.EncodeToString(digest[:])
}

var _ ClickHouseSink = (*HTTPClickHouse)(nil)
var _ ClickHouseQuery = (*HTTPClickHouse)(nil)
