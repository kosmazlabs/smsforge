// Package s3 implements a constrained S3-compatible SigV4 presigner.
//
// It never accepts a caller URL or caller object key. Tenant, category, and
// object UUID are validated and the canonical key is derived server-side.
package s3

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

const (
	maxTTL             = 15 * time.Minute
	defaultHTTPTimeout = 20 * time.Second
	maxMultipartPart   = 5 << 30
)

var (
	ErrInvalidConfig  = errors.New("s3: invalid configuration")
	ErrInvalidRequest = errors.New("s3: invalid presign request")
	ErrEndpointDenied = errors.New("s3: endpoint denied")
)

type Config struct {
	Endpoint        string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	AllowedHosts    []string
	Production      bool
	PathStyle       bool
	HTTPTimeout     time.Duration
	AllowPrivateIPs bool
}

type Client struct {
	endpoint        *url.URL
	region          string
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	pathStyle       bool
	httpClient      *http.Client
	allowedHosts    map[string]struct{}
	now             func() time.Time
}

type Operation string

const (
	UploadObject   Operation = "upload"
	DownloadObject Operation = "download"
	UploadPart     Operation = "upload_part"
	AbortMultipart Operation = "abort_multipart"
	// InspectObject is internal to the upload-completion verifier. It is not
	// exposed by the tenant presign endpoint.
	InspectObject Operation = "inspect"
)

type Request struct {
	TenantID                   string
	Category                   string
	ObjectID                   string
	Bucket                     string
	Operation                  Operation
	ExpiresAt                  time.Time
	ContentLength              int64
	ContentType                string
	ChecksumSHA256             string
	ChecksumAlgorithm          string
	UploadID                   string
	PartNumber                 int
	ResponseContentType        string
	ResponseContentDisposition string
	ObjectLockMode             string
	ObjectLockRetainUntil      time.Time
	ObjectLockLegalHold        string
	ServerSideEncryption       string
	KMSKeyID                   string
}

type SignedRequest struct {
	Method    string
	URL       string
	Headers   http.Header
	ExpiresAt time.Time
}

func New(config Config) (*Client, error) {
	endpoint, allowed, err := validateConfig(config)
	if err != nil {
		return nil, err
	}
	timeout := config.HTTPTimeout
	if timeout == 0 {
		timeout = defaultHTTPTimeout
	}
	if !config.PathStyle {
		for _, bucket := range allowedBucketNames {
			allowed[bucket+"."+normalizeHost(endpoint.Hostname())] = struct{}{}
		}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = restrictedDialer(allowed, config.AllowPrivateIPs)
	transport.ResponseHeaderTimeout = timeout
	transport.TLSHandshakeTimeout = minDuration(timeout, 10*time.Second)
	if endpoint.Scheme == "https" {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if config.PathStyle {
			// A fixed path-style endpoint has one exact SNI name. Virtual-host
			// style deliberately leaves ServerName empty so net/http derives
			// the bucket-qualified SNI name for every request.
			transport.TLSClientConfig.ServerName = endpoint.Hostname()
		}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{
		endpoint: endpoint, region: config.Region,
		accessKeyID: config.AccessKeyID, secretAccessKey: config.SecretAccessKey,
		sessionToken: config.SessionToken, pathStyle: config.PathStyle,
		httpClient: client, allowedHosts: allowed, now: time.Now,
	}, nil
}

// HTTPClient returns the hardened client intended only for requests to the
// configured endpoint. Callers must not use it as a general URL fetcher.
func (client *Client) HTTPClient() *http.Client {
	return client.httpClient
}

func (client *Client) Presign(_ context.Context, request Request) (SignedRequest, error) {
	if client == nil || client.endpoint == nil {
		return SignedRequest{}, ErrInvalidConfig
	}
	key, err := objectstore.BuildKey(request.TenantID, request.Category, request.ObjectID)
	if err != nil || !allowedBucket(request.Bucket) ||
		!objectstore.ValidBucketCategory(request.Bucket, request.Category) {
		return SignedRequest{}, ErrInvalidRequest
	}
	now := client.now().UTC()
	ttl := request.ExpiresAt.Sub(now)
	if ttl <= 0 || ttl > maxTTL || request.ExpiresAt.Nanosecond() != 0 {
		return SignedRequest{}, ErrInvalidRequest
	}

	method, query, headers, err := validateRequest(request)
	if err != nil {
		return SignedRequest{}, err
	}
	host, canonicalURI := client.location(request.Bucket, key)
	headers.Set("Host", host)

	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	scope := date + "/" + client.region + "/s3/aws4_request"
	query.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	query.Set("X-Amz-Credential", client.accessKeyID+"/"+scope)
	query.Set("X-Amz-Date", amzDate)
	query.Set("X-Amz-Expires", strconv.FormatInt(int64(ttl/time.Second), 10))
	if client.sessionToken != "" {
		query.Set("X-Amz-Security-Token", client.sessionToken)
	}

	canonicalHeaders, signedHeaders := canonicalizeHeaders(headers)
	query.Set("X-Amz-SignedHeaders", signedHeaders)
	canonicalQuery := encodeQuery(query)
	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		"UNSIGNED-PAYLOAD",
	}, "\n")
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" +
		hex.EncodeToString(requestHash[:])
	signature := hex.EncodeToString(signingKey(
		client.secretAccessKey, date, client.region, "s3", stringToSign,
	))
	query.Set("X-Amz-Signature", signature)

	return SignedRequest{
		Method:    method,
		URL:       client.endpoint.Scheme + "://" + host + canonicalURI + "?" + encodeQuery(query),
		Headers:   cloneWithoutHost(headers),
		ExpiresAt: request.ExpiresAt.UTC(),
	}, nil
}

// Sign implements the existing objectstore.Signer download contract. Uploads
// must use Presign so content length, media type, and checksum are signed.
func (client *Client) Sign(context.Context, objectstore.SignRequest) (objectstore.SignedURL, error) {
	// The generic port has neither a bucket nor upload integrity constraints.
	// Production callers use Presign; guessing either would weaken policy.
	return objectstore.SignedURL{}, ErrInvalidRequest
}

func validateConfig(config Config) (*url.URL, map[string]struct{}, error) {
	if len(config.Region) < 1 || len(config.Region) > 63 ||
		len(config.AccessKeyID) < 3 || len(config.AccessKeyID) > 128 ||
		len(config.SecretAccessKey) < 16 || len(config.SecretAccessKey) > 4096 ||
		len(config.SessionToken) > 8192 || len(config.AllowedHosts) == 0 ||
		len(config.AllowedHosts) > 32 ||
		config.HTTPTimeout < 0 || config.HTTPTimeout > time.Minute {
		return nil, nil, ErrInvalidConfig
	}
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.User != nil || endpoint.Host == "" ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		(endpoint.Path != "" && endpoint.Path != "/") ||
		(endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return nil, nil, ErrInvalidConfig
	}
	endpoint.Path = ""
	host := normalizeHost(endpoint.Hostname())
	allowed := make(map[string]struct{}, len(config.AllowedHosts))
	for _, candidate := range config.AllowedHosts {
		normalized := normalizeHost(candidate)
		if normalized == "" || strings.Contains(candidate, ":") {
			return nil, nil, ErrInvalidConfig
		}
		allowed[normalized] = struct{}{}
	}
	if _, ok := allowed[host]; !ok {
		return nil, nil, ErrEndpointDenied
	}
	if config.Production {
		if endpoint.Scheme != "https" || unsafeHostname(host) {
			return nil, nil, ErrEndpointDenied
		}
	}
	return endpoint, allowed, nil
}

func validateRequest(request Request) (string, url.Values, http.Header, error) {
	query := make(url.Values)
	headers := make(http.Header)
	if request.Operation != UploadObject && request.ChecksumAlgorithm != "" {
		return "", nil, nil, ErrInvalidRequest
	}
	switch request.Operation {
	case UploadObject:
		if !validUploadShape(request) {
			return "", nil, nil, ErrInvalidRequest
		}
		checksum, ok := checksumHeaderValue(request.ChecksumSHA256)
		if !ok {
			return "", nil, nil, ErrInvalidRequest
		}
		headers.Set("Content-Length", strconv.FormatInt(request.ContentLength, 10))
		headers.Set("Content-Type", request.ContentType)
		headers.Set("X-Amz-Checksum-Sha256", checksum)
		hasObjectLock := request.ObjectLockMode != "" || !request.ObjectLockRetainUntil.IsZero() ||
			request.ObjectLockLegalHold != ""
		if hasObjectLock {
			if request.Bucket != "audit-evidence" || request.Category != "audit-manifest" ||
				request.ChecksumAlgorithm != "SHA256" ||
				request.ObjectLockMode != "COMPLIANCE" ||
				request.ObjectLockLegalHold != "ON" ||
				request.ObjectLockRetainUntil.Nanosecond() != 0 ||
				!request.ObjectLockRetainUntil.After(request.ExpiresAt.Add(3*365*24*time.Hour)) {
				return "", nil, nil, ErrInvalidRequest
			}
			headers.Set("X-Amz-Object-Lock-Mode", request.ObjectLockMode)
			headers.Set("X-Amz-Object-Lock-Retain-Until-Date",
				request.ObjectLockRetainUntil.UTC().Format(time.RFC3339))
			headers.Set("X-Amz-Object-Lock-Legal-Hold", request.ObjectLockLegalHold)
			headers.Set("X-Amz-Sdk-Checksum-Algorithm", request.ChecksumAlgorithm)
		} else if request.ChecksumAlgorithm != "" {
			return "", nil, nil, ErrInvalidRequest
		}
		if request.ServerSideEncryption != "" || request.KMSKeyID != "" {
			if request.ServerSideEncryption != "aws:kms" || !safeKMSKeyID(request.KMSKeyID) {
				return "", nil, nil, ErrInvalidRequest
			}
			headers.Set("X-Amz-Server-Side-Encryption", request.ServerSideEncryption)
			headers.Set("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", request.KMSKeyID)
		}
		return http.MethodPut, query, headers, nil
	case DownloadObject:
		if request.ContentLength != 0 || request.ContentType != "" ||
			request.ChecksumSHA256 != "" || request.UploadID != "" ||
			request.PartNumber != 0 || hasArchiveHeaders(request) ||
			!safeResponseValue(request.ResponseContentType, 255) ||
			!safeResponseValue(request.ResponseContentDisposition, 512) {
			return "", nil, nil, ErrInvalidRequest
		}
		if request.ResponseContentType != "" {
			query.Set("response-content-type", request.ResponseContentType)
		}
		if request.ResponseContentDisposition != "" {
			query.Set("response-content-disposition", request.ResponseContentDisposition)
		}
		return http.MethodGet, query, headers, nil
	case InspectObject:
		if request.ContentLength != 0 || request.ContentType != "" ||
			request.ChecksumSHA256 != "" || request.UploadID != "" ||
			request.PartNumber != 0 || request.ResponseContentType != "" ||
			request.ResponseContentDisposition != "" || hasArchiveHeaders(request) {
			return "", nil, nil, ErrInvalidRequest
		}
		// S3 returns the stored, server-verified checksum only when checksum mode
		// is enabled. Signing this header prevents an intermediary from dropping it.
		headers.Set("X-Amz-Checksum-Mode", "ENABLED")
		return http.MethodHead, query, headers, nil
	case UploadPart, AbortMultipart:
		// Public v1 retains these values for wire compatibility, but there is no
		// server-owned multipart session or completion protocol. Never sign a
		// caller-supplied upload ID.
		return "", nil, nil, ErrInvalidRequest
	default:
		return "", nil, nil, ErrInvalidRequest
	}
}

func validUploadShape(request Request) bool {
	if request.ResponseContentType != "" || request.ResponseContentDisposition != "" ||
		request.ContentLength <= 0 || request.ContentLength > maxMultipartPart ||
		!safeMediaTypeFor(request.Bucket, request.Category, request.ContentType) || !validChecksum(request.ChecksumSHA256) {
		return false
	}
	return true
}

func hasArchiveHeaders(request Request) bool {
	return request.ObjectLockMode != "" || !request.ObjectLockRetainUntil.IsZero() ||
		request.ObjectLockLegalHold != "" || request.ServerSideEncryption != "" ||
		request.KMSKeyID != ""
}

func safeKMSKeyID(value string) bool {
	return len(value) >= 3 && len(value) <= 512 && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\x00\r\n")
}

func (client *Client) location(bucket, key string) (string, string) {
	segments := strings.Split(key, "/")
	escapedKey := "/" + strings.Join(encodeSegments(segments), "/")
	if client.pathStyle {
		return client.endpoint.Host, "/" + awsEncode(bucket) + escapedKey
	}
	return bucket + "." + client.endpoint.Host, escapedKey
}

func restrictedDialer(allowed map[string]struct{}, allowPrivate bool) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrEndpointDenied
		}
		normalized := normalizeHost(host)
		if _, ok := allowed[normalized]; !ok {
			return nil, ErrEndpointDenied
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", normalized)
		if err != nil || len(ips) == 0 {
			return nil, ErrEndpointDenied
		}
		var selected netip.Addr
		selected = selectResolvedAddress(ips, allowPrivate)
		if !selected.IsValid() {
			return nil, ErrEndpointDenied
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(selected.String(), port))
	}
}

func canonicalizeHeaders(headers http.Header) (string, string) {
	names := make([]string, 0, len(headers))
	values := make(map[string]string, len(headers))
	for name, raw := range headers {
		lower := strings.ToLower(name)
		names = append(names, lower)
		values[lower] = strings.Join(strings.Fields(strings.Join(raw, ",")), " ")
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name)
		canonical.WriteByte(':')
		canonical.WriteString(values[name])
		canonical.WriteByte('\n')
	}
	return canonical.String(), strings.Join(names, ";")
}

func encodeQuery(values url.Values) string {
	type pair struct{ key, value string }
	pairs := make([]pair, 0, len(values))
	for key, items := range values {
		for _, value := range items {
			pairs = append(pairs, pair{awsEncode(key), awsEncode(value)})
		}
	}
	sort.Slice(pairs, func(left, right int) bool {
		if pairs[left].key == pairs[right].key {
			return pairs[left].value < pairs[right].value
		}
		return pairs[left].key < pairs[right].key
	})
	var result strings.Builder
	for index, item := range pairs {
		if index > 0 {
			result.WriteByte('&')
		}
		result.WriteString(item.key)
		result.WriteByte('=')
		result.WriteString(item.value)
	}
	return result.String()
}

func awsEncode(value string) string {
	const upper = "0123456789ABCDEF"
	var encoded strings.Builder
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' || character == '.' || character == '~' {
			encoded.WriteByte(character)
			continue
		}
		encoded.WriteByte('%')
		encoded.WriteByte(upper[character>>4])
		encoded.WriteByte(upper[character&15])
	}
	return encoded.String()
}

func encodeSegments(segments []string) []string {
	encoded := make([]string, len(segments))
	for index, segment := range segments {
		encoded[index] = awsEncode(segment)
	}
	return encoded
}

func signingKey(secret, date, region, service, value string) []byte {
	dateKey := hmacSHA256([]byte("AWS4"+secret), date)
	regionKey := hmacSHA256(dateKey, region)
	serviceKey := hmacSHA256(regionKey, service)
	requestKey := hmacSHA256(serviceKey, "aws4_request")
	return hmacSHA256(requestKey, value)
}

func hmacSHA256(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

func cloneWithoutHost(headers http.Header) http.Header {
	result := headers.Clone()
	result.Del("Host")
	return result
}

var allowedBucketNames = []string{
	"tenant-documents", "imports-quarantine", "exports",
	"kep-evidence", "audit-evidence", "branding", "media-assets",
}

func allowedBucket(bucket string) bool {
	for _, allowed := range allowedBucketNames {
		if bucket == allowed {
			return true
		}
	}
	return false
}

func validChecksum(value string) bool {
	_, ok := checksumHeaderValue(value)
	return ok
}

func checksumHeaderValue(value string) (string, bool) {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return "", false
	}
	digest, err := hex.DecodeString(value)
	if err != nil || len(digest) != sha256.Size {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(digest), true
}

func safeMediaTypeFor(bucket, category, value string) bool {
	if bucket == objectstore.MediaAssetsBucket || category == objectstore.MediaAssetCategory {
		if !objectstore.ValidBucketCategory(bucket, category) {
			return false
		}
		_, ok := objectstore.NormalizeMediaAssetMIME(value)
		return ok
	}
	return safeMediaType(value)
}

func safeMediaType(value string) bool {
	if len(value) < 3 || len(value) > 255 || strings.ContainsAny(value, "\r\n") {
		return false
	}
	switch strings.ToLower(value) {
	case "application/json", "application/pdf", "application/vnd.apache.parquet", "text/plain", "text/csv",
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"image/png", "image/jpeg":
		return true
	default:
		return false
	}
}

func safeResponseValue(value string, limit int) bool {
	if len(value) > limit || strings.ContainsAny(value, "\r\n") {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character > 0x7e {
			return false
		}
	}
	return true
}

func normalizeHost(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

func unsafeHostname(host string) bool {
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		// Production endpoints must use an allowlisted DNS identity so TLS SNI
		// and certificate hostname verification cannot be bypassed by literals.
		return true
	}
	return false
}

func selectResolvedAddress(addresses []netip.Addr, allowPrivate bool) netip.Addr {
	for _, candidate := range addresses {
		candidate = candidate.Unmap()
		if publicIP(candidate) || (allowPrivate && safePrivateIP(candidate)) {
			return candidate
		}
	}
	return netip.Addr{}
}

func safePrivateIP(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsValid() && address.IsPrivate() && !address.IsLoopback() &&
		!address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() &&
		!address.IsMulticast() && !address.IsUnspecified()
}

func publicIP(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || !address.IsGlobalUnicast() ||
		address.IsLoopback() || address.IsPrivate() ||
		address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() ||
		address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	for _, prefix := range nonPublicUnicastPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

var nonPublicUnicastPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}

func (client *Client) String() string {
	if client == nil || client.endpoint == nil {
		return "s3.Client(unconfigured)"
	}
	return fmt.Sprintf("s3.Client(endpoint=%s, region=%s, path_style=%t)",
		client.endpoint.Redacted(), client.region, client.pathStyle)
}
