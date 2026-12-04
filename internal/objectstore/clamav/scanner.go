// Package clamav implements a bounded ClamAV INSTREAM malware scanner. It
// accepts object bytes only from an injected tenant-aware ContentSource and
// never accepts a caller URL.
package clamav

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

const (
	NetworkUnix = "unix"
	NetworkTCP  = "tcp"

	defaultConnectTimeout = 5 * time.Second
	defaultReadTimeout    = 15 * time.Second
	defaultWriteTimeout   = 15 * time.Second
	defaultOverallTimeout = 2 * time.Minute
	defaultMaxObjectBytes = 25 << 20
	defaultChunkBytes     = 64 << 10
	defaultResponseBytes  = 4 << 10

	maximumChunkBytes    = 1 << 20
	maximumObjectBytes   = 5 << 30
	maximumResponseBytes = 64 << 10
	maximumEmptyReads    = 100
)

var (
	ErrInvalidConfig     = errors.New("clamav: invalid configuration")
	ErrInvalidObject     = errors.New("clamav: invalid object metadata")
	ErrEndpointDenied    = errors.New("clamav: endpoint denied")
	ErrSourceUnavailable = errors.New("clamav: content source unavailable")
	ErrTransport         = errors.New("clamav: transport unavailable")
	ErrTimeout           = errors.New("clamav: scan timeout")
	ErrSizeMismatch      = errors.New("clamav: object size mismatch")
	ErrIntegrityMismatch = errors.New("clamav: content integrity mismatch")
	ErrProtocol          = errors.New("clamav: invalid protocol response")
	ErrScanFailed        = errors.New("clamav: engine scan failure")
)

// ContentSource opens the exact object represented by trusted metadata. The
// implementation must honor ctx and return a new stream for every call.
type ContentSource interface {
	Open(context.Context, objectstore.Object) (io.ReadCloser, error)
}

type Config struct {
	Network          string
	Address          string
	AllowedAddresses []string
	Production       bool
	AllowPlaintext   bool
	TLSConfig        *tls.Config

	ConnectTimeout time.Duration
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	OverallTimeout time.Duration

	MaxObjectBytes   int64
	ChunkBytes       int
	MaxResponseBytes int

	EngineVersion    string
	SignatureVersion string
}

type dialContext func(context.Context, string, string) (net.Conn, error)

type Scanner struct {
	source           ContentSource
	network          string
	address          string
	tlsConfig        *tls.Config
	dial             dialContext
	connectTimeout   time.Duration
	readTimeout      time.Duration
	writeTimeout     time.Duration
	overallTimeout   time.Duration
	maxObjectBytes   int64
	chunkBytes       int
	maxResponseBytes int
	engineVersion    string
	signatureVersion string
}

func New(config Config, source ContentSource) (*Scanner, error) {
	direct := &net.Dialer{Timeout: effectiveDuration(config.ConnectTimeout, defaultConnectTimeout)}
	return newWithDialer(config, source, direct.DialContext)
}

func newWithDialer(config Config, source ContentSource, dial dialContext) (*Scanner, error) {
	prepared, err := prepareConfig(config)
	if err != nil {
		return nil, err
	}
	if source == nil || dial == nil {
		return nil, ErrInvalidConfig
	}
	return &Scanner{
		source: source, network: prepared.Network, address: prepared.Address,
		tlsConfig: prepared.TLSConfig, dial: dial,
		connectTimeout: prepared.ConnectTimeout,
		readTimeout:    prepared.ReadTimeout, writeTimeout: prepared.WriteTimeout,
		overallTimeout: prepared.OverallTimeout,
		maxObjectBytes: prepared.MaxObjectBytes,
		chunkBytes:     prepared.ChunkBytes, maxResponseBytes: prepared.MaxResponseBytes,
		engineVersion:    prepared.EngineVersion,
		signatureVersion: prepared.SignatureVersion,
	}, nil
}

func prepareConfig(config Config) (Config, error) {
	config.ConnectTimeout = effectiveDuration(config.ConnectTimeout, defaultConnectTimeout)
	config.ReadTimeout = effectiveDuration(config.ReadTimeout, defaultReadTimeout)
	config.WriteTimeout = effectiveDuration(config.WriteTimeout, defaultWriteTimeout)
	config.OverallTimeout = effectiveDuration(config.OverallTimeout, defaultOverallTimeout)
	if config.MaxObjectBytes == 0 {
		config.MaxObjectBytes = defaultMaxObjectBytes
	}
	if config.ChunkBytes == 0 {
		config.ChunkBytes = defaultChunkBytes
	}
	if config.MaxResponseBytes == 0 {
		config.MaxResponseBytes = defaultResponseBytes
	}
	if config.EngineVersion == "" {
		config.EngineVersion = "unknown"
	}
	if config.SignatureVersion == "" {
		config.SignatureVersion = "unknown"
	}
	if !validTimeout(config.ConnectTimeout, config.OverallTimeout) ||
		!validTimeout(config.ReadTimeout, config.OverallTimeout) ||
		!validTimeout(config.WriteTimeout, config.OverallTimeout) ||
		config.OverallTimeout <= 0 || config.OverallTimeout > 30*time.Minute ||
		config.MaxObjectBytes < 1 || config.MaxObjectBytes > maximumObjectBytes ||
		config.ChunkBytes < 1 || config.ChunkBytes > maximumChunkBytes ||
		config.MaxResponseBytes < 16 || config.MaxResponseBytes > maximumResponseBytes ||
		!safeVersion(config.EngineVersion) || !safeVersion(config.SignatureVersion) ||
		len(config.AllowedAddresses) < 1 || len(config.AllowedAddresses) > 32 {
		return Config{}, ErrInvalidConfig
	}

	allowed := make(map[string]struct{}, len(config.AllowedAddresses))
	for _, candidate := range config.AllowedAddresses {
		normalized, err := normalizeEndpoint(config.Network, candidate, config.Production)
		if err != nil {
			return Config{}, ErrInvalidConfig
		}
		allowed[normalized] = struct{}{}
	}
	address, err := normalizeEndpoint(config.Network, config.Address, config.Production)
	if err != nil {
		return Config{}, ErrInvalidConfig
	}
	if _, ok := allowed[address]; !ok {
		return Config{}, ErrEndpointDenied
	}
	config.Address = address

	switch config.Network {
	case NetworkUnix:
		if config.TLSConfig != nil || config.AllowPlaintext {
			return Config{}, ErrInvalidConfig
		}
	case NetworkTCP:
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return Config{}, ErrInvalidConfig
		}
		if config.TLSConfig == nil {
			if config.Production || !config.AllowPlaintext {
				return Config{}, ErrInvalidConfig
			}
		} else {
			if config.AllowPlaintext || config.TLSConfig.InsecureSkipVerify {
				return Config{}, ErrInvalidConfig
			}
			cloned := config.TLSConfig.Clone()
			if cloned.MinVersion < tls.VersionTLS12 {
				cloned.MinVersion = tls.VersionTLS12
			}
			normalizedServerName := normalizeHost(cloned.ServerName)
			if cloned.ServerName == "" {
				cloned.ServerName = host
			} else if normalizedServerName != normalizeHost(host) {
				return Config{}, ErrInvalidConfig
			}
			cloned.ServerName = host
			config.TLSConfig = cloned
		}
	default:
		return Config{}, ErrInvalidConfig
	}
	return config, nil
}

func (scanner *Scanner) Scan(
	ctx context.Context,
	object objectstore.Object,
) (objectstore.ScanResult, error) {
	if scanner == nil || scanner.source == nil || scanner.dial == nil || ctx == nil {
		return objectstore.ScanResult{}, ErrInvalidConfig
	}
	base := scanner.result("error", "invalid_object")
	if !validObject(object, scanner.maxObjectBytes) {
		return base, ErrInvalidObject
	}
	if err := ctx.Err(); err != nil {
		return scanner.contextError(err)
	}

	operationContext, cancel := context.WithTimeoutCause(ctx, scanner.overallTimeout, ErrTimeout)
	defer cancel()
	stream, err := scanner.source.Open(operationContext, object)
	if err != nil || stream == nil {
		return scanner.operationError(ctx, operationContext, "source_unavailable", ErrSourceUnavailable)
	}
	content := &onceReadCloser{ReadCloser: stream}
	defer func() { _ = content.Close() }()

	connection, err := scanner.connect(operationContext)
	if err != nil {
		if cancellation := operationCancellation(ctx, operationContext); cancellation != nil {
			if errors.Is(cancellation, ErrTimeout) {
				return scanner.result("error", "scan_timeout"), ErrTimeout
			}
			return scanner.contextError(cancellation)
		}
		if errors.Is(err, ErrTimeout) {
			return scanner.result("error", "scan_timeout"), ErrTimeout
		}
		return scanner.operationError(ctx, operationContext, "transport_error", ErrTransport)
	}
	defer func() { _ = connection.Close() }()
	stopCancellation := context.AfterFunc(operationContext, func() {
		_ = content.Close()
		_ = connection.Close()
	})
	defer stopCancellation()

	response, err := scanner.exchange(operationContext, connection, content, object)
	if err != nil {
		return scanner.classifyExchangeError(ctx, operationContext, err)
	}
	if closeErr := content.Close(); closeErr != nil {
		return scanner.result("error", "source_unavailable"), ErrSourceUnavailable
	}
	return scanner.parseResponse(response)
}

func (scanner *Scanner) connect(ctx context.Context) (net.Conn, error) {
	connectContext, cancel := context.WithTimeout(ctx, scanner.connectTimeout)
	defer cancel()
	connection, err := scanner.dial(connectContext, scanner.network, scanner.address)
	if err != nil {
		if connectContext.Err() != nil {
			return nil, ErrTimeout
		}
		return nil, err
	}
	if scanner.network != NetworkTCP || scanner.tlsConfig == nil {
		return connection, nil
	}
	tlsConnection := tls.Client(connection, scanner.tlsConfig.Clone())
	if err := tlsConnection.HandshakeContext(connectContext); err != nil {
		_ = connection.Close()
		if connectContext.Err() != nil {
			return nil, ErrTimeout
		}
		return nil, err
	}
	return tlsConnection, nil
}

func (scanner *Scanner) exchange(
	ctx context.Context,
	connection net.Conn,
	content io.Reader,
	object objectstore.Object,
) ([]byte, error) {
	if err := scanner.write(ctx, connection, []byte("zINSTREAM\x00")); err != nil {
		return nil, err
	}
	hasher := sha256.New()
	buffer := make([]byte, scanner.chunkBytes)
	remaining := object.SizeBytes
	for remaining > 0 {
		length := int64(len(buffer))
		if remaining < length {
			length = remaining
		}
		chunk := buffer[:int(length)]
		if err := readExactly(ctx, content, chunk); err != nil {
			return nil, err
		}
		_, _ = hasher.Write(chunk)
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(len(chunk)))
		if err := scanner.write(ctx, connection, header[:]); err != nil {
			return nil, err
		}
		if err := scanner.write(ctx, connection, chunk); err != nil {
			return nil, err
		}
		remaining -= length
	}
	if err := requireEOF(ctx, content); err != nil {
		return nil, err
	}
	if nonzeroHash(object.ContentHash) && subtle.ConstantTimeCompare(
		hasher.Sum(nil), object.ContentHash[:],
	) != 1 {
		return nil, ErrIntegrityMismatch
	}
	if err := scanner.write(ctx, connection, []byte{0, 0, 0, 0}); err != nil {
		return nil, err
	}
	return scanner.readResponse(ctx, connection)
}

func (scanner *Scanner) write(ctx context.Context, connection net.Conn, value []byte) error {
	if err := setDeadline(ctx, connection.SetWriteDeadline, scanner.writeTimeout); err != nil {
		return err
	}
	for len(value) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		written, err := connection.Write(value)
		if written < 0 || written > len(value) || (written == 0 && err == nil) {
			return ErrTransport
		}
		value = value[written:]
		if err != nil {
			return err
		}
	}
	return nil
}

func (scanner *Scanner) readResponse(ctx context.Context, connection net.Conn) ([]byte, error) {
	if err := setDeadline(ctx, connection.SetReadDeadline, scanner.readTimeout); err != nil {
		return nil, err
	}
	limited := &io.LimitedReader{R: connection, N: int64(scanner.maxResponseBytes + 1)}
	reader := bufio.NewReaderSize(limited, minimum(scanner.maxResponseBytes+1, 4096))
	response, err := reader.ReadBytes(0)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			return nil, ErrTimeout
		}
		if errors.Is(err, io.EOF) {
			return nil, ErrProtocol
		}
		return nil, ErrTransport
	}
	if len(response) < 2 || len(response) > scanner.maxResponseBytes+1 ||
		response[len(response)-1] != 0 {
		return nil, ErrProtocol
	}
	return append([]byte(nil), response[:len(response)-1]...), nil
}

func (scanner *Scanner) parseResponse(response []byte) (objectstore.ScanResult, error) {
	if string(response) == "stream: OK" {
		return scanner.result("clean", "clean"), nil
	}
	const prefix = "stream: "
	if !strings.HasPrefix(string(response), prefix) {
		return scanner.result("error", "protocol_error"), ErrProtocol
	}
	detail := string(response[len(prefix):])
	switch {
	case strings.HasSuffix(detail, " FOUND"):
		signature := strings.TrimSuffix(detail, " FOUND")
		if !safeEngineDetail(signature) {
			return scanner.result("error", "protocol_error"), ErrProtocol
		}
		// The engine signature can contain customer-controlled file names or
		// changing signature labels. Return only a stable non-sensitive code.
		return scanner.result("infected", "malware_found"), nil
	case strings.HasSuffix(detail, " ERROR"):
		engineDetail := strings.TrimSuffix(detail, " ERROR")
		if !safeEngineDetail(engineDetail) {
			return scanner.result("error", "protocol_error"), ErrProtocol
		}
		return scanner.result("error", "engine_error"), ErrScanFailed
	default:
		return scanner.result("error", "protocol_error"), ErrProtocol
	}
}

func (scanner *Scanner) classifyExchangeError(
	parent context.Context,
	operation context.Context,
	err error,
) (objectstore.ScanResult, error) {
	if cancellation := operationCancellation(parent, operation); cancellation != nil {
		if !errors.Is(cancellation, ErrTimeout) {
			return scanner.contextError(cancellation)
		}
		return scanner.result("error", "scan_timeout"), ErrTimeout
	}
	if errors.Is(err, ErrTimeout) || isTimeout(err) {
		return scanner.result("error", "scan_timeout"), ErrTimeout
	}
	switch {
	case errors.Is(err, ErrSizeMismatch):
		return scanner.result("error", "size_mismatch"), ErrSizeMismatch
	case errors.Is(err, ErrIntegrityMismatch):
		return scanner.result("error", "integrity_mismatch"), ErrIntegrityMismatch
	case errors.Is(err, ErrSourceUnavailable):
		return scanner.result("error", "source_unavailable"), ErrSourceUnavailable
	case errors.Is(err, ErrProtocol):
		return scanner.result("error", "protocol_error"), ErrProtocol
	default:
		return scanner.result("error", "transport_error"), ErrTransport
	}
}

func (scanner *Scanner) operationError(
	parent context.Context,
	operation context.Context,
	code string,
	fallback error,
) (objectstore.ScanResult, error) {
	if cancellation := operationCancellation(parent, operation); cancellation != nil {
		if !errors.Is(cancellation, ErrTimeout) {
			return scanner.contextError(cancellation)
		}
		return scanner.result("error", "scan_timeout"), ErrTimeout
	}
	return scanner.result("error", code), fallback
}

func operationCancellation(parent, operation context.Context) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if deadline, ok := parent.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if err := operation.Err(); err != nil {
		if errors.Is(context.Cause(operation), ErrTimeout) {
			return ErrTimeout
		}
		return err
	}
	return nil
}

func (scanner *Scanner) result(status, code string) objectstore.ScanResult {
	return objectstore.ScanResult{
		Status: status, Engine: "clamav", EngineVersion: scanner.engineVersion,
		SignatureVersion: scanner.signatureVersion, ResultCode: code,
	}
}

func (scanner *Scanner) contextError(err error) (objectstore.ScanResult, error) {
	if errors.Is(err, context.DeadlineExceeded) {
		return scanner.result("error", "scan_timeout"), err
	}
	return scanner.result("error", "canceled"), err
}

type onceReadCloser struct {
	io.ReadCloser
	once sync.Once
	err  error
}

func (stream *onceReadCloser) Close() error {
	stream.once.Do(func() { stream.err = stream.ReadCloser.Close() })
	return stream.err
}

func readExactly(ctx context.Context, source io.Reader, target []byte) error {
	offset := 0
	emptyReads := 0
	for offset < len(target) {
		if err := ctx.Err(); err != nil {
			return err
		}
		read, err := source.Read(target[offset:])
		if read < 0 || read > len(target)-offset {
			return ErrSourceUnavailable
		}
		offset += read
		if err != nil {
			if errors.Is(err, io.EOF) {
				if offset == len(target) {
					return nil
				}
				return ErrSizeMismatch
			}
			return ErrSourceUnavailable
		}
		if read == 0 {
			emptyReads++
			if emptyReads > maximumEmptyReads {
				return ErrSourceUnavailable
			}
		} else {
			emptyReads = 0
		}
	}
	return nil
}

func requireEOF(ctx context.Context, source io.Reader) error {
	var probe [1]byte
	for emptyReads := 0; emptyReads <= maximumEmptyReads; emptyReads++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		read, err := source.Read(probe[:])
		if read < 0 || read > 1 {
			return ErrSourceUnavailable
		}
		if read > 0 {
			return ErrSizeMismatch
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrSourceUnavailable
		}
	}
	return ErrSourceUnavailable
}

func setDeadline(
	ctx context.Context,
	setter func(time.Time) error,
	timeout time.Duration,
) error {
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	return setter(deadline)
}

func validObject(object objectstore.Object, maximum int64) bool {
	if object.SizeBytes < 0 || object.SizeBytes > maximum || !allowedBucket(object.Bucket) ||
		!nonzeroHash(object.ContentHash) {
		return false
	}
	key, err := objectstore.ParseKey(object.Key)
	return err == nil && key.TenantID == object.TenantID && key.ObjectID == object.ID &&
		objectstore.ValidMediaObjectMetadata(object.Bucket, key.Category, object.DeclaredMIME, object.DetectedMIME)
}

func normalizeEndpoint(network, value string, production bool) (string, error) {
	if len(value) < 1 || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
		return "", ErrInvalidConfig
	}
	switch network {
	case NetworkUnix:
		cleaned := filepath.Clean(value)
		if !filepath.IsAbs(value) || cleaned != value || cleaned == "/" ||
			(production && (cleaned == "/tmp" || strings.HasPrefix(cleaned, "/tmp/") ||
				cleaned == "/var/tmp" || strings.HasPrefix(cleaned, "/var/tmp/"))) {
			return "", ErrInvalidConfig
		}
		return cleaned, nil
	case NetworkTCP:
		host, portText, err := net.SplitHostPort(value)
		if err != nil {
			return "", ErrInvalidConfig
		}
		host = normalizeHost(host)
		port, err := strconv.Atoi(portText)
		if !validHost(host) || err != nil || port < 1 || port > 65535 {
			return "", ErrInvalidConfig
		}
		return net.JoinHostPort(host, strconv.Itoa(port)), nil
	default:
		return "", ErrInvalidConfig
	}
}

func normalizeHost(value string) string {
	return strings.ToLower(strings.TrimSuffix(value, "."))
}

func validHost(value string) bool {
	if len(value) < 1 || len(value) > 253 || strings.ContainsAny(value, "* /\\\t") ||
		strings.Contains(value, "%") {
		return false
	}
	if address := net.ParseIP(value); address != nil {
		return true
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func safeVersion(value string) bool {
	if len(value) < 1 || len(value) > 63 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			strings.ContainsRune("._+-", character) {
			continue
		}
		return false
	}
	return true
}

func safeEngineDetail(value string) bool {
	if len(value) < 1 || len(value) > 512 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character > 0x7e {
			return false
		}
	}
	return true
}

func allowedBucket(value string) bool {
	switch value {
	case "tenant-documents", "imports-quarantine", "exports",
		"kep-evidence", "audit-evidence", "branding", "media-assets":
		return true
	default:
		return false
	}
}

func nonzeroHash(value [32]byte) bool {
	var zero [32]byte
	return value != zero
}

func validTimeout(value, overall time.Duration) bool {
	return value > 0 && value <= 5*time.Minute && value <= overall
}

func effectiveDuration(value, fallback time.Duration) time.Duration {
	if value == 0 {
		return fallback
	}
	return value
}

func isTimeout(err error) bool {
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}

func minimum(left, right int) int {
	if left < right {
		return left
	}
	return right
}

var _ objectstore.MalwareScanner = (*Scanner)(nil)
