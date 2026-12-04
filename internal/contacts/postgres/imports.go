package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kosmazlabs/smsforge/internal/contacts"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
	platformpostgres "github.com/kosmazlabs/smsforge/internal/platform/postgres"
)

var (
	ErrSourceBinding   = errors.New("contacts postgres: import source binding invalid")
	ErrSourceIntegrity = errors.New("contacts postgres: import source integrity mismatch")
)

type ImportJob struct {
	ID              string                   `json:"id"`
	SourceObjectID  string                   `json:"source_object_id"`
	Format          string                   `json:"format"`
	Status          string                   `json:"status"`
	Mapping         json.RawMessage          `json:"mapping"`
	DuplicatePolicy contacts.DuplicatePolicy `json:"duplicate_policy"`
	TotalRows       int64                    `json:"total_rows"`
	AcceptedRows    int64                    `json:"accepted_rows"`
	RejectedRows    int64                    `json:"rejected_rows"`
	DuplicateRows   int64                    `json:"duplicate_rows"`
	StartedAt       *time.Time               `json:"started_at,omitempty"`
	CompletedAt     *time.Time               `json:"completed_at,omitempty"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
}

type ImportError struct {
	ID        string    `json:"id"`
	Row       int64     `json:"row"`
	Column    string    `json:"column,omitempty"`
	Code      string    `json:"code"`
	CreatedAt time.Time `json:"created_at"`
}

type ImportErrorPage struct {
	Items      []ImportError `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

func (repository *Repository) CreateImportJob(
	ctx context.Context,
	scope platformpostgres.Scope,
	id, sourceObjectID, format string,
) (ImportJob, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(id) ||
		!validUUID(sourceObjectID) || (format != "csv" && format != "xlsx") {
		return ImportJob{}, ErrInvalidInput
	}
	objectKey, err := objectstore.BuildKey(scope.TenantID, "imports", sourceObjectID)
	if err != nil {
		return ImportJob{}, ErrInvalidInput
	}
	mimeType, _ := importMIME(format)
	var result ImportJob
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		scanErr := scanImportJob(database.QueryRow(ctx, `
			INSERT INTO contacts.import_jobs (
				id, deployment_id, tenant_id, source_object_id,
				format, created_by
			)
			SELECT $1, $2, $3, source.id, $5, $6
			  FROM objectstore.objects AS source
			 WHERE source.deployment_id = $2
			   AND source.tenant_id = $3
			   AND source.id = $4
			   AND source.object_key = $7
			   AND source.bucket = 'imports-quarantine'
			   AND source.category = 'imports'
			   AND source.state = 'available'
			   AND source.scan_status = 'clean'
			   AND source.byte_size > 0
			   AND pg_catalog.octet_length(source.content_sha256) = 32
			   AND source.content_sha256 <>
			       pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
			   AND source.declared_mime = $8
			   AND source.detected_mime = $8
			   AND EXISTS (
			       SELECT 1
			         FROM objectstore.scan_results AS scan
			        WHERE scan.deployment_id = source.deployment_id
			          AND scan.tenant_id = source.tenant_id
			          AND scan.object_id = source.id
			          AND scan.result = 'clean'
			   )
			RETURNING id, source_object_id, format, status, mapping,
				duplicate_policy, total_rows, accepted_rows, rejected_rows,
				duplicate_rows, started_at, completed_at, created_at, updated_at
		`, id, scope.DeploymentID, scope.TenantID, sourceObjectID,
			format, scope.ActorID, objectKey, mimeType), &result)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return ErrReference
		}
		return scanErr
	})
	if err != nil {
		if errors.Is(err, ErrReference) {
			return ImportJob{}, ErrReference
		}
		return ImportJob{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) GetImportJob(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (ImportJob, error) {
	if repository == nil || !validReadScope(scope) || !validUUID(id) {
		return ImportJob{}, ErrInvalidInput
	}
	var result ImportJob
	err := repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		return scanImportJob(database.QueryRow(ctx, `
			SELECT id, source_object_id, format, status, mapping,
				duplicate_policy, total_rows, accepted_rows, rejected_rows,
				duplicate_rows, started_at, completed_at, created_at, updated_at
			  FROM contacts.import_jobs
			 WHERE tenant_id = $1 AND id = $2
		`, scope.TenantID, id), &result)
	})
	if err != nil {
		return ImportJob{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) CancelImportJob(
	ctx context.Context,
	scope platformpostgres.Scope,
	id string,
) (ImportJob, error) {
	if repository == nil || !validActorScope(scope) || !validUUID(id) {
		return ImportJob{}, ErrInvalidInput
	}
	var result ImportJob
	err := repository.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		return scanImportJob(database.QueryRow(ctx, `
			UPDATE contacts.import_jobs
			   SET status = 'cancelled', completed_at = statement_timestamp()
			 WHERE tenant_id = $1 AND id = $2
			   AND status IN ('uploaded', 'previewing', 'mapping_required', 'ready')
			RETURNING id, source_object_id, format, status, mapping,
				duplicate_policy, total_rows, accepted_rows, rejected_rows,
				duplicate_rows, started_at, completed_at, created_at, updated_at
		`, scope.TenantID, id), &result)
	})
	if err != nil {
		return ImportJob{}, classify(err)
	}
	return result, nil
}

func (repository *Repository) ListImportErrors(
	ctx context.Context,
	scope platformpostgres.Scope,
	jobID string,
	page PageRequest,
) (ImportErrorPage, error) {
	if repository == nil || !validReadScope(scope) || !validUUID(jobID) {
		return ImportErrorPage{}, ErrInvalidInput
	}
	limit, cursor, err := repository.cursors.parse(page)
	if err != nil {
		return ImportErrorPage{}, err
	}
	result := ImportErrorPage{Items: make([]ImportError, 0, limit)}
	err = repository.transactions.WithinTenantTx(ctx, scope, func(database DBTX) error {
		query := `
			SELECT id, row_number, coalesce(column_key, ''), error_code, created_at
			  FROM contacts.import_errors
			 WHERE tenant_id = $1 AND import_job_id = $2
			 ORDER BY created_at DESC, id DESC LIMIT $3`
		arguments := []any{scope.TenantID, jobID, limit + 1}
		if cursor != nil {
			query = `
				SELECT id, row_number, coalesce(column_key, ''), error_code, created_at
				  FROM contacts.import_errors
				 WHERE tenant_id = $1 AND import_job_id = $2
				   AND (created_at, id) < ($3, $4)
				 ORDER BY created_at DESC, id DESC LIMIT $5`
			arguments = []any{scope.TenantID, jobID, cursor.At, cursor.ID, limit + 1}
		}
		rows, err := database.Query(ctx, query, arguments...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item ImportError
			if err := rows.Scan(
				&item.ID, &item.Row, &item.Column, &item.Code, &item.CreatedAt,
			); err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if rows.Err() != nil {
			return rows.Err()
		}
		if len(result.Items) > limit {
			result.Items = result.Items[:limit]
			last := result.Items[len(result.Items)-1]
			result.NextCursor = repository.cursors.encode(last.CreatedAt, last.ID)
		}
		return nil
	})
	if err != nil {
		return ImportErrorPage{}, classify(err)
	}
	return result, nil
}

type EncryptedFields struct {
	MSISDNCiphertext     json.RawMessage
	FirstNameCiphertext  json.RawMessage
	LastNameCiphertext   json.RawMessage
	AttributesCiphertext json.RawMessage
}

// PIIEncryptor must use an authenticated cipher and a tenant-scoped key. It
// receives plaintext only in memory and must not log or retain it.
type PIIEncryptor interface {
	EncryptImportedContact(
		context.Context,
		string,
		contacts.ImportedContact,
	) (EncryptedFields, error)
}

type Runner struct {
	transactions TenantTransactor
	tokenizer    contacts.Tokenizer
	encryptor    PIIEncryptor
	workbooks    contacts.WorkbookOpener
}

func NewRunner(
	pool *platformpostgres.Pool,
	tokenizer contacts.Tokenizer,
	encryptor PIIEncryptor,
	workbooks contacts.WorkbookOpener,
) (*Runner, error) {
	return NewRunnerWithTransactor(
		PoolTransactor{Pool: pool}, tokenizer, encryptor, workbooks,
	)
}

func NewRunnerWithTransactor(
	transactions TenantTransactor,
	tokenizer contacts.Tokenizer,
	encryptor PIIEncryptor,
	workbooks contacts.WorkbookOpener,
) (*Runner, error) {
	if transactions == nil || tokenizer == nil || encryptor == nil {
		return nil, ErrInvalidInput
	}
	return &Runner{
		transactions: transactions, tokenizer: tokenizer,
		encryptor: encryptor, workbooks: workbooks,
	}, nil
}

func (runner *Runner) Run(
	ctx context.Context,
	scope platformpostgres.Scope,
	jobID string,
	source objectstore.ImportFile,
	mapping contacts.Mapping,
	policy contacts.DuplicatePolicy,
	hasHeader bool,
) (contacts.Result, error) {
	if runner == nil || ctx == nil || !validActorScope(scope) || !validUUID(jobID) {
		return contacts.Result{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return contacts.Result{}, err
	}
	var result contacts.Result
	err := runner.transactions.WithinSerializableTenantTx(ctx, scope, func(database DBTX) error {
		job, lockErr := lockImportJob(ctx, database, scope, jobID)
		if lockErr != nil {
			return lockErr
		}
		if job.Status == "completed" {
			result = contacts.Result{
				TotalRows: job.TotalRows, AcceptedRows: job.AcceptedRows,
				RejectedRows: job.RejectedRows, DuplicateRows: job.DuplicateRows,
			}
			return nil
		}
		if job.Status != "uploaded" && job.Status != "mapping_required" && job.Status != "ready" {
			return ErrInvalidState
		}
		if source == nil {
			return ErrSourceBinding
		}
		sourceMetadata := source.Metadata()
		lockedSource, category, cleanEvidence, lockErr := lockImportSource(
			ctx, database, scope, job.SourceObjectID,
		)
		if lockErr != nil {
			if errors.Is(lockErr, pgx.ErrNoRows) {
				return ErrSourceBinding
			}
			return lockErr
		}
		if !validImportSourceBinding(
			scope, job, sourceMetadata, lockedSource, category, cleanEvidence,
		) {
			return ErrSourceBinding
		}
		mappingJSON, mappingErr := marshalMapping(mapping)
		if mappingErr != nil {
			return ErrInvalidInput
		}
		affected, err := database.Exec(ctx, `
			UPDATE contacts.import_jobs
			   SET status = 'running', mapping = $4, duplicate_policy = $5,
			       started_at = statement_timestamp(), completed_at = NULL
			 WHERE deployment_id = $1 AND tenant_id = $2 AND id = $3
			   AND status = $6
		`, scope.DeploymentID, scope.TenantID, jobID, mappingJSON, policy, job.Status)
		if err != nil {
			return err
		}
		if affected != 1 {
			return ErrInvalidState
		}
		offset, seekErr := source.Seek(0, io.SeekStart)
		if seekErr != nil || offset != 0 {
			if seekErr == nil {
				seekErr = ErrSourceIntegrity
			}
			return errors.Join(ErrSourceIntegrity, seekErr)
		}
		bindingReader := newImportBindingReader(
			source, lockedSource.SizeBytes, lockedSource.ContentHash,
		)
		rows, closer, rowsErr := runner.openImportRows(
			ctx, job.Format, bindingReader, hasHeader,
		)
		if rowsErr != nil {
			return rowsErr
		}
		importer := contacts.Importer{
			Tokenizer: runner.tokenizer,
			Deduplicator: &transactionDeduplicator{
				context: ctx, database: database,
			},
			Sink: &transactionContactSink{
				context: ctx, database: database, scope: scope,
				encryptor: runner.encryptor, source: job.Format,
			},
			Errors: &transactionErrorSink{
				context: ctx, database: database, scope: scope, jobID: jobID,
			},
		}
		imported, importErr := importer.ImportRows(
			ctx, scope.TenantID, rows, mapping, policy,
		)
		if closer != nil {
			if closeErr := closer.Close(); importErr == nil && closeErr != nil {
				importErr = errors.Join(ErrSourceIntegrity, closeErr)
			}
		}
		if importErr != nil {
			return importErr
		}
		if verifyErr := bindingReader.Verify(); verifyErr != nil {
			return verifyErr
		}
		result = imported
		affected, err = database.Exec(ctx, `
			UPDATE contacts.import_jobs
			   SET status = 'completed', total_rows = $4, accepted_rows = $5,
			       rejected_rows = $6, duplicate_rows = $7,
			       completed_at = statement_timestamp()
			 WHERE deployment_id = $1 AND tenant_id = $2 AND id = $3
			   AND status = 'running'
		`, scope.DeploymentID, scope.TenantID, jobID,
			result.TotalRows, result.AcceptedRows,
			result.RejectedRows, result.DuplicateRows)
		if err != nil {
			return err
		}
		if affected != 1 {
			return ErrInvalidState
		}
		return nil
	})
	if err != nil {
		if isImportDomainError(err) {
			return contacts.Result{}, err
		}
		return contacts.Result{}, classify(err)
	}
	return result, nil
}

func (runner *Runner) openImportRows(
	ctx context.Context,
	format string,
	input io.Reader,
	hasHeader bool,
) (contacts.RowReader, io.Closer, error) {
	switch format {
	case "csv":
		rows, err := contacts.NewCSVRowReader(
			input, ',', contacts.DefaultMaxRecordBytes, contacts.DefaultMaxColumns,
		)
		if err != nil {
			return nil, nil, err
		}
		if hasHeader {
			if _, err := rows.Next(ctx); err != nil {
				return nil, nil, errors.Join(ErrSourceIntegrity, err)
			}
		}
		return rows, nil, nil
	case "xlsx":
		if runner.workbooks == nil {
			return nil, nil, contacts.ErrXLSXAdapterRequired
		}
		return contacts.OpenXLSX(ctx, runner.workbooks, input)
	default:
		return nil, nil, ErrSourceBinding
	}
}

func lockImportJob(
	ctx context.Context,
	database DBTX,
	scope platformpostgres.Scope,
	jobID string,
) (ImportJob, error) {
	var job ImportJob
	err := scanImportJob(database.QueryRow(ctx, `
		SELECT id, source_object_id, format, status, mapping,
			duplicate_policy, total_rows, accepted_rows, rejected_rows,
			duplicate_rows, started_at, completed_at, created_at, updated_at
		  FROM contacts.import_jobs
		 WHERE deployment_id = $1 AND tenant_id = $2 AND id = $3
		 FOR UPDATE
	`, scope.DeploymentID, scope.TenantID, jobID), &job)
	return job, err
}

func lockImportSource(
	ctx context.Context,
	database DBTX,
	scope platformpostgres.Scope,
	sourceObjectID string,
) (objectstore.Object, string, bool, error) {
	var source objectstore.Object
	var category string
	var contentHash []byte
	var cleanEvidence bool
	err := database.QueryRow(ctx, `
		SELECT source.id::text, source.tenant_id::text, source.bucket,
			source.category, source.object_key, source.state, source.scan_status,
			COALESCE(source.declared_mime, ''), COALESCE(source.detected_mime, ''),
			COALESCE(source.byte_size, -1), COALESCE(source.content_sha256, ''::bytea),
			EXISTS (
				SELECT 1
				  FROM objectstore.scan_results AS scan
				 WHERE scan.deployment_id = source.deployment_id
				   AND scan.tenant_id = source.tenant_id
				   AND scan.object_id = source.id
				   AND scan.result = 'clean'
			)
		  FROM objectstore.objects AS source
		 WHERE source.deployment_id = $1
		   AND source.tenant_id = $2
		   AND source.id = $3
		 FOR SHARE OF source
	`, scope.DeploymentID, scope.TenantID, sourceObjectID).Scan(
		&source.ID, &source.TenantID, &source.Bucket, &category, &source.Key,
		&source.State, &source.ScanStatus, &source.DeclaredMIME,
		&source.DetectedMIME, &source.SizeBytes, &contentHash, &cleanEvidence,
	)
	if err != nil {
		return objectstore.Object{}, "", false, err
	}
	if len(contentHash) == sha256.Size {
		copy(source.ContentHash[:], contentHash)
	}
	return source, category, cleanEvidence, nil
}

func validImportSourceBinding(
	scope platformpostgres.Scope,
	job ImportJob,
	metadata objectstore.Object,
	locked objectstore.Object,
	category string,
	cleanEvidence bool,
) bool {
	mimeType, ok := importMIME(job.Format)
	canonical, keyErr := objectstore.BuildKey(scope.TenantID, "imports", job.SourceObjectID)
	if !ok || keyErr != nil || !cleanEvidence || metadata.ID != job.SourceObjectID ||
		metadata.TenantID != scope.TenantID || metadata.Bucket != "imports-quarantine" ||
		metadata.Key != canonical || metadata.State != "available" ||
		metadata.ScanStatus != "clean" || metadata.DeclaredMIME != mimeType ||
		metadata.DetectedMIME != mimeType || metadata.SizeBytes < 1 ||
		zeroImportHash(metadata.ContentHash) || category != "imports" {
		return false
	}
	return locked.ID == metadata.ID && locked.TenantID == metadata.TenantID &&
		locked.Bucket == metadata.Bucket && locked.Key == metadata.Key &&
		locked.State == metadata.State && locked.ScanStatus == metadata.ScanStatus &&
		locked.DeclaredMIME == metadata.DeclaredMIME &&
		locked.DetectedMIME == metadata.DetectedMIME &&
		locked.SizeBytes == metadata.SizeBytes &&
		subtle.ConstantTimeCompare(locked.ContentHash[:], metadata.ContentHash[:]) == 1
}

func importMIME(format string) (string, bool) {
	switch format {
	case "csv":
		return "text/csv", true
	case "xlsx":
		return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", true
	default:
		return "", false
	}
}

func zeroImportHash(value [sha256.Size]byte) bool {
	var zero [sha256.Size]byte
	return value == zero
}

type importBindingReader struct {
	source       io.Reader
	expectedSize int64
	expectedHash [sha256.Size]byte
	hasher       hash.Hash
	read         int64
	eof          bool
}

func newImportBindingReader(
	source io.Reader,
	expectedSize int64,
	expectedHash [sha256.Size]byte,
) *importBindingReader {
	return &importBindingReader{
		source: source, expectedSize: expectedSize, expectedHash: expectedHash,
		hasher: sha256.New(),
	}
}

func (reader *importBindingReader) Read(target []byte) (int, error) {
	if reader == nil || reader.source == nil {
		return 0, ErrSourceIntegrity
	}
	if len(target) == 0 {
		return 0, nil
	}
	if reader.eof {
		return 0, io.EOF
	}
	remaining := reader.expectedSize - reader.read
	if remaining < 0 {
		return 0, ErrSourceIntegrity
	}
	readTarget := target
	if int64(len(readTarget)) > remaining+1 {
		readTarget = readTarget[:remaining+1]
	}
	count, err := reader.source.Read(readTarget)
	if int64(count) > remaining {
		accepted := int(remaining)
		if accepted > 0 {
			_, _ = reader.hasher.Write(readTarget[:accepted])
			reader.read += int64(accepted)
		}
		return accepted, ErrSourceIntegrity
	}
	if count > 0 {
		_, _ = reader.hasher.Write(readTarget[:count])
		reader.read += int64(count)
	}
	if errors.Is(err, io.EOF) {
		reader.eof = true
		return count, io.EOF
	}
	if err != nil {
		return count, errors.Join(ErrSourceIntegrity, err)
	}
	return count, nil
}

func (reader *importBindingReader) Verify() error {
	if reader == nil || !reader.eof || reader.read != reader.expectedSize ||
		subtle.ConstantTimeCompare(reader.hasher.Sum(nil), reader.expectedHash[:]) != 1 {
		return ErrSourceIntegrity
	}
	return nil
}

type transactionDeduplicator struct {
	context  context.Context
	database DBTX
}

func (deduper *transactionDeduplicator) SeenOrAdd(
	_ context.Context,
	tenantID string,
	token [32]byte,
) (bool, error) {
	var exists bool
	err := deduper.database.QueryRow(deduper.context, `
		SELECT EXISTS (
			SELECT 1 FROM contacts.contacts
			 WHERE tenant_id = $1 AND msisdn_token = $2
		)
	`, tenantID, token[:]).Scan(&exists)
	return exists, err
}

type transactionContactSink struct {
	context   context.Context
	database  DBTX
	scope     platformpostgres.Scope
	encryptor PIIEncryptor
	source    string
}

func (sink *transactionContactSink) Write(
	_ context.Context,
	contact contacts.ImportedContact,
) error {
	encrypted, err := sink.encryptor.EncryptImportedContact(
		sink.context, sink.scope.TenantID, contact,
	)
	if err != nil || !validJSONObject(encrypted.MSISDNCiphertext, maxCiphertextBytes, false) ||
		!validJSONObject(encrypted.FirstNameCiphertext, maxCiphertextBytes, true) ||
		!validJSONObject(encrypted.LastNameCiphertext, maxCiphertextBytes, true) ||
		!validJSONObject(encrypted.AttributesCiphertext, maxAttributesBytes, false) {
		return ErrInvalidInput
	}
	query := `
		INSERT INTO contacts.contacts (
			deployment_id, tenant_id, msisdn_ciphertext, msisdn_token,
			first_name_ciphertext, last_name_ciphertext,
			attributes_ciphertext, source, created_by
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
	if contact.Action == "update" {
		query += `
			ON CONFLICT (tenant_id, msisdn_token) DO UPDATE
			   SET msisdn_ciphertext = excluded.msisdn_ciphertext,
			       first_name_ciphertext = excluded.first_name_ciphertext,
			       last_name_ciphertext = excluded.last_name_ciphertext,
			       attributes_ciphertext = excluded.attributes_ciphertext,
			       status = 'active'`
	} else if contact.Action != "insert" {
		return ErrInvalidInput
	}
	_, err = sink.database.Exec(
		sink.context, query, sink.scope.DeploymentID, sink.scope.TenantID,
		encrypted.MSISDNCiphertext, contact.MSISDNToken[:],
		nullableJSON(encrypted.FirstNameCiphertext),
		nullableJSON(encrypted.LastNameCiphertext),
		encrypted.AttributesCiphertext, sink.source, sink.scope.ActorID,
	)
	return err
}

type transactionErrorSink struct {
	context  context.Context
	database DBTX
	scope    platformpostgres.Scope
	jobID    string
}

func (sink *transactionErrorSink) WriteError(
	_ context.Context,
	importError contacts.ImportError,
) error {
	if importError.Row < 1 || !fieldKeyOrEmpty(importError.Column) ||
		!reasonPattern.MatchString(importError.Code) {
		return ErrInvalidInput
	}
	_, err := sink.database.Exec(sink.context, `
		INSERT INTO contacts.import_errors (
			deployment_id, tenant_id, import_job_id,
			row_number, column_key, error_code
		) VALUES ($1, $2, $3, $4, $5, $6)
	`, sink.scope.DeploymentID, sink.scope.TenantID, sink.jobID,
		importError.Row, nullableString(importError.Column), importError.Code)
	return err
}

func scanImportJob(row Row, target *ImportJob) error {
	return row.Scan(
		&target.ID, &target.SourceObjectID, &target.Format, &target.Status,
		&target.Mapping, &target.DuplicatePolicy, &target.TotalRows,
		&target.AcceptedRows, &target.RejectedRows, &target.DuplicateRows,
		&target.StartedAt, &target.CompletedAt, &target.CreatedAt, &target.UpdatedAt,
	)
}

func marshalMapping(mapping contacts.Mapping) ([]byte, error) {
	if mapping.MSISDN < 0 || mapping.FirstName < -1 || mapping.LastName < -1 ||
		len(mapping.Custom) > 128 {
		return nil, ErrInvalidInput
	}
	custom := make(map[string]int, len(mapping.Custom))
	for key, index := range mapping.Custom {
		if !fieldKeyPattern.MatchString(key) || index < 0 ||
			index >= contacts.DefaultMaxColumns {
			return nil, ErrInvalidInput
		}
		custom[key] = index
	}
	return json.Marshal(map[string]any{
		"msisdn": mapping.MSISDN, "first_name": mapping.FirstName,
		"last_name": mapping.LastName, "custom": custom,
	})
}

func fieldKeyOrEmpty(value string) bool {
	return value == "" || fieldKeyPattern.MatchString(value)
}

func isImportDomainError(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, contacts.ErrInvalidMapping) ||
		errors.Is(err, contacts.ErrMalformedCSV) ||
		errors.Is(err, contacts.ErrMalformedXLSX) ||
		errors.Is(err, contacts.ErrXLSXLimit) ||
		errors.Is(err, contacts.ErrXLSXAdapterRequired) ||
		errors.Is(err, ErrSourceBinding) ||
		errors.Is(err, ErrSourceIntegrity) ||
		errors.Is(err, ErrInvalidInput) ||
		errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrInvalidState)
}
