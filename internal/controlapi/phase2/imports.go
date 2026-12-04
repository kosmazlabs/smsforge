package phase2

import (
	"errors"
	"io"
	"net/http"

	"github.com/kosmazlabs/smsforge/internal/contacts"
	contactspg "github.com/kosmazlabs/smsforge/internal/contacts/postgres"
	"github.com/kosmazlabs/smsforge/internal/objectstore"
)

func (handler *Handler) createImportJob(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsImport)
	if !ok {
		return
	}
	var input struct {
		SourceObjectID string `json:"source_object_id"`
		Format         string `json:"format"`
	}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.import.create", func() (StoredResponse, error) {
		id, err := handler.uuids.New()
		if err != nil {
			return StoredResponse{}, err
		}
		result, err := handler.contacts.CreateImportJob(
			request.Context(), scope, id, input.SourceObjectID, input.Format,
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) getImportJob(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsImport)
	if !ok {
		return
	}
	result, err := handler.contacts.GetImportJob(
		request.Context(), scope, request.PathValue("import_id"),
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) cancelImportJob(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsImport)
	if !ok {
		return
	}
	var input struct{}
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	handler.mutate(writer, request, scope, body, "contacts.import.cancel", func() (StoredResponse, error) {
		result, err := handler.contacts.CancelImportJob(
			request.Context(), scope, request.PathValue("import_id"),
		)
		if err != nil {
			return StoredResponse{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}

func (handler *Handler) listImportErrors(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsImport)
	if !ok {
		return
	}
	page, valid := handler.contactsPage(writer, request)
	if !valid {
		return
	}
	result, err := handler.contacts.ListImportErrors(
		request.Context(), scope, request.PathValue("import_id"), page,
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) previewImport(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsImport)
	if !ok {
		return
	}
	var input struct {
		SourceObjectID  string                   `json:"source_object_id"`
		Format          string                   `json:"format"`
		Mapping         contacts.Mapping         `json:"mapping"`
		DuplicatePolicy contacts.DuplicatePolicy `json:"duplicate_policy"`
		HasHeader       bool                     `json:"has_header"`
	}
	if _, decoded := handler.decodeJSON(writer, request, &input); !decoded {
		return
	}
	metadata := importMetadata{
		Format: input.Format, Mapping: input.Mapping,
		DuplicatePolicy: input.DuplicatePolicy, HasHeader: input.HasHeader,
	}
	if !validUUID(input.SourceObjectID) || !validImportMetadata(metadata) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_import_metadata", false)
		return
	}
	file, err := handler.importSource.OpenVerified(
		request.Context(), lifecycleScope(scope), input.SourceObjectID, metadata.Format,
	)
	if err != nil {
		handler.writeImportError(writer, request, err)
		return
	}
	defer file.Close()
	rows, closer, err := handler.previewRows(request, metadata, file)
	if err != nil {
		handler.writeImportError(writer, request, err)
		return
	}
	if closer != nil {
		defer closer.Close()
	}
	if metadata.HasHeader {
		if _, err := rows.Next(request.Context()); err != nil {
			handler.writeImportError(writer, request, err)
			return
		}
	}
	preview, err := contacts.Preview(request.Context(), rows, metadata.Mapping, 100)
	if err != nil {
		handler.writeImportError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, struct {
		Rows []contacts.PreviewRow `json:"rows"`
	}{Rows: preview})
	writeStoredResponse(writer, response)
}

func (handler *Handler) runImport(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorizeTo(writer, request, PermissionContactsImport)
	if !ok {
		return
	}
	if key, err := singleHeader(request.Header, "Idempotency-Key", true); err != nil ||
		!validIdempotencyKey(key) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_idempotency_key", false)
		return
	}
	job, err := handler.contacts.GetImportJob(
		request.Context(), scope, request.PathValue("import_id"),
	)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	if job.Status == "completed" {
		writer.Header().Set("Idempotent-Replayed", "true")
		response, _ := marshalResponse(http.StatusOK, resultFromJob(job))
		writeStoredResponse(writer, response)
		return
	}
	var metadata importMetadata
	if _, decoded := handler.decodeJSON(writer, request, &metadata); !decoded {
		return
	}
	if !validImportMetadata(metadata) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_import_metadata", false)
		return
	}
	if metadata.Format != job.Format {
		handler.writeError(writer, request, http.StatusConflict, "import_format_mismatch", false)
		return
	}
	file, err := handler.importSource.OpenVerified(
		request.Context(), lifecycleScope(scope), job.SourceObjectID, job.Format,
	)
	if err != nil {
		handler.writeImportError(writer, request, err)
		return
	}
	defer file.Close()
	result, err := handler.imports.Run(
		request.Context(), scope, job.ID, file, metadata.Mapping,
		metadata.DuplicatePolicy, metadata.HasHeader,
	)
	if err != nil {
		handler.writeImportError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}
func (handler *Handler) previewRows(
	request *http.Request,
	metadata importMetadata,
	file io.Reader,
) (contacts.RowReader, io.Closer, error) {
	switch metadata.Format {
	case "csv":
		rows, err := contacts.NewCSVRowReader(
			file, ',', contacts.DefaultMaxRecordBytes, contacts.DefaultMaxColumns,
		)
		return rows, nil, err
	case "xlsx":
		if handler.workbooks == nil {
			return nil, nil, contacts.ErrXLSXAdapterRequired
		}
		return contacts.OpenXLSX(request.Context(), handler.workbooks, file)
	default:
		return nil, nil, ErrInvalidRequest
	}
}

func (handler *Handler) writeImportError(
	writer http.ResponseWriter,
	request *http.Request,
	err error,
) {
	switch {
	case errors.Is(err, objectstore.ErrInvalidImportSourceRequest):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_import_source", false)
	case errors.Is(err, objectstore.ErrImportSourceNotReady):
		handler.writeError(writer, request, http.StatusConflict, "import_source_not_ready", false)
	case errors.Is(err, objectstore.ErrImportSourceFormatMismatch):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "import_source_format_mismatch", false)
	case errors.Is(err, objectstore.ErrImportSourceIntegrity):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "import_source_verification_failed", false)
	case errors.Is(err, contactspg.ErrSourceBinding):
		handler.writeError(writer, request, http.StatusConflict, "import_source_changed", false)
	case errors.Is(err, contactspg.ErrSourceIntegrity):
		handler.writeError(writer, request, http.StatusUnprocessableEntity, "import_source_verification_failed", false)
	case errors.Is(err, objectstore.ErrImportSourceUnavailable):
		handler.writeError(writer, request, http.StatusServiceUnavailable, "import_source_unavailable", true)
	case errors.Is(err, ErrInvalidRequest):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_import_metadata", false)
	case errors.Is(err, contacts.ErrXLSXAdapterRequired):
		handler.writeError(writer, request, http.StatusNotImplemented, "xlsx_adapter_unavailable", false)
	case errors.Is(err, contacts.ErrInvalidMapping),
		errors.Is(err, contacts.ErrMalformedCSV):
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_import", false)
	default:
		handler.writeRepositoryError(writer, request, err)
	}
}
func validImportMetadata(metadata importMetadata) bool {
	if (metadata.Format != "csv" && metadata.Format != "xlsx") ||
		(metadata.DuplicatePolicy != contacts.DuplicateSkip &&
			metadata.DuplicatePolicy != contacts.DuplicateUpdate &&
			metadata.DuplicatePolicy != contacts.DuplicateReject) ||
		metadata.Mapping.MSISDN < 0 || metadata.Mapping.MSISDN >= contacts.DefaultMaxColumns ||
		metadata.Mapping.FirstName < -1 || metadata.Mapping.FirstName >= contacts.DefaultMaxColumns ||
		metadata.Mapping.LastName < -1 || metadata.Mapping.LastName >= contacts.DefaultMaxColumns ||
		len(metadata.Mapping.Custom) > 128 {
		return false
	}
	for key, index := range metadata.Mapping.Custom {
		if !safeText(key, 1, 63) || index < 0 || index >= contacts.DefaultMaxColumns {
			return false
		}
	}
	return true
}
func resultFromJob(job contactspg.ImportJob) contacts.Result {
	return contacts.Result{
		TotalRows: job.TotalRows, AcceptedRows: job.AcceptedRows,
		RejectedRows: job.RejectedRows, DuplicateRows: job.DuplicateRows,
	}
}
