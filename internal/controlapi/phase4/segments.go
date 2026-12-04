package phase4

import (
	"encoding/json"
	"net/http"
	"strings"
)

type createSegmentRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

func (handler *Handler) createSegment(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionSegmentManage)
	if !ok {
		return
	}
	var input createSegmentRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	input.Name, input.Description = strings.TrimSpace(input.Name), strings.TrimSpace(input.Description)
	if len(input.Name) < 1 || len(input.Name) > 200 || len(input.Description) > 1000 ||
		hasControl(input.Name) || hasControl(input.Description) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.segment.create", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.CreateSegment(request.Context(), scope, ids[0], input.Name, input.Description)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) listSegments(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionSegmentRead)
	if !ok {
		return
	}
	page, valid := pageRequest(request)
	if !valid || len(request.URL.Query()) > 2 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_pagination", false)
		return
	}
	result, err := handler.repository.ListSegments(request.Context(), scope, page)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

func (handler *Handler) getSegment(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionSegmentRead)
	if !ok {
		return
	}
	id := request.PathValue("segment_id")
	if !validUUID(id) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	result, err := handler.repository.GetSegment(request.Context(), scope, id)
	if err != nil {
		handler.writeRepositoryError(writer, request, err)
		return
	}
	response, _ := marshalResponse(http.StatusOK, result)
	writeStoredResponse(writer, response)
}

type addSegmentVersionRequest struct {
	Rule json.RawMessage `json:"rule"`
}

func (handler *Handler) addSegmentVersion(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionSegmentManage)
	if !ok {
		return
	}
	segmentID := request.PathValue("segment_id")
	var input addSegmentVersionRequest
	body, ok := handler.decodeJSON(writer, request, &input)
	if !ok {
		return
	}
	if !validUUID(segmentID) || len(input.Rule) < 2 || len(input.Rule) > 64<<10 {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.segment.version.create", func() (StoredResponseAlias, error) {
		ids, err := newIDs(handler.uuids, 1)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		result, err := handler.repository.AddSegmentVersion(request.Context(), scope, ids[0], segmentID, input.Rule)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusCreated, result)
	})
}

func (handler *Handler) estimateSegment(writer http.ResponseWriter, request *http.Request) {
	scope, ok := handler.authorize(writer, request, PermissionSegmentRead)
	if !ok {
		return
	}
	segmentID := request.PathValue("segment_id")
	body, ok := handler.decodeJSON(writer, request, &struct{}{})
	if !ok {
		return
	}
	if !validUUID(segmentID) {
		handler.writeError(writer, request, http.StatusBadRequest, "invalid_request", false)
		return
	}
	handler.mutate(writer, request, scope, body, "phase4.segment.estimate", func() (StoredResponseAlias, error) {
		result, err := handler.repository.EstimateSegment(request.Context(), scope, segmentID)
		if err != nil {
			return StoredResponseAlias{}, err
		}
		return marshalResponse(http.StatusOK, result)
	})
}
