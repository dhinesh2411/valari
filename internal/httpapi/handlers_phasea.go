package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/scope"
	"github.com/dhinesh2411/valari/internal/source"
	"github.com/dhinesh2411/valari/internal/store"
)

// PhaseARunner executes the async Phase A jobs (source scans, validation
// councils, finding reviews, PoC proofs). The orchestrator implements it.
type PhaseARunner interface {
	StartSourceScan(ctx context.Context, scanID uuid.UUID) error
	StartValidationCouncil(ctx context.Context, councilID uuid.UUID) error
	StartFindingReview(ctx context.Context, reviewID uuid.UUID) error
	StartPOCRun(ctx context.Context, runID uuid.UUID) error
}

func (s *Server) requirePhaseA(w http.ResponseWriter) bool {
	if s.phaseA == nil {
		writeErr(w, http.StatusServiceUnavailable, "runner_unavailable", "Phase A runner is not configured", nil)
		return false
	}
	return true
}

type sourceScanCreateRequest struct {
	EngagementID uuid.UUID       `json:"engagement_id"`
	Name         string          `json:"name"`
	RootPath     string          `json:"root_path"`
	LLMProfileID *uuid.UUID      `json:"llm_profile_id"`
	Options      json.RawMessage `json:"options"`
}

func (s *Server) createSourceScan(w http.ResponseWriter, r *http.Request) {
	var req sourceScanCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.EngagementID == uuid.Nil {
		writeValidation(w, "engagement_id is required")
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), req.EngagementID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	if _, err := scope.Compile(eng.ScopeRules); err != nil {
		writeValidation(w, "engagement scope is empty or invalid: "+err.Error())
		return
	}
	if strings.TrimSpace(req.RootPath) == "" {
		writeValidation(w, "root_path is required")
		return
	}
	root, err := source.ResolveAllowedRoot(req.RootPath, source.AllowedRootsFromEnv())
	if err != nil {
		switch {
		case errors.Is(err, source.ErrNoAllowedRoots):
			writeErr(w, http.StatusForbidden, "source_scan_roots_not_configured",
				"source scanning is disabled: configure VALARI_SOURCE_SCAN_ROOTS with host directories that may be read", nil)
		case errors.Is(err, source.ErrRootOutsideAllowlist):
			writeErr(w, http.StatusForbidden, "source_scan_root_denied",
				"root_path is outside the configured source scan roots", nil)
		default:
			writeValidation(w, "root_path must be an existing readable directory within the configured source scan roots")
		}
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = filepath.Base(root)
	}
	if len(name) > 200 {
		writeValidation(w, "name must be <= 200 chars")
		return
	}
	if req.LLMProfileID != nil {
		if err := s.requireEnabledProfile(r, *req.LLMProfileID); err != nil {
			writeValidation(w, err.Error())
			return
		}
	}
	if len(req.Options) > 0 {
		var opts map[string]any
		if err := json.Unmarshal(req.Options, &opts); err != nil {
			writeValidation(w, "options must be a JSON object")
			return
		}
	}
	// Findings are attached to a hidden completed task so existing finding,
	// evidence and report surfaces work without a separate finding store.
	task, err := s.store.CreateTask(r.Context(), store.CreateTaskParams{
		EngagementID: req.EngagementID,
		Goal:         "Source scan: " + name,
		LLMProfileID: req.LLMProfileID,
		ApprovalMode: "manual",
		ToolIDs:      json.RawMessage("[]"),
	})
	if err != nil {
		s.storeErr(w, err, "task")
		return
	}
	_ = s.store.FinishTask(r.Context(), task.ID, "completed")
	scan, err := s.store.CreateSourceScan(r.Context(), store.CreateSourceScanParams{
		EngagementID: req.EngagementID, TaskID: task.ID, LLMProfileID: req.LLMProfileID,
		Name: name, RootPath: root, Options: req.Options, CreatedBy: userFrom(r.Context()),
	})
	if err != nil {
		s.storeErr(w, err, "source scan")
		return
	}
	writeJSON(w, http.StatusCreated, scan)
}

func (s *Server) listSourceScans(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	engID, err := queryUUID(r, "engagement_id")
	if err != nil {
		writeValidation(w, err.Error())
		return
	}
	items, total, err := s.store.ListSourceScans(r.Context(), engID, limit, offset)
	if err != nil {
		s.storeErr(w, err, "source scans")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) getSourceScan(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	scan, err := s.store.GetSourceScan(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "source scan")
		return
	}
	writeJSON(w, http.StatusOK, scan)
}

func (s *Server) startSourceScan(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseA(w) {
		return
	}
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	scan, err := s.store.GetSourceScan(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "source scan")
		return
	}
	if scan.Status != "queued" {
		writeErr(w, http.StatusConflict, "invalid_state", "source scan is "+scan.Status+"; only queued scans can start", nil)
		return
	}
	if _, err := source.ResolveAllowedRoot(scan.RootPath, source.AllowedRootsFromEnv()); err != nil {
		writeErr(w, http.StatusForbidden, "source_scan_root_denied", "the scan root is no longer allowed: "+err.Error(), nil)
		return
	}
	if err := s.phaseA.StartSourceScan(r.Context(), id); err != nil {
		writeErr(w, http.StatusConflict, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"source_scan_id": id, "status": "starting"})
}

func (s *Server) listSourceCandidates(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetSourceScan(r.Context(), id); err != nil {
		s.storeErr(w, err, "source scan")
		return
	}
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	items, total, err := s.store.ListSourceCandidates(r.Context(), id, limit, offset)
	if err != nil {
		s.storeErr(w, err, "source candidates")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) createValidationCouncil(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseA(w) {
		return
	}
	findingID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetFinding(r.Context(), findingID); err != nil {
		s.storeErr(w, err, "finding")
		return
	}
	council, err := s.store.CreateValidationCouncil(r.Context(), findingID, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "validation council")
		return
	}
	if err := s.phaseA.StartValidationCouncil(r.Context(), council.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, council)
}

func (s *Server) listValidationCouncils(w http.ResponseWriter, r *http.Request) {
	findingID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetFinding(r.Context(), findingID); err != nil {
		s.storeErr(w, err, "finding")
		return
	}
	items, err := s.store.ListValidationCouncils(r.Context(), findingID, 50)
	if err != nil {
		s.storeErr(w, err, "validation councils")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range items {
			sanitizeCouncil(&items[i])
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: len(items), Offset: 0})
}

func (s *Server) getValidationCouncil(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	c, err := s.store.GetValidationCouncil(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "validation council")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		sanitizeCouncil(c)
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) createFindingReview(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseA(w) {
		return
	}
	taskID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	task, err := s.store.GetTask(r.Context(), taskID)
	if err != nil {
		s.storeErr(w, err, "task")
		return
	}
	review, err := s.store.CreateFindingReview(r.Context(), task.EngagementID, task.ID, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "finding review")
		return
	}
	if err := s.phaseA.StartFindingReview(r.Context(), review.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, review)
}

func (s *Server) listFindingReviews(w http.ResponseWriter, r *http.Request) {
	taskID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetTask(r.Context(), taskID); err != nil {
		s.storeErr(w, err, "task")
		return
	}
	items, err := s.store.ListFindingReviews(r.Context(), taskID, 50)
	if err != nil {
		s.storeErr(w, err, "finding reviews")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: len(items), Offset: 0})
}

func (s *Server) getFindingReview(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	rv, err := s.store.GetFindingReview(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "finding review")
		return
	}
	writeJSON(w, http.StatusOK, rv)
}

type pocRunCreateRequest struct {
	Script        string `json:"script"`
	Language      string `json:"language"`
	Prerequisites string `json:"prerequisites"`
	Expected      string `json:"expected"`
}

func (s *Server) createPOCRun(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseA(w) {
		return
	}
	findingID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	finding, err := s.store.GetFinding(r.Context(), findingID)
	if err != nil {
		s.storeErr(w, err, "finding")
		return
	}
	task, err := s.store.GetTask(r.Context(), finding.TaskID)
	if err != nil {
		s.storeErr(w, err, "task")
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), task.EngagementID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	if !s.requireEngagementConsent(w, eng) {
		return
	}
	var req pocRunCreateRequest
	if r.ContentLength == 0 {
		// allow empty body: generate the script with the model
		req = pocRunCreateRequest{}
	} else if !decodeJSON(w, r, &req) {
		return
	}
	lang := strings.ToLower(strings.TrimSpace(req.Language))
	if lang == "" {
		lang = "bash"
	}
	switch lang {
	case "bash", "python", "javascript", "http":
	default:
		writeValidation(w, "language must be bash, python, javascript or http")
		return
	}
	if len(req.Script) > 20000 || len(req.Prerequisites) > 2000 || len(req.Expected) > 2000 {
		writeValidation(w, "script <= 20000 chars, prerequisites/expected <= 2000 chars")
		return
	}
	run, err := s.store.CreatePOCRun(r.Context(), findingID, lang, req.Script, req.Prerequisites, req.Expected, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "poc run")
		return
	}
	if err := s.phaseA.StartPOCRun(r.Context(), run.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) listPOCRuns(w http.ResponseWriter, r *http.Request) {
	findingID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetFinding(r.Context(), findingID); err != nil {
		s.storeErr(w, err, "finding")
		return
	}
	items, err := s.store.ListPOCRuns(r.Context(), findingID, 50)
	if err != nil {
		s.storeErr(w, err, "poc runs")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range items {
			sanitizePOCRun(&items[i])
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: len(items), Offset: 0})
}

func (s *Server) getPOCRun(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	run, err := s.store.GetPOCRun(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "poc run")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		sanitizePOCRun(run)
	}
	writeJSON(w, http.StatusOK, run)
}

var _ = model.Severities

func sanitizeCouncil(c *model.ValidationCouncil) {
	if c == nil {
		return
	}
	c.Advocate = nil
	c.Skeptic = nil
	c.Judge = nil
	c.Reason = "sanitized view: council detail hidden for this role"
}

func sanitizePOCRun(r *model.FindingPOCRun) {
	if r == nil {
		return
	}
	r.Script = ""
	r.Output = ""
	r.ControlOutput = ""
	r.Reason = "sanitized view: PoC script and output hidden for this role"
	r.Prerequisites = ""
	r.Expected = ""
}
