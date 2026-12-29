package httpapi

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/coverage"
	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/scope"
	"github.com/dhinesh2411/valari/internal/store"
)

// PhaseBRunner executes the async Phase B jobs (recon, known-issue retests,
// known-issue matching, attack-chain pass). The orchestrator implements it.
type PhaseBRunner interface {
	StartRecon(ctx context.Context, runID uuid.UUID) error
	StartKnownIssueRetest(ctx context.Context, runIDs []uuid.UUID) error
	StartKnownIssueMatch(ctx context.Context, matchID uuid.UUID) error
	StartAttackChains(ctx context.Context, chainID uuid.UUID) error
}

func (s *Server) requirePhaseB(w http.ResponseWriter) bool {
	if s.phaseB == nil {
		writeErr(w, http.StatusServiceUnavailable, "runner_unavailable", "Phase B runner is not configured", nil)
		return false
	}
	return true
}

func (s *Server) requireEngagementConsent(w http.ResponseWriter, eng *model.Engagement) bool {
	if !eng.AuthorizationConfirmed || eng.AuthorizationScopeHash == "" || eng.AuthorizationScopeHash != scope.HashRules(eng.ScopeRules) {
		writeErr(w, http.StatusConflict, "consent_required",
			"engagement authorization is missing or stale for the current scope; confirm consent on the engagement first", nil)
		return false
	}
	return true
}

func scopeAllows(eng *model.Engagement, raw string) (bool, string) {
	engine, err := scope.Compile(eng.ScopeRules)
	if err != nil {
		return false, "engagement scope is invalid: " + err.Error()
	}
	t, err := scope.Parse(raw)
	if err != nil {
		return false, err.Error()
	}
	res := engine.Evaluate(t)
	if !res.Allowed {
		return false, res.Reason
	}
	return true, ""
}

// ── mechanical recon endpoints ───────────────────────────────────────────────

type reconRunRequest struct {
	BaseURL string     `json:"base_url"`
	TaskID  *uuid.UUID `json:"task_id"`
}

func (s *Server) createReconRun(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseB(w) {
		return
	}
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), engID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	if !s.requireEngagementConsent(w, eng) {
		return
	}
	var req reconRunRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	baseURL := strings.TrimSpace(req.BaseURL)
	if baseURL != "" {
		u, err := url.Parse(baseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeValidation(w, "base_url must be an http or https URL")
			return
		}
		if allowed, reason := scopeAllows(eng, baseURL); !allowed {
			writeValidation(w, "base_url is outside engagement scope: "+reason)
			return
		}
	}
	if req.TaskID != nil {
		task, err := s.store.GetTask(r.Context(), *req.TaskID)
		if err != nil {
			s.storeErr(w, err, "task")
			return
		}
		if task.EngagementID != engID {
			writeValidation(w, "task_id does not belong to this engagement")
			return
		}
	}
	run, err := s.store.CreateReconRun(r.Context(), engID, req.TaskID, baseURL, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "recon run")
		return
	}
	if err := s.phaseB.StartRecon(r.Context(), run.ID); err != nil {
		_, _ = s.store.FinishReconRun(r.Context(), run.ID, "failed", 0, 0, 0, json.RawMessage(`{}`), "start recon: "+err.Error())
		writeErr(w, http.StatusBadGateway, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusCreated, run)
}

func (s *Server) listReconRuns(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), engID); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	items, total, err := s.store.ListReconRuns(r.Context(), engID, limit, offset)
	if err != nil {
		s.storeErr(w, err, "recon runs")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) getReconRun(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	run, err := s.store.GetReconRun(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "recon run")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) listReconRoutes(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), engID); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	limit, _, ok := pagination(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListReconRoutes(r.Context(), engID, limit)
	if err != nil {
		s.storeErr(w, err, "recon routes")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: limit, Offset: 0})
}

// ── command-derived coverage ledger ──────────────────────────────────────────

func (s *Server) coverageLedger(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), engID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	entries, err := s.store.ListCoverageLedger(r.Context(), engID, 1000)
	if err != nil {
		s.storeErr(w, err, "coverage ledger")
		return
	}
	summary := coverage.Summarize(entries, model.CoverageClasses(eng.CoverageProfile))
	summary.EngagementID = engID
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range entries {
			entries[i].Excerpt = ""
		}
	}
	if r.URL.Query().Get("include_items") != "0" {
		summary.Items = entries
	}
	writeJSON(w, http.StatusOK, summary)
}

// recordLedgerFromToolCall derives coverage from a completed tool call. It is
// additive/audit-only and never blocks the tool result response.
func (s *Server) recordLedgerFromToolCall(ctx context.Context, tc *model.ToolCall) {
	if tc == nil || tc.Status != "completed" {
		return
	}
	obs, ok := coverage.Observe(tc.ToolName, tc.Input, tc.Target)
	if !ok {
		return
	}
	sess, err := s.store.GetSession(ctx, tc.SessionID)
	if err != nil {
		return
	}
	task, err := s.store.GetTask(ctx, sess.TaskID)
	if err != nil {
		return
	}
	tcID := tc.ID
	entry := model.CoverageLedgerEntry{
		EngagementID: task.EngagementID, TaskID: task.ID, ToolCallID: &tcID,
		Method: obs.Method, Path: obs.Path, Host: obs.Host,
		VulnerabilityClasses: obs.Classes, Identities: obs.Identities, Excerpt: obs.Excerpt,
	}
	if _, err := s.store.AddCoverageLedgerEntry(ctx, entry); err != nil {
		s.log.Warn("coverage ledger record", "tool_call_id", tc.ID, "err", err)
		return
	}
	s.broker.Publish(Event{Type: "coverage.updated", TaskID: &task.ID, EngagementID: &task.EngagementID,
		Data: map[string]any{"method": obs.Method, "path": obs.Path, "classes": obs.Classes, "identities": obs.Identities}})
}

// ── shared task notes ────────────────────────────────────────────────────────

type taskNoteRequest struct {
	SessionID *uuid.UUID `json:"session_id"`
	Kind      string     `json:"kind"`
	Text      string     `json:"text"`
}

func (s *Server) listTaskNotes(w http.ResponseWriter, r *http.Request) {
	taskID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetTask(r.Context(), taskID); err != nil {
		s.storeErr(w, err, "task")
		return
	}
	limit, _, ok := pagination(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListTaskNotes(r.Context(), taskID, limit)
	if err != nil {
		s.storeErr(w, err, "task notes")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: limit, Offset: 0})
}

func (s *Server) createTaskNote(w http.ResponseWriter, r *http.Request) {
	taskID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	task, err := s.store.GetTask(r.Context(), taskID)
	if err != nil {
		s.storeErr(w, err, "task")
		return
	}
	var req taskNoteRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Text = strings.TrimSpace(req.Text)
	if req.Text == "" || len(req.Text) > 4000 {
		writeValidation(w, "text must be 1-4000 chars")
		return
	}
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	if req.Kind == "" {
		req.Kind = "note"
	}
	if req.Kind != "note" && req.Kind != "finding" && req.Kind != "hint" {
		writeValidation(w, "kind must be note, finding or hint")
		return
	}
	var sessID *uuid.UUID
	if req.SessionID != nil && *req.SessionID != uuid.Nil {
		sess, err := s.store.GetSession(r.Context(), *req.SessionID)
		if err != nil {
			s.storeErr(w, err, "session")
			return
		}
		if sess.TaskID != taskID {
			writeValidation(w, "session_id does not belong to this task")
			return
		}
		sessID = req.SessionID
	}
	createdBy := userFrom(r.Context())
	if sessID != nil {
		createdBy = "worker"
	}
	note, err := s.store.AddTaskNote(r.Context(), taskID, task.EngagementID, sessID, req.Kind, req.Text, createdBy)
	if err != nil {
		s.storeErr(w, err, "task note")
		return
	}
	s.broker.Publish(Event{Type: "worker.note", TaskID: &taskID, EngagementID: &task.EngagementID,
		Data: map[string]any{"id": note.ID, "kind": note.Kind, "text": note.Text, "created_by": note.CreatedBy}})
	writeJSON(w, http.StatusCreated, note)
}

// ── final attack chains ──────────────────────────────────────────────────────

func (s *Server) createAttackChain(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseB(w) {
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
	run, err := s.store.CreateAttackChainRun(r.Context(), task.EngagementID, taskID, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "chain run")
		return
	}
	if err := s.phaseB.StartAttackChains(r.Context(), run.ID); err != nil {
		_, _ = s.store.FinishAttackChainRun(r.Context(), run.ID, "failed", nil, nil, err.Error())
		writeErr(w, http.StatusBadGateway, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) listAttackChains(w http.ResponseWriter, r *http.Request) {
	taskID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetTask(r.Context(), taskID); err != nil {
		s.storeErr(w, err, "task")
		return
	}
	limit, _, ok := pagination(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListAttackChainRuns(r.Context(), taskID, limit)
	if err != nil {
		s.storeErr(w, err, "chain runs")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range items {
			sanitizeChainRun(&items[i])
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: limit, Offset: 0})
}

func (s *Server) getAttackChain(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	run, err := s.store.GetAttackChainRun(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "chain run")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		sanitizeChainRun(run)
	}
	writeJSON(w, http.StatusOK, run)
}

// ── known-issue corpus ───────────────────────────────────────────────────────

type knownIssueRequest struct {
	FindingID          *uuid.UUID `json:"finding_id"`
	Title              string     `json:"title"`
	VulnerabilityClass string     `json:"vulnerability_class"`
	CWE                string     `json:"cwe"`
	Endpoint           string     `json:"endpoint"`
	TargetURL          string     `json:"target_url"`
	Language           string     `json:"language"`
	POCScript          string     `json:"poc_script"`
	Expected           string     `json:"expected"`
}

func validIssueLanguage(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "bash", "python", "javascript":
		return true
	}
	return false
}

func (s *Server) listKnownIssues(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), engID); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	items, total, err := s.store.ListKnownIssues(r.Context(), &engID, limit, offset)
	if err != nil {
		s.storeErr(w, err, "known issues")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range items {
			sanitizeKnownIssue(&items[i])
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) createKnownIssue(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), engID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	var req knownIssueRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	params := store.KnownIssueParams{
		EngagementID: engID, FindingID: req.FindingID,
		Title: strings.TrimSpace(req.Title), VulnerabilityClass: strings.TrimSpace(req.VulnerabilityClass),
		CWE: strings.TrimSpace(req.CWE), Endpoint: strings.TrimSpace(req.Endpoint),
		TargetURL: strings.TrimRight(strings.TrimSpace(req.TargetURL), "/"),
		Language:  strings.ToLower(strings.TrimSpace(req.Language)), POCScript: req.POCScript,
		Expected: strings.TrimSpace(req.Expected), CreatedBy: userFrom(r.Context()),
	}
	if params.Language == "" {
		params.Language = "bash"
	}
	if !validIssueLanguage(params.Language) {
		writeValidation(w, "language must be bash, python or javascript")
		return
	}
	if req.FindingID != nil && *req.FindingID != uuid.Nil {
		f, ferr := s.store.GetFinding(r.Context(), *req.FindingID)
		if ferr != nil {
			s.storeErr(w, ferr, "finding")
			return
		}
		task, terr := s.store.GetTask(r.Context(), f.TaskID)
		if terr != nil {
			s.storeErr(w, terr, "task")
			return
		}
		if task.EngagementID != engID {
			writeValidation(w, "finding_id does not belong to this engagement")
			return
		}
		if params.Title == "" {
			params.Title = f.Title
		}
		if params.VulnerabilityClass == "" {
			params.VulnerabilityClass = f.VulnerabilityClass
		}
		if params.CWE == "" {
			params.CWE = f.CWE
		}
		if params.Endpoint == "" {
			params.Endpoint = f.Endpoint
			if f.Path != "" {
				params.Endpoint += f.Path
			}
		}
		if params.POCScript == "" {
			if runs, rerr := s.store.ListPOCRuns(r.Context(), f.ID, 10); rerr == nil {
				for _, run := range runs {
					if run.Status == "proven" && strings.TrimSpace(run.Script) != "" {
						params.POCScript = run.Script
						if params.Language == "" || params.Language == "bash" {
							if run.Language != "" {
								params.Language = run.Language
							}
						}
						break
					}
				}
			}
		}
	} else {
		params.FindingID = nil
	}
	if params.Title == "" || len(params.Title) > 500 {
		writeValidation(w, "title is required (1-500 chars)")
		return
	}
	if strings.TrimSpace(params.POCScript) == "" {
		writeValidation(w, "poc_script is required (create it from a proven PoC run or paste a script)")
		return
	}
	if len(params.POCScript) > 200000 {
		writeValidation(w, "poc_script must be <= 200000 chars")
		return
	}
	if len(params.VulnerabilityClass) > 80 || len(params.CWE) > 40 || len(params.Endpoint) > 1000 {
		writeValidation(w, "vulnerability_class, cwe or endpoint too long")
		return
	}
	if params.TargetURL != "" {
		u, err := url.Parse(params.TargetURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeValidation(w, "target_url must be an http or https URL")
			return
		}
		if allowed, reason := scopeAllows(eng, params.TargetURL); !allowed {
			writeValidation(w, "target_url is outside engagement scope: "+reason)
			return
		}
	}
	item, err := s.store.UpsertKnownIssueFromFinding(r.Context(), params)
	if err != nil {
		s.storeErr(w, err, "known issue")
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) getKnownIssue(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	item, err := s.store.GetKnownIssue(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "known issue")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		sanitizeKnownIssue(item)
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) deleteKnownIssue(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if err := s.store.DeleteKnownIssue(r.Context(), id); err != nil {
		s.storeErr(w, err, "known issue")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type retestRequest struct {
	IssueIDs []uuid.UUID `json:"issue_ids"`
}

func (s *Server) retestKnownIssue(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseB(w) {
		return
	}
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	issue, err := s.store.GetKnownIssue(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "known issue")
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), issue.EngagementID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	if !s.requireEngagementConsent(w, eng) {
		return
	}
	run, err := s.store.CreateKnownIssueRun(r.Context(), issue, userFrom(r.Context()), nil)
	if err != nil {
		s.storeErr(w, err, "known-issue run")
		return
	}
	if err := s.phaseB.StartKnownIssueRetest(r.Context(), []uuid.UUID{run.ID}); err != nil {
		_, _ = s.store.FinishKnownIssueRun(r.Context(), run.ID, "failed", err.Error(), "", "", "")
		writeErr(w, http.StatusBadGateway, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) retestEngagementKnownIssues(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseB(w) {
		return
	}
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	eng, err := s.store.GetEngagement(r.Context(), engID)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	if !s.requireEngagementConsent(w, eng) {
		return
	}
	var req retestRequest
	if r.ContentLength != 0 {
		// Body is optional; an empty body means "retest every issue".
		if !decodeJSON(w, r, &req) {
			return
		}
	}
	var issues []model.KnownIssue
	if len(req.IssueIDs) > 0 {
		for _, id := range req.IssueIDs {
			item, err := s.store.GetKnownIssue(r.Context(), id)
			if err != nil {
				s.storeErr(w, err, "known issue")
				return
			}
			if item.EngagementID != engID {
				writeValidation(w, "issue_id "+id.String()+" does not belong to this engagement")
				return
			}
			issues = append(issues, *item)
		}
	} else {
		list, _, err := s.store.ListKnownIssues(r.Context(), &engID, 500, 0)
		if err != nil {
			s.storeErr(w, err, "known issues")
			return
		}
		issues = list
	}
	if len(issues) == 0 {
		writeValidation(w, "no known issues are recorded for this engagement")
		return
	}
	runs := make([]model.KnownIssueRun, 0, len(issues))
	ids := make([]uuid.UUID, 0, len(issues))
	for i := range issues {
		run, err := s.store.CreateKnownIssueRun(r.Context(), &issues[i], userFrom(r.Context()), nil)
		if err != nil {
			s.storeErr(w, err, "known-issue run")
			return
		}
		runs = append(runs, *run)
		ids = append(ids, run.ID)
	}
	if err := s.phaseB.StartKnownIssueRetest(r.Context(), ids); err != nil {
		for _, id := range ids {
			_, _ = s.store.FinishKnownIssueRun(r.Context(), id, "failed", err.Error(), "", "", "")
		}
		writeErr(w, http.StatusBadGateway, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"runs": runs, "count": len(runs)})
}

func (s *Server) getKnownIssueRun(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	run, err := s.store.GetKnownIssueRun(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "known-issue run")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		sanitizeKnownIssueRun(run)
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) listEngagementKnownIssueRuns(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), engID); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	limit, _, ok := pagination(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListKnownIssueRuns(r.Context(), &engID, nil, limit)
	if err != nil {
		s.storeErr(w, err, "known-issue runs")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range items {
			sanitizeKnownIssueRun(&items[i])
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: limit, Offset: 0})
}

func (s *Server) listKnownIssueRunsForIssue(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetKnownIssue(r.Context(), id); err != nil {
		s.storeErr(w, err, "known issue")
		return
	}
	limit, _, ok := pagination(w, r)
	if !ok {
		return
	}
	items, err := s.store.ListKnownIssueRuns(r.Context(), nil, &id, limit)
	if err != nil {
		s.storeErr(w, err, "known-issue runs")
		return
	}
	if wantsSanitized(r, roleFrom(r.Context())) {
		for i := range items {
			sanitizeKnownIssueRun(&items[i])
		}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: limit, Offset: 0})
}

type knownMatchRequest struct {
	TaskID *uuid.UUID `json:"task_id"`
}

func (s *Server) startKnownIssueMatch(w http.ResponseWriter, r *http.Request) {
	if !s.requirePhaseB(w) {
		return
	}
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), engID); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	var req knownMatchRequest
	if r.ContentLength != 0 {
		if !decodeJSON(w, r, &req) {
			return
		}
	}
	if req.TaskID != nil {
		task, err := s.store.GetTask(r.Context(), *req.TaskID)
		if err != nil {
			s.storeErr(w, err, "task")
			return
		}
		if task.EngagementID != engID {
			writeValidation(w, "task_id does not belong to this engagement")
			return
		}
	}
	run, err := s.store.CreateKnownIssueMatch(r.Context(), engID, req.TaskID, userFrom(r.Context()))
	if err != nil {
		s.storeErr(w, err, "known-issue match")
		return
	}
	if err := s.phaseB.StartKnownIssueMatch(r.Context(), run.ID); err != nil {
		_, _ = s.store.FinishKnownIssueMatch(r.Context(), run.ID, "failed", nil, err.Error())
		writeErr(w, http.StatusBadGateway, "start_failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, run)
}

func (s *Server) getKnownIssueMatch(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	run, err := s.store.GetKnownIssueMatch(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "known-issue match")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) listKnownIssueMatches(w http.ResponseWriter, r *http.Request) {
	engID, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), engID); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	items, err := s.store.ListKnownIssueMatches(r.Context(), engID, 50)
	if err != nil {
		s.storeErr(w, err, "known-issue matches")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: len(items), Offset: 0})
}

// ── provider presets and model pricing ───────────────────────────────────────

// ProviderPresets is the curated provider catalog exposed to the profile UI.
var ProviderPresets = []model.ProviderPreset{
	{Key: "openai", Label: "OpenAI", Format: "openai", BaseURL: "https://api.openai.com/v1", DocsURL: "https://platform.openai.com/docs", Hint: "OpenAI API key"},
	{Key: "anthropic", Label: "Anthropic", Format: "anthropic", BaseURL: "https://api.anthropic.com/v1", DocsURL: "https://docs.anthropic.com", Hint: "Anthropic API key"},
	{Key: "gemini", Label: "Google Gemini", Format: "openai-compatible", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai", DocsURL: "https://ai.google.dev/gemini-api/docs/openai", Hint: "Gemini OpenAI-compatible endpoint"},
	{Key: "openrouter", Label: "OpenRouter", Format: "openai-compatible", BaseURL: "https://openrouter.ai/api/v1", DocsURL: "https://openrouter.ai/docs", Hint: "One key for many models"},
	{Key: "deepseek", Label: "DeepSeek", Format: "openai-compatible", BaseURL: "https://api.deepseek.com/v1", DocsURL: "https://api-docs.deepseek.com", Hint: "DeepSeek API key"},
	{Key: "groq", Label: "Groq", Format: "openai-compatible", BaseURL: "https://api.groq.com/openai/v1", DocsURL: "https://console.groq.com/docs", Hint: "Groq API key"},
	{Key: "mistral", Label: "Mistral AI", Format: "openai-compatible", BaseURL: "https://api.mistral.ai/v1", DocsURL: "https://docs.mistral.ai", Hint: "Mistral API key"},
	{Key: "xai", Label: "xAI", Format: "openai-compatible", BaseURL: "https://api.x.ai/v1", DocsURL: "https://docs.x.ai", Hint: "xAI API key"},
	{Key: "cerebras", Label: "Cerebras", Format: "openai-compatible", BaseURL: "https://api.cerebras.ai/v1", DocsURL: "https://inference-docs.cerebras.ai", Hint: "Cerebras API key"},
	{Key: "together", Label: "Together AI", Format: "openai-compatible", BaseURL: "https://api.together.xyz/v1", DocsURL: "https://docs.together.ai", Hint: "Together API key"},
	{Key: "fireworks", Label: "Fireworks AI", Format: "openai-compatible", BaseURL: "https://api.fireworks.ai/inference/v1", DocsURL: "https://docs.fireworks.ai", Hint: "Fireworks API key"},
	{Key: "perplexity", Label: "Perplexity Orchestrator", Format: "openai-compatible", BaseURL: "https://api.perplexity.ai/orchestrator/v1", DocsURL: "https://docs.perplexity.ai", Hint: "Perplexity API key"},
	{Key: "opencode-go", Label: "OpenCode Go", Format: "openai-compatible", BaseURL: "https://opencode.ai/inference/go/openai/v1", DocsURL: "https://opencode.ai/docs", Hint: "OpenCode Go API key"},
	{Key: "ollama", Label: "Ollama (local)", Format: "openai-compatible", BaseURL: "http://127.0.0.1:11434/v1", Hint: "Local Ollama server; no key required"},
	{Key: "lmstudio", Label: "LM Studio (local)", Format: "openai-compatible", BaseURL: "http://127.0.0.1:1234/v1", Hint: "Local LM Studio server; no key required"},
	{Key: "custom", Label: "Custom OpenAI-compatible endpoint", Format: "openai-compatible", BaseURL: "", Hint: "Any OpenAI-compatible gateway; include /v1 if needed"},
	{Key: "native", Label: "Native opencode provider", Format: "native", BaseURL: "", Hint: "Uses opencode's own provider auth (model must be provider/model)"},
}

func (s *Server) listProviderPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": ProviderPresets, "total": len(ProviderPresets)})
}

type modelPricingRequest struct {
	Pattern            string  `json:"pattern"`
	InputUSDPerM       float64 `json:"input_usd_per_m"`
	CachedInputUSDPerM float64 `json:"cached_input_usd_per_m"`
	OutputUSDPerM      float64 `json:"output_usd_per_m"`
	Note               string  `json:"note"`
}

func validPrice(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }

func (s *Server) listModelPricing(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListModelPricing(r.Context())
	if err != nil {
		s.storeErr(w, err, "model pricing")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: int64(len(items)), Limit: len(items), Offset: 0})
}

func (s *Server) upsertModelPricing(w http.ResponseWriter, r *http.Request) {
	var req modelPricingRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.Pattern == "" || len(req.Pattern) > 200 {
		writeValidation(w, "pattern is required (1-200 chars; globs like gpt-* are supported)")
		return
	}
	if !validPrice(req.InputUSDPerM) || !validPrice(req.CachedInputUSDPerM) || !validPrice(req.OutputUSDPerM) {
		writeValidation(w, "prices must be non-negative numbers (USD per million tokens)")
		return
	}
	if len(req.Note) > 1000 {
		writeValidation(w, "note must be <= 1000 chars")
		return
	}
	item, err := s.store.UpsertModelPricing(r.Context(), model.ModelPricing{
		Pattern: req.Pattern, InputUSDPerM: req.InputUSDPerM,
		CachedInputUSDPerM: req.CachedInputUSDPerM, OutputUSDPerM: req.OutputUSDPerM, Note: req.Note,
	})
	if err != nil {
		s.storeErr(w, err, "model pricing")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) deleteModelPricing(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if err := s.store.DeleteModelPricing(r.Context(), id); err != nil {
		s.storeErr(w, err, "model pricing")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func sanitizeKnownIssue(k *model.KnownIssue) {
	if k == nil {
		return
	}
	k.POCScript = ""
	k.Expected = ""
	k.LastReason = ""
}

func sanitizeKnownIssueRun(r *model.KnownIssueRun) {
	if r == nil {
		return
	}
	r.Output = ""
	r.ControlOutput = ""
	r.Reason = ""
}

func sanitizeChainRun(c *model.AttackChain) {
	if c == nil {
		return
	}
	// Keep chain status/count metadata but hide exploit-step details in the
	// sanitized blue view.
	c.Chains = json.RawMessage("[]")
}
