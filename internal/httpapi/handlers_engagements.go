package httpapi

import (
	"encoding/json"
	"math"
	"net/http"
	"strings"

	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/scope"
	"github.com/dhinesh2411/valari/internal/store"
)

type engagementCreateRequest struct {
	Name                   string          `json:"name"`
	ScopeRules             json.RawMessage `json:"scope_rules"`
	CoverageProfile        string          `json:"coverage_profile"`
	AllowDestructive       bool            `json:"allow_destructive"`
	AuthorizedBy           string          `json:"authorized_by"`
	AuthorizationReference string          `json:"authorization_reference"`
	AuthorizationConfirmed bool            `json:"authorization_confirmed"`
	AllowScanners          *bool           `json:"allow_scanners"`
	AcceptInvalidTLS       *bool           `json:"accept_invalid_tls"`
	MaxRequestsPerSecond   *float64        `json:"max_requests_per_second"`
	RulesNotes             string          `json:"rules_notes"`
	BudgetMinutes          *float64        `json:"budget_minutes"`
	BudgetUSD              *float64        `json:"budget_usd"`
	ReconEnabled           *bool           `json:"recon_enabled"`
}

type engagementUpdateRequest struct {
	Name                   *string          `json:"name"`
	ScopeRules             *json.RawMessage `json:"scope_rules"`
	CoverageProfile        *string          `json:"coverage_profile"`
	AllowDestructive       *bool            `json:"allow_destructive"`
	AuthorizedBy           *string          `json:"authorized_by"`
	AuthorizationReference *string          `json:"authorization_reference"`
	AuthorizationConfirmed *bool            `json:"authorization_confirmed"`
	AllowScanners          *bool            `json:"allow_scanners"`
	AcceptInvalidTLS       *bool            `json:"accept_invalid_tls"`
	MaxRequestsPerSecond   *float64         `json:"max_requests_per_second"`
	RulesNotes             *string          `json:"rules_notes"`
	BudgetMinutes          *float64         `json:"budget_minutes"`
	BudgetUSD              *float64         `json:"budget_usd"`
	ReconEnabled           *bool            `json:"recon_enabled"`
}

func validateNoBareWildcard(raw json.RawMessage) string {
	var rules scope.Rules
	if err := json.Unmarshal(raw, &rules); err != nil {
		return ""
	}
	for _, d := range append(append([]string{}, rules.AllowedDomains...), rules.DeniedDomains...) {
		d = strings.TrimSpace(d)
		if d == "*" || d == "*.*" || (strings.HasPrefix(d, "*") && !strings.HasPrefix(d, "*.")) {
			return "bare wildcard scope entry " + d + " is not allowed; name hosts or use *.domain"
		}
	}
	return ""
}

func finiteNonNegative(name string, v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return name + " must be a non-negative number"
	}
	return ""
}

func (s *Server) createEngagement(w http.ResponseWriter, r *http.Request) {
	var req engagementCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 200 {
		writeValidation(w, "name is required (1-200 chars)")
		return
	}
	if _, err := scope.Compile(req.ScopeRules); err != nil {
		writeValidation(w, "scope_rules: "+err.Error())
		return
	}
	if msg := validateNoBareWildcard(req.ScopeRules); msg != "" {
		writeValidation(w, msg)
		return
	}
	profile := strings.ToLower(strings.TrimSpace(req.CoverageProfile))
	if profile == "" {
		profile = "standard"
	}
	if !model.Contains(model.CoverageProfiles, profile) {
		writeValidation(w, "coverage_profile must be quick, standard or deep")
		return
	}
	// Explicit authorization is required for every new engagement.
	authorizedBy := strings.TrimSpace(req.AuthorizedBy)
	authRef := strings.TrimSpace(req.AuthorizationReference)
	if authorizedBy == "" || len(authorizedBy) > 200 {
		writeValidation(w, "authorized_by is required: name who authorized this engagement (1-200 chars)")
		return
	}
	if authRef == "" || len(authRef) > 200 {
		writeValidation(w, "authorization_reference is required (ticket, contract, or ROE reference; 1-200 chars)")
		return
	}
	if !req.AuthorizationConfirmed {
		writeValidation(w, "authorization_confirmed must be true: confirm you are permitted to test this target")
		return
	}
	rps := 20.0
	if req.MaxRequestsPerSecond != nil {
		rps = *req.MaxRequestsPerSecond
	}
	if rps < 0.1 || rps > 100 {
		writeValidation(w, "max_requests_per_second must be between 0.1 and 100")
		return
	}
	if len(req.RulesNotes) > 20000 {
		writeValidation(w, "rules_notes must be <= 20000 chars")
		return
	}
	budgetMinutes, budgetUSD := 0.0, 0.0
	if req.BudgetMinutes != nil {
		budgetMinutes = *req.BudgetMinutes
	}
	if req.BudgetUSD != nil {
		budgetUSD = *req.BudgetUSD
	}
	if msg := finiteNonNegative("budget_minutes", budgetMinutes); msg != "" {
		writeValidation(w, msg)
		return
	}
	if msg := finiteNonNegative("budget_usd", budgetUSD); msg != "" {
		writeValidation(w, msg)
		return
	}
	allowScanners := true
	if req.AllowScanners != nil {
		allowScanners = *req.AllowScanners
	}
	acceptInvalidTLS := false
	if req.AcceptInvalidTLS != nil {
		acceptInvalidTLS = *req.AcceptInvalidTLS
	}
	reconEnabled := false
	if req.ReconEnabled != nil {
		reconEnabled = *req.ReconEnabled
	}
	e, err := s.store.CreateEngagement(r.Context(), model.Engagement{
		Name: name, ScopeRules: req.ScopeRules, CoverageProfile: profile,
		AllowDestructive: req.AllowDestructive,
		AuthorizedBy:     authorizedBy, AuthorizationReference: authRef, AuthorizationConfirmed: true,
		AuthorizationScopeHash: scope.HashRules(req.ScopeRules),
		AllowScanners:          allowScanners, AcceptInvalidTLS: acceptInvalidTLS,
		MaxRequestsPerSecond: rps, RulesNotes: req.RulesNotes,
		BudgetMinutes: budgetMinutes, BudgetUSD: budgetUSD, ReconEnabled: reconEnabled,
	})
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	writeJSON(w, http.StatusCreated, e)
}

func (s *Server) listEngagements(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := pagination(w, r)
	if !ok {
		return
	}
	items, total, err := s.store.ListEngagements(r.Context(), limit, offset)
	if err != nil {
		s.storeErr(w, err, "engagements")
		return
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: limit, Offset: offset})
}

func (s *Server) getEngagement(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	e, err := s.store.GetEngagement(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) updateEngagement(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	var req engagementUpdateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == nil && req.ScopeRules == nil && req.CoverageProfile == nil && req.AllowDestructive == nil &&
		req.AuthorizedBy == nil && req.AuthorizationReference == nil && req.AuthorizationConfirmed == nil &&
		req.AllowScanners == nil && req.AcceptInvalidTLS == nil && req.MaxRequestsPerSecond == nil &&
		req.RulesNotes == nil && req.BudgetMinutes == nil && req.BudgetUSD == nil && req.ReconEnabled == nil {
		writeValidation(w, "provide at least one editable engagement field")
		return
	}
	current, err := s.store.GetEngagement(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" || len(trimmed) > 200 {
			writeValidation(w, "name must be 1-200 chars")
			return
		}
		req.Name = &trimmed
	}
	if req.ScopeRules != nil {
		if _, err := scope.Compile(*req.ScopeRules); err != nil {
			writeValidation(w, "scope_rules: "+err.Error())
			return
		}
		if msg := validateNoBareWildcard(*req.ScopeRules); msg != "" {
			writeValidation(w, msg)
			return
		}
	}
	if req.CoverageProfile != nil {
		p := strings.ToLower(strings.TrimSpace(*req.CoverageProfile))
		if !model.Contains(model.CoverageProfiles, p) {
			writeValidation(w, "coverage_profile must be quick, standard or deep")
			return
		}
		req.CoverageProfile = &p
	}
	if req.AuthorizedBy != nil {
		v := strings.TrimSpace(*req.AuthorizedBy)
		if v == "" || len(v) > 200 {
			writeValidation(w, "authorized_by must be 1-200 chars")
			return
		}
		req.AuthorizedBy = &v
	}
	if req.AuthorizationReference != nil {
		v := strings.TrimSpace(*req.AuthorizationReference)
		if v == "" || len(v) > 200 {
			writeValidation(w, "authorization_reference must be 1-200 chars")
			return
		}
		req.AuthorizationReference = &v
	}
	if req.MaxRequestsPerSecond != nil && (*req.MaxRequestsPerSecond < 0.1 || *req.MaxRequestsPerSecond > 100) {
		writeValidation(w, "max_requests_per_second must be between 0.1 and 100")
		return
	}
	if req.RulesNotes != nil && len(*req.RulesNotes) > 20000 {
		writeValidation(w, "rules_notes must be <= 20000 chars")
		return
	}
	if req.BudgetMinutes != nil {
		if msg := finiteNonNegative("budget_minutes", *req.BudgetMinutes); msg != "" {
			writeValidation(w, msg)
			return
		}
	}
	if req.BudgetUSD != nil {
		if msg := finiteNonNegative("budget_usd", *req.BudgetUSD); msg != "" {
			writeValidation(w, msg)
			return
		}
	}
	// Consent is bound to the exact scope. A scope change asks for consent
	// again unless the same request re-confirms it.
	effectiveScope := current.ScopeRules
	if req.ScopeRules != nil {
		effectiveScope = *req.ScopeRules
	}
	effectiveHash := scope.HashRules(effectiveScope)
	effectiveAuthorizedBy := current.AuthorizedBy
	if req.AuthorizedBy != nil {
		effectiveAuthorizedBy = *req.AuthorizedBy
	}
	effectiveRef := current.AuthorizationReference
	if req.AuthorizationReference != nil {
		effectiveRef = *req.AuthorizationReference
	}
	update := store.EngagementUpdate{
		Name: req.Name, ScopeRules: req.ScopeRules, CoverageProfile: req.CoverageProfile,
		AllowDestructive: req.AllowDestructive, AuthorizedBy: req.AuthorizedBy,
		AuthorizationReference: req.AuthorizationReference, AllowScanners: req.AllowScanners,
		AcceptInvalidTLS: req.AcceptInvalidTLS, MaxRequestsPerSecond: req.MaxRequestsPerSecond,
		RulesNotes: req.RulesNotes, BudgetMinutes: req.BudgetMinutes, BudgetUSD: req.BudgetUSD,
		ReconEnabled: req.ReconEnabled,
	}
	if req.AuthorizationConfirmed != nil {
		confirmed := *req.AuthorizationConfirmed
		if confirmed {
			if effectiveAuthorizedBy == "" || effectiveRef == "" {
				writeValidation(w, "authorized_by and authorization_reference are required to confirm authorization")
				return
			}
		}
		update.AuthorizationConfirmed = &confirmed
		if confirmed {
			update.AuthorizationScopeHash = &effectiveHash
		} else {
			empty := ""
			update.AuthorizationScopeHash = &empty
		}
	} else if req.ScopeRules != nil && effectiveHash != current.AuthorizationScopeHash {
		// Scope changed without re-confirmation: clear consent and re-ask.
		confirmed := false
		empty := ""
		update.AuthorizationConfirmed = &confirmed
		update.AuthorizationScopeHash = &empty
	}
	e, err := s.store.UpdateEngagement(r.Context(), id, update)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) deleteEngagement(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if r.URL.Query().Get("confirm") != "true" {
		writeErr(w, http.StatusBadRequest, "confirm_required",
			"deleting an engagement cascades assets, tasks, findings and evidence; append ?confirm=true", nil)
		return
	}
	if err := s.store.DeleteEngagement(r.Context(), id); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type scopeCheckRequest struct {
	Target string `json:"target"`
	Port   *int   `json:"port"`
}

func (s *Server) scopeCheck(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	var req scopeCheckRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	t, err := scope.Parse(req.Target)
	if err != nil {
		writeValidation(w, err.Error())
		return
	}
	if req.Port != nil {
		if t.Prefix != nil {
			writeValidation(w, "port cannot be applied to a CIDR target")
			return
		}
		if *req.Port < 1 || *req.Port > 65535 {
			writeValidation(w, "port must be 1-65535")
			return
		}
		t.Port = *req.Port
	}
	e, err := s.store.GetEngagement(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	engine, err := scope.Compile(e.ScopeRules)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid_scope", err.Error(), nil)
		return
	}
	res := engine.Evaluate(t)
	writeJSON(w, http.StatusOK, map[string]any{
		"target":     t.String(),
		"allowed":    res.Allowed,
		"reason":     res.Reason,
		"matched":    res.Matched,
		"engagement": e.ID,
	})
}

func (s *Server) coverage(w http.ResponseWriter, r *http.Request) {
	id, ok := parseUUIDParam(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.store.GetEngagement(r.Context(), id); err != nil {
		s.storeErr(w, err, "engagement")
		return
	}
	total, tested, err := s.store.AssetCoverageSummary(r.Context(), id)
	if err != nil {
		s.storeErr(w, err, "coverage")
		return
	}
	pct := 0.0
	if total > 0 {
		pct = float64(tested) / float64(total) * 100
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id": id,
		"total":         total,
		"tested":        tested,
		"untested":      total - tested,
		"percent":       pct,
	})
}
