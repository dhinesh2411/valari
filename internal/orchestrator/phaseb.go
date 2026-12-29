package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/coverage"
	"github.com/dhinesh2411/valari/internal/guardrail"
	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/recon"
	"github.com/dhinesh2411/valari/internal/sandbox"
	"github.com/dhinesh2411/valari/internal/scope"
	"github.com/dhinesh2411/valari/internal/store"
)

// ── engagement base URL helpers ──────────────────────────────────────────────

type scopeRuleBits struct {
	AllowedDomains []string `json:"allowed_domains"`
	AllowedCIDRs   []string `json:"allowed_cidrs"`
	AllowedPorts   []int    `json:"allowed_ports"`
	AllowedSchemes []string `json:"allowed_schemes"`
}

func parseScopeBits(raw json.RawMessage) scopeRuleBits {
	var r scopeRuleBits
	_ = json.Unmarshal(raw, &r)
	return r
}

func preferredScheme(r scopeRuleBits) string {
	if len(r.AllowedSchemes) == 0 {
		return "https"
	}
	for _, s := range r.AllowedSchemes {
		if strings.EqualFold(s, "https") {
			return "https"
		}
	}
	return strings.ToLower(strings.TrimSpace(r.AllowedSchemes[0]))
}

func hostWithScopePort(host, scheme string, r scopeRuleBits) string {
	if len(r.AllowedPorts) == 1 {
		p := r.AllowedPorts[0]
		if (scheme == "http" && p != 80) || (scheme == "https" && p != 443) {
			return host + ":" + strconv.Itoa(p)
		}
	}
	return host
}

// derivedBaseURLs returns a small set of in-scope base URLs from assets and
// scope rules (assets win; wildcard domains are skipped).
func (m *Manager) derivedBaseURLs(ctx context.Context, eng *model.Engagement) []string {
	bits := parseScopeBits(eng.ScopeRules)
	scheme := preferredScheme(bits)
	out := []string{}
	seen := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimRight(strings.TrimSpace(raw), "/")
		if raw == "" || seen[raw] {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		seen[raw] = true
		out = append(out, raw)
	}
	assets, err := m.store.ListAllAssets(ctx, eng.ID)
	if err == nil {
		for _, a := range assets {
			v := strings.TrimSpace(a.Value)
			if v == "" {
				continue
			}
			switch a.Type {
			case "endpoint":
				if u, err := url.Parse(v); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
					add(u.Scheme + "://" + u.Host)
				}
			case "service":
				if u, err := url.Parse(v); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
					add(u.Scheme + "://" + u.Host)
				} else if strings.Contains(v, ":") && !strings.Contains(v, "/") {
					add(scheme + "://" + v)
				}
			case "domain", "subdomain", "ip":
				if strings.Contains(v, "*") || strings.Contains(v, "/") {
					continue
				}
				add(scheme + "://" + hostWithScopePort(v, scheme, bits))
			}
			if len(out) >= 5 {
				break
			}
		}
	}
	if len(out) == 0 {
		for _, d := range bits.AllowedDomains {
			d = strings.TrimSpace(d)
			if d == "" || strings.Contains(d, "*") || strings.Contains(d, "/") {
				continue
			}
			add(scheme + "://" + hostWithScopePort(d, scheme, bits))
			if len(out) >= 3 {
				break
			}
		}
	}
	if len(out) == 0 {
		for _, c := range bits.AllowedCIDRs {
			c = strings.TrimSpace(c)
			if strings.HasSuffix(c, "/32") || strings.HasSuffix(c, "/128") {
				host := strings.SplitN(c, "/", 2)[0]
				add(scheme + "://" + hostWithScopePort(host, scheme, bits))
			}
			if len(out) >= 3 {
				break
			}
		}
	}
	return out
}

func (m *Manager) engagementBaseURL(ctx context.Context, eng *model.Engagement) string {
	urls := m.derivedBaseURLs(ctx, eng)
	if len(urls) > 0 {
		return urls[0]
	}
	return ""
}

// ── mechanical recon ─────────────────────────────────────────────────────────

// StartRecon launches a queued recon run in the background.
func (m *Manager) StartRecon(ctx context.Context, runID uuid.UUID) error {
	go m.runReconRun(runID)
	return nil
}

func (m *Manager) runReconRun(runID uuid.UUID) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	run, err := m.store.StartReconRun(ctx, runID)
	if err != nil {
		if r, e := m.store.GetReconRun(ctx, runID); e == nil {
			_, _ = m.store.FinishReconRun(ctx, runID, "failed", 0, 0, 0, json.RawMessage(`{}`), "start recon: "+err.Error())
			m.publish("recon.updated", uuid.Nil, r.EngagementID, map[string]any{"run_id": runID, "status": "failed"})
		}
		return
	}
	m.publish("recon.updated", uuid.Nil, run.EngagementID, map[string]any{"run_id": runID, "status": "running"})
	finish := func(status string, res recon.Result, newRoutes int, errMsg string) {
		summary := mapWithoutBaseURLs(res, newRoutes)
		if _, e := m.store.FinishReconRun(ctx, runID, status, res.Requests, len(res.Routes), newRoutes, summary, errMsg); e != nil {
			m.log.Warn("finish recon run", "run_id", runID, "err", e)
		}
		m.publish("recon.updated", uuid.Nil, run.EngagementID, map[string]any{
			"run_id": runID, "status": status, "routes": len(res.Routes), "requests": res.Requests,
		})
	}
	eng, err := m.store.GetEngagement(ctx, run.EngagementID)
	if err != nil {
		finish("failed", recon.Result{}, 0, "load engagement: "+err.Error())
		return
	}
	scopeEng, err := scope.Compile(eng.ScopeRules)
	if err != nil {
		finish("failed", recon.Result{}, 0, "compile scope: "+err.Error())
		return
	}
	baseURLs := []string{}
	if strings.TrimSpace(run.BaseURL) != "" {
		baseURLs = []string{strings.TrimSpace(run.BaseURL)}
	} else {
		baseURLs = m.derivedBaseURLs(ctx, eng)
	}
	if len(baseURLs) == 0 {
		finish("failed", recon.Result{}, 0, "no in-scope base URL could be derived; provide base_url or add a domain/asset")
		return
	}
	res := recon.Run(ctx, recon.Options{
		BaseURLs: baseURLs, Scope: scopeEng, AllowScanners: eng.AllowScanners,
		AcceptInvalidTLS: eng.AcceptInvalidTLS, MaxRequests: 400, MaxRoutes: 300,
		Rate: eng.MaxRequestsPerSecond, Timeout: 8 * time.Second,
		MarkerHeader: "X-Valari-Engagement", MarkerValue: eng.ID.String(),
	})
	routes := make([]model.ReconRoute, 0, len(res.Routes))
	for _, r := range res.Routes {
		status := r.StatusCode
		routes = append(routes, model.ReconRoute{
			EngagementID: eng.ID, ReconRunID: &runID, Method: r.Method, Path: r.Path, URL: r.URL,
			StatusCode: &status, Kind: r.Kind, Source: r.Source, Allow: r.Allow,
		})
	}
	newRoutes, saveErr := m.store.SaveReconRoutes(ctx, eng.ID, runID, routes)
	if saveErr != nil {
		finish("failed", res, 0, "save routes: "+saveErr.Error())
		return
	}
	status := "completed"
	errMsg := ""
	if ctx.Err() != nil {
		status = "failed"
		errMsg = "recon timed out or was cancelled"
	}
	finish(status, res, newRoutes, errMsg)
}

func mapWithoutBaseURLs(res recon.Result, newRoutes int) json.RawMessage {
	m := map[string]any{
		"by_source": res.BySource, "complete": res.Complete, "errors": res.Errors, "new_routes": newRoutes,
	}
	b, _ := json.Marshal(m)
	return b
}

// runQuickRecon runs a bounded recon pass when an engagement opts in.
func (m *Manager) runQuickRecon(ctx context.Context, eng *model.Engagement, taskID uuid.UUID) {
	run, err := m.store.CreateReconRun(ctx, eng.ID, &taskID, "", "auto")
	if err != nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if _, err := m.store.StartReconRun(rctx, run.ID); err != nil {
		return
	}
	scopeEng, err := scope.Compile(eng.ScopeRules)
	if err != nil {
		_, _ = m.store.FinishReconRun(rctx, run.ID, "failed", 0, 0, 0, nil, err.Error())
		return
	}
	baseURLs := m.derivedBaseURLs(rctx, eng)
	if len(baseURLs) == 0 {
		_, _ = m.store.FinishReconRun(rctx, run.ID, "failed", 0, 0, 0, nil, "no in-scope base URL")
		return
	}
	res := recon.Run(rctx, recon.Options{
		BaseURLs: baseURLs, Scope: scopeEng, AllowScanners: eng.AllowScanners,
		AcceptInvalidTLS: eng.AcceptInvalidTLS, MaxRequests: 150, MaxRoutes: 120,
		Rate: eng.MaxRequestsPerSecond, Timeout: 6 * time.Second,
		MarkerHeader: "X-Valari-Engagement", MarkerValue: eng.ID.String(),
	})
	routes := make([]model.ReconRoute, 0, len(res.Routes))
	for _, r := range res.Routes {
		status := r.StatusCode
		routes = append(routes, model.ReconRoute{EngagementID: eng.ID, ReconRunID: &run.ID, Method: r.Method,
			Path: r.Path, URL: r.URL, StatusCode: &status, Kind: r.Kind, Source: r.Source, Allow: r.Allow})
	}
	newRoutes, err := m.store.SaveReconRoutes(rctx, eng.ID, run.ID, routes)
	if err != nil {
		_, _ = m.store.FinishReconRun(rctx, run.ID, "failed", res.Requests, len(res.Routes), 0, nil, err.Error())
		return
	}
	_, _ = m.store.FinishReconRun(rctx, run.ID, "completed", res.Requests, len(res.Routes), newRoutes, mapWithoutBaseURLs(res, newRoutes), "")
}

// ── planner/worker prompt blocks ─────────────────────────────────────────────

func (m *Manager) reconRoutesBlock(ctx context.Context, engagementID uuid.UUID) string {
	routes, err := m.store.ListReconRoutes(ctx, engagementID, 200)
	if err != nil || len(routes) == 0 {
		return "(no mechanical recon routes yet)"
	}
	var b strings.Builder
	for i, r := range routes {
		if i >= 80 {
			fmt.Fprintf(&b, "- … and %d more routes (see the Recon panel)\n", len(routes)-i)
			break
		}
		status := ""
		if r.StatusCode != nil {
			status = strconv.Itoa(*r.StatusCode)
		}
		fmt.Fprintf(&b, "- %s %s [%s %s %s]\n", r.Method, r.URL, r.Kind, status, r.Source)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Manager) ledgerGapsBlock(ctx context.Context, eng *model.Engagement) string {
	entries, err := m.store.ListCoverageLedger(ctx, eng.ID, 1500)
	if err != nil || len(entries) == 0 {
		return "(no command-derived coverage yet)"
	}
	summary := coverage.Summarize(entries, model.CoverageClasses(eng.CoverageProfile))
	if summary.Text == "" {
		return "(no command-derived coverage yet)"
	}
	return summary.Text
}

func (m *Manager) sharedNotesBlock(ctx context.Context, taskID uuid.UUID) string {
	notes, err := m.store.ListTaskNotes(ctx, taskID, 30)
	if err != nil || len(notes) == 0 {
		return "(none yet)"
	}
	var b strings.Builder
	for _, n := range notes {
		text := strings.Join(strings.Fields(n.Text), " ")
		if len(text) > 500 {
			text = text[:500] + "…"
		}
		fmt.Fprintf(&b, "- [%s] %s\n", n.Kind, text)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Manager) existingFindingsBlock(ctx context.Context, engagementID uuid.UUID) string {
	findings, _, err := m.store.ListFindings(ctx, store.FindingFilter{EngagementID: &engagementID, Limit: 100})
	if err != nil || len(findings) == 0 {
		return "(none yet)"
	}
	var b strings.Builder
	for _, f := range findings {
		where := f.Endpoint
		if f.Path != "" {
			where += f.Path
		}
		fmt.Fprintf(&b, "- [%s] %s (%s %s %s)\n", f.Severity, f.Title, f.Method, where, f.VulnerabilityClass)
	}
	return strings.TrimRight(b.String(), "\n")
}

// ── final chaining pass ──────────────────────────────────────────────────────

// StartAttackChains launches a queued chaining run in the background.
func (m *Manager) StartAttackChains(ctx context.Context, chainID uuid.UUID) error {
	go m.runAttackChains(context.Background(), chainID)
	return nil
}

func (m *Manager) maybeAutoChain(ctx context.Context, task *model.Task, eng *model.Engagement) {
	findings, err := m.store.ListFindingsByTaskAll(ctx, task.ID)
	if err != nil || len(findings) < 2 || m.store.HasCompletedChainRun(ctx, task.ID) {
		return
	}
	run, err := m.store.CreateAttackChainRun(ctx, eng.ID, task.ID, "auto")
	if err != nil {
		return
	}
	chainCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	m.runAttackChains(chainCtx, run.ID)
}

func (m *Manager) runAttackChains(ctx context.Context, chainID uuid.UUID) {
	finish := func(status string, chains, summary json.RawMessage, errMsg string) {
		if _, err := m.store.FinishAttackChainRun(ctx, chainID, status, chains, summary, errMsg); err != nil {
			m.log.Warn("finish chain run", "chain_id", chainID, "err", err)
		}
	}
	run, err := m.store.GetAttackChainRun(ctx, chainID)
	if err != nil {
		return
	}
	_ = m.store.MarkAttackChainRunning(ctx, chainID)
	m.publish("chain.updated", run.TaskID, run.EngagementID, map[string]any{"chain_id": chainID, "status": "running"})
	findings, err := m.store.ListFindingsByTaskAll(ctx, run.TaskID)
	if err != nil {
		finish("failed", nil, nil, "load findings: "+err.Error())
		return
	}
	if len(findings) < 2 {
		chains, _ := json.Marshal([]any{})
		summary, _ := json.Marshal(map[string]any{"finding_count": len(findings), "chain_count": 0,
			"note": "at least two findings are required to propose chains"})
		finish("completed", chains, summary, "")
		return
	}
	inputs := make([]map[string]any, 0, len(findings))
	for i, f := range findings {
		inputs = append(inputs, map[string]any{
			"index": i, "finding_id": f.ID.String(), "title": f.Title, "severity": f.Severity,
			"endpoint": f.Endpoint, "method": f.Method, "path": f.Path,
			"vulnerability_class": f.VulnerabilityClass, "cwe": f.CWE,
		})
	}
	payload, _ := json.Marshal(map[string]any{"findings": inputs})
	system := `You are the Valari chaining analyst. You have no tools. Combine the provided evidence-backed findings into realistic attack chains where one finding enables or amplifies another. Only use finding IDs that appear in the input. Do not invent findings. Return one JSON object:
{"chains":[{"title":"short chain name","finding_ids":["uuid"],"steps":["step 1","step 2"],"combined_impact":"what the chain achieves","confidence":"low|medium|high"}]}
If no meaningful chain exists, return {"chains":[]}.`
	prompt := "Task: " + run.TaskID.String() + "\nFindings (JSON):\n" + string(payload)
	rp, err := m.resolvePhaseAProfile(ctx, nil, &run.TaskID)
	if err != nil {
		finish("failed", nil, nil, "resolve LLM profile: "+err.Error())
		return
	}
	text, _, err := m.runTextAgent(ctx, rp, system, prompt, 2*time.Minute, 1)
	if err != nil {
		finish("failed", nil, nil, "chain pass failed: "+err.Error())
		return
	}
	var parsed struct {
		Chains []struct {
			Title          string   `json:"title"`
			FindingIDs     []string `json:"finding_ids"`
			Steps          []string `json:"steps"`
			CombinedImpact string   `json:"combined_impact"`
			Confidence     string   `json:"confidence"`
		} `json:"chains"`
	}
	if err := json.Unmarshal([]byte(extractJSONText(text)), &parsed); err != nil {
		finish("failed", nil, nil, "parse chains: "+err.Error())
		return
	}
	valid := map[string]model.Finding{}
	for _, f := range findings {
		valid[f.ID.String()] = f
	}
	clean := []map[string]any{}
	for _, c := range parsed.Chains {
		title := strings.TrimSpace(c.Title)
		if title == "" {
			continue
		}
		ids := []string{}
		seen := map[string]bool{}
		for _, id := range c.FindingIDs {
			id = strings.TrimSpace(id)
			if _, ok := valid[id]; ok && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		if len(ids) < 2 {
			continue
		}
		steps := []string{}
		for _, s := range c.Steps {
			if s = strings.TrimSpace(s); s != "" {
				steps = append(steps, s)
			}
		}
		conf := strings.ToLower(strings.TrimSpace(c.Confidence))
		if conf != "low" && conf != "medium" && conf != "high" {
			conf = "medium"
		}
		clean = append(clean, map[string]any{
			"title": title, "finding_ids": ids, "steps": steps,
			"combined_impact": strings.TrimSpace(c.CombinedImpact), "confidence": conf,
		})
	}
	chains, _ := json.Marshal(clean)
	summary, _ := json.Marshal(map[string]any{"finding_count": len(findings), "chain_count": len(clean)})
	finish("completed", chains, summary, "")
	m.publish("chain.updated", run.TaskID, run.EngagementID, map[string]any{"chain_id": chainID, "status": "completed", "chains": len(clean)})
}

// ── known-issue retest corpus ────────────────────────────────────────────────

// StartKnownIssueRetest runs every queued known-issue run in the background.
func (m *Manager) StartKnownIssueRetest(ctx context.Context, runIDs []uuid.UUID) error {
	ids := append([]uuid.UUID{}, runIDs...)
	go func() {
		for _, id := range ids {
			m.runKnownIssueRetest(id)
		}
	}()
	return nil
}

// knownIssueTargetAllowed fails closed when the engagement scope cannot be
// compiled and rejects targets outside the compiled scope.
func knownIssueTargetAllowed(eng *model.Engagement, target string) error {
	if eng == nil {
		return fmt.Errorf("engagement not found")
	}
	scopeEng, err := scope.Compile(eng.ScopeRules)
	if err != nil {
		return fmt.Errorf("engagement scope is invalid: %w", err)
	}
	t, err := scope.Parse(target)
	if err != nil || !scopeEng.Evaluate(t).Allowed {
		return fmt.Errorf("target %s is outside the engagement scope", target)
	}
	return nil
}

func (m *Manager) runKnownIssueRetest(runID uuid.UUID) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	run, err := m.store.GetKnownIssueRun(ctx, runID)
	if err != nil {
		return
	}
	_ = m.store.MarkKnownIssueRunRunning(ctx, runID)
	finish := func(status, reason, output, control, runner string) {
		if _, err := m.store.FinishKnownIssueRun(ctx, runID, status, reason, truncateText(output, 8000), truncateText(control, 8000), runner); err != nil {
			m.log.Warn("finish known-issue run", "run_id", runID, "err", err)
		}
		_ = m.store.UpdateKnownIssueLastResult(ctx, run.KnownIssueID, status, reason)
		m.publish("known_issue.updated", uuid.Nil, run.EngagementID, map[string]any{
			"run_id": runID, "known_issue_id": run.KnownIssueID, "status": status,
		})
	}
	issue, err := m.store.GetKnownIssue(ctx, run.KnownIssueID)
	if err != nil {
		finish("failed", "load known issue: "+err.Error(), "", "", "")
		return
	}
	eng, err := m.store.GetEngagement(ctx, issue.EngagementID)
	if err != nil || eng == nil {
		msg := "engagement not found"
		if err != nil {
			msg = "load engagement: " + err.Error()
		}
		finish("failed", msg, "", "", "")
		return
	}
	if !engagementConsentValid(eng) {
		finish("failed", "engagement authorization is missing or stale for the current scope; confirm consent on the engagement first", "", "", "")
		return
	}
	if strings.TrimSpace(issue.POCScript) == "" {
		finish("inconclusive", "no proof-of-concept script is on record for this issue", "", "", "")
		return
	}
	if v := guardrail.CheckCommand(issue.POCScript); v != nil {
		finish("inconclusive", "script blocked by destructive guardrail: "+v.Message, "", "", "")
		return
	}
	target := strings.TrimRight(strings.TrimSpace(issue.TargetURL), "/")
	if target == "" {
		target = strings.TrimRight(m.engagementBaseURL(ctx, eng), "/")
	}
	if target == "" {
		finish("inconclusive", "no in-scope base URL is available to run the script", "", "", "")
		return
	}
	if err := knownIssueTargetAllowed(eng, target); err != nil {
		finish("inconclusive", err.Error(), "", "", "")
		return
	}
	if m.cfg.Sandbox == nil {
		finish("failed", "sandbox is not configured (set VALARI_SANDBOX_MODE=docker or local)", "", "", "")
		return
	}
	ex, err := m.cfg.Sandbox.Start(ctx, sandbox.Spec{
		EngagementID: eng.ID.String(), Scope: scopeHostsFromRules(eng.ScopeRules),
		ScopeRules: eng.ScopeRules, MaxRPS: eng.MaxRequestsPerSecond, AllowPrivate: allowPrivateFromEnv(),
	})
	if err != nil {
		finish("failed", "start sandbox: "+err.Error(), "", "", "")
		return
	}
	defer ex.Close(ctx)
	env := map[string]string{
		"BASE_URL": target, "TARGET_URL": target,
		"VALARI_MARKER_HEADER": "X-Valari-Engagement", "VALARI_MARKER_VALUE": eng.ID.String(),
	}
	file := "issue-" + runID.String()[:8] + "." + scriptExt(issue.Language)
	attack := ex.RunScriptEnv(ctx, file, issue.POCScript, nil, env, 120*time.Second)
	if attack.TimedOut {
		finish("inconclusive", "attack run timed out", attack.Stdout+"\n"+attack.Stderr, "", ex.Name())
		return
	}
	if attack.ExitCode != 0 || !strings.Contains(attack.Stdout, PhaseAPocMarker) {
		if attack.ExitCode == -1 && attack.Err != "" {
			finish("inconclusive", "attack script could not run: "+attack.Err, attack.Stdout+"\n"+attack.Stderr, "", ex.Name())
			return
		}
		finish("not_reproduced", fmt.Sprintf("the attack run did not show the effect (exit %d, marker missing)", attack.ExitCode),
			attack.Stdout+"\n"+attack.Stderr, "", ex.Name())
		return
	}
	control := ex.RunScriptEnv(ctx, file, issue.POCScript, []string{"control"}, env, 120*time.Second)
	if control.TimedOut {
		finish("inconclusive", "control run timed out", attack.Stdout+"\n"+attack.Stderr, control.Stdout+"\n"+control.Stderr, ex.Name())
		return
	}
	if control.ExitCode == 0 || strings.Contains(control.Stdout, PhaseAPocMarker) {
		finish("inconclusive", "control run also showed the effect; the check proves nothing",
			attack.Stdout+"\n"+attack.Stderr, control.Stdout+"\n"+control.Stderr, ex.Name())
		return
	}
	finish("reproduced", "the script showed the effect again and its control run did not",
		attack.Stdout+"\n"+attack.Stderr, control.Stdout+"\n"+control.Stderr, ex.Name())
}

// StartKnownIssueMatch launches an advisory known-issue matching pass.
func (m *Manager) StartKnownIssueMatch(ctx context.Context, matchID uuid.UUID) error {
	go m.runKnownIssueMatch(context.Background(), matchID)
	return nil
}

func (m *Manager) runKnownIssueMatch(ctx context.Context, matchID uuid.UUID) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	run, err := m.store.GetKnownIssueMatch(ctx, matchID)
	if err != nil {
		return
	}
	_ = m.store.MarkKnownIssueMatchRunning(ctx, matchID)
	m.publish("known_issue_match.updated", uuid.Nil, run.EngagementID, map[string]any{"match_id": matchID, "status": "running"})
	finish := func(status string, matches json.RawMessage, errMsg string) {
		if _, err := m.store.FinishKnownIssueMatch(ctx, matchID, status, matches, errMsg); err != nil {
			m.log.Warn("finish known-issue match", "match_id", matchID, "err", err)
		}
		m.publish("known_issue_match.updated", uuid.Nil, run.EngagementID, map[string]any{"match_id": matchID, "status": status})
	}
	allIssues, _, err := m.store.ListKnownIssues(ctx, &run.EngagementID, 500, 0)
	if err != nil {
		finish("failed", nil, "load known issues: "+err.Error())
		return
	}
	var findings []model.Finding
	if run.TaskID != nil {
		findings, err = m.store.ListFindingsByTaskAll(ctx, *run.TaskID)
	} else {
		findings, err = m.store.ListFindingsForEngagement(ctx, run.EngagementID, 500)
	}
	if err != nil {
		finish("failed", nil, "load findings: "+err.Error())
		return
	}
	if len(allIssues) == 0 || len(findings) == 0 {
		matches, _ := json.Marshal([]any{})
		finish("completed", matches, "")
		return
	}
	issues := make([]map[string]any, 0, len(allIssues))
	for _, k := range allIssues {
		issues = append(issues, map[string]any{
			"issue_id": k.ID.String(), "title": k.Title, "vulnerability_class": k.VulnerabilityClass,
			"cwe": k.CWE, "endpoint": k.Endpoint,
		})
	}
	finputs := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		finputs = append(finputs, map[string]any{
			"finding_id": f.ID.String(), "title": f.Title, "severity": f.Severity,
			"vulnerability_class": f.VulnerabilityClass, "cwe": f.CWE,
			"endpoint": f.Endpoint, "method": f.Method, "path": f.Path, "host": f.Endpoint,
		})
	}
	payload, _ := json.Marshal(map[string]any{"issues_on_record": issues, "findings": finputs})
	system := `You keep the record of an application's security issues across repeated assessments. The user message holds the issues on record from earlier assessments and the findings of the current assessment. For every finding decide whether it is one of the issues on record: the same underlying flaw in the same place, even if worded differently or naming a different instance of the same route template. A different weakness on the same endpoint is not the same issue. Never invent an ID. Return one JSON object:
{"matches":[{"finding_id":"uuid","issue_id":"uuid or null","reason":"one short sentence"}]}
Return one entry per finding. Only use IDs present in the input.`
	rp, err := m.resolvePhaseAProfile(ctx, nil, run.TaskID)
	if err != nil {
		finish("failed", nil, "resolve LLM profile: "+err.Error())
		return
	}
	text, _, err := m.runTextAgent(ctx, rp, system, string(payload), 2*time.Minute, 1)
	if err != nil {
		finish("failed", nil, "matching pass failed: "+err.Error())
		return
	}
	var parsed struct {
		Matches []struct {
			FindingID string  `json:"finding_id"`
			IssueID   *string `json:"issue_id"`
			Reason    string  `json:"reason"`
		} `json:"matches"`
	}
	if err := json.Unmarshal([]byte(extractJSONText(text)), &parsed); err != nil {
		finish("failed", nil, "parse matches: "+err.Error())
		return
	}
	validFinding := map[string]model.Finding{}
	for _, f := range findings {
		validFinding[f.ID.String()] = f
	}
	validIssue := map[string]model.KnownIssue{}
	for _, k := range allIssues {
		validIssue[k.ID.String()] = k
	}
	clean := []map[string]any{}
	for _, mt := range parsed.Matches {
		fid := strings.TrimSpace(mt.FindingID)
		if _, ok := validFinding[fid]; !ok {
			continue
		}
		reason := strings.TrimSpace(mt.Reason)
		if len(reason) > 500 {
			reason = reason[:500]
		}
		item := map[string]any{"finding_id": fid, "issue_id": nil, "reason": reason}
		var issueID *uuid.UUID
		if mt.IssueID != nil && strings.TrimSpace(*mt.IssueID) != "" {
			if k, ok := validIssue[strings.TrimSpace(*mt.IssueID)]; ok {
				kid := k.ID
				issueID = &kid
				item["issue_id"] = k.ID.String()
			}
		}
		clean = append(clean, item)
		_ = m.store.UpdateFindingKnownIssue(ctx, uuid.MustParse(fid), issueID, reason)
	}
	matches, _ := json.Marshal(clean)
	finish("completed", matches, "")
}

// ── budget helpers and auto-resume ───────────────────────────────────────────

// budgetExhaustedReason reports only USD/time exhaustion (token/turn behaviour
// remains "completed with a hint" for backwards compatibility).
func (m *Manager) budgetExhaustedReason(ctx context.Context, taskID uuid.UUID) (string, bool) {
	task, err := m.store.GetTask(ctx, taskID)
	if err != nil {
		return "", false
	}
	if task.BudgetUSD > 0 && task.CostUSD >= task.BudgetUSD {
		return fmt.Sprintf("USD budget exhausted ($%.4f / $%.4f)", task.CostUSD, task.BudgetUSD), true
	}
	if task.BudgetSeconds > 0 && task.StartedAt != nil {
		elapsed := time.Since(*task.StartedAt)
		if elapsed >= time.Duration(task.BudgetSeconds)*time.Second {
			return fmt.Sprintf("time budget exhausted (%s / %ds)", elapsed.Round(time.Second), task.BudgetSeconds), true
		}
	}
	return "", false
}

func isTransientProviderFailure(reason string) bool {
	low := strings.ToLower(reason)
	for _, needle := range []string{
		"429", "rate limit", "ratelimit", "quota", "too many requests", "overloaded",
		"timed out", "timeout", "deadline exceeded",
		"connection reset", "connection refused", "temporarily unavailable", "provider error",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func (m *Manager) scheduleAutoResume(taskID uuid.UUID) {
	delay := m.cfg.AutoResumeDelay
	if delay <= 0 {
		delay = 30 * time.Second
	}
	limit := m.cfg.AutoResumeLimit
	if limit <= 0 {
		limit = 3
	}
	go func() {
		time.Sleep(delay)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ok, err := m.store.RequeueTaskForAutoResume(ctx, taskID, limit)
		if err != nil || !ok {
			return
		}
		m.log.Info("auto-resuming stalled task", "task_id", taskID)
		if err := m.Start(taskID); err != nil {
			m.log.Warn("auto-resume start failed", "task_id", taskID, "err", err)
		}
	}()
}

func allowPrivateFromEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("VALARI_SANDBOX_ALLOW_PRIVATE")))
	return v == "1" || v == "true"
}

func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n… truncated …"
}

// targetBaseURLForFinding picks the base URL a finding's PoC script should
// target: the evidence URL origin, then an http endpoint, then the engagement's
// scope-derived base URL.
func targetBaseURLForFinding(finding *model.FindingDetail, eng *model.Engagement) string {
	if finding == nil {
		return ""
	}
	if finding.Evidence != nil && finding.Evidence.URL != "" {
		if u, err := url.Parse(finding.Evidence.URL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	if finding.Endpoint != "" && strings.Contains(finding.Endpoint, "://") {
		if u, err := url.Parse(finding.Endpoint); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	if eng != nil {
		bits := parseScopeBits(eng.ScopeRules)
		scheme := preferredScheme(bits)
		for _, d := range bits.AllowedDomains {
			d = strings.TrimSpace(d)
			if d == "" || strings.Contains(d, "*") || strings.Contains(d, "/") {
				continue
			}
			return scheme + "://" + hostWithScopePort(d, scheme, bits)
		}
		for _, c := range bits.AllowedCIDRs {
			c = strings.TrimSpace(c)
			if strings.HasSuffix(c, "/32") || strings.HasSuffix(c, "/128") {
				host := strings.SplitN(c, "/", 2)[0]
				return scheme + "://" + hostWithScopePort(host, scheme, bits)
			}
		}
	}
	return ""
}

func (m *Manager) recordKnownIssueFromPOC(ctx context.Context, eng *model.Engagement, finding *model.Finding, script, language, expected, target string) {
	title := finding.Title
	if len(title) > 500 {
		title = title[:500]
	}
	endpoint := finding.Endpoint
	if finding.Path != "" {
		endpoint += finding.Path
	}
	_, err := m.store.UpsertKnownIssueFromFinding(ctx, store.KnownIssueParams{
		EngagementID: eng.ID, FindingID: &finding.ID, Title: title,
		VulnerabilityClass: finding.VulnerabilityClass, CWE: finding.CWE, Endpoint: endpoint,
		TargetURL: target, Language: language, POCScript: script, Expected: expected, CreatedBy: "poc-proof",
	})
	if err != nil {
		m.log.Warn("record known issue from proven PoC", "finding_id", finding.ID, "err", err)
	}
}
