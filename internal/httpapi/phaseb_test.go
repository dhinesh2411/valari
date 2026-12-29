package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/cryptoutil"
	"github.com/dhinesh2411/valari/internal/opencode"
	"github.com/dhinesh2411/valari/internal/orchestrator"
	"github.com/dhinesh2411/valari/internal/sandbox"
	"github.com/dhinesh2411/valari/internal/store"
)

// phaseBFakeRunner answers planner, chain and known-issue matching prompts.
type phaseBFakeRunner struct {
	mu           sync.Mutex
	plannerCalls int
	usage        opencode.Usage
	stallFirst   bool
	budgetCheck  bool
	sleepPlanner time.Duration
}

func (f *phaseBFakeRunner) Run(ctx context.Context, spec opencode.SessionSpec, sink opencode.Sink) (opencode.Result, error) {
	sink.OnSessionID("phaseb-" + spec.SessionID.String())
	prompt := spec.Prompt
	usage := f.usage
	if usage.Turns == 0 {
		usage.Turns = 1
	}
	if strings.Contains(prompt, "PLANNER ROUND") {
		f.mu.Lock()
		f.plannerCalls++
		call := f.plannerCalls
		f.mu.Unlock()
		if f.sleepPlanner > 0 {
			select {
			case <-time.After(f.sleepPlanner):
			case <-ctx.Done():
				return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Usage: usage}, ctx.Err()
			}
		}
		if f.stallFirst && call == 1 {
			return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Usage: usage}, errors.New("429 rate limit exceeded")
		}
		sink.OnUsage(usage)
		if f.budgetCheck && spec.Budget != nil && !spec.Budget(usage) {
			return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Usage: usage}, opencode.ErrBudgetExceeded
		}
		return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Text: `{"intents":[]}`, Usage: usage}, nil
	}
	// Chaining pass: the prompt embeds {"findings":[...]} after "Findings (JSON):".
	if i := strings.Index(prompt, "Findings (JSON):"); i >= 0 {
		var payload struct {
			Findings []struct {
				FindingID string `json:"finding_id"`
			} `json:"findings"`
		}
		_ = json.Unmarshal([]byte(strings.TrimSpace(prompt[i+len("Findings (JSON):"):])), &payload)
		ids := []string{}
		for _, f := range payload.Findings {
			ids = append(ids, f.FindingID)
		}
		text := `{"chains":[]}`
		if len(ids) >= 2 {
			b, _ := json.Marshal(map[string]any{"chains": []map[string]any{{
				"title": "Chained impact", "finding_ids": []string{ids[0], ids[1]},
				"steps":           []string{"use first finding", "pivot with second finding"},
				"combined_impact": "higher impact", "confidence": "high",
			}}})
			text = string(b)
		}
		sink.OnUsage(usage)
		return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Text: text, Usage: usage}, nil
	}
	// Known-issue matching: payload has issues_on_record and findings.
	if strings.Contains(prompt, "issues_on_record") {
		var payload struct {
			Issues []struct {
				IssueID string `json:"issue_id"`
				Title   string `json:"title"`
			} `json:"issues_on_record"`
			Findings []struct {
				FindingID string `json:"finding_id"`
			} `json:"findings"`
		}
		_ = json.Unmarshal([]byte(strings.TrimSpace(prompt)), &payload)
		matches := []map[string]any{}
		for _, f := range payload.Findings {
			var issue any
			for _, iss := range payload.Issues {
				if strings.Contains(strings.ToLower(iss.Title), "reflected xss") {
					issue = iss.IssueID
					break
				}
			}
			if issue == nil && len(payload.Issues) > 0 {
				issue = payload.Issues[0].IssueID
			}
			matches = append(matches, map[string]any{"finding_id": f.FindingID, "issue_id": issue, "reason": "model matched the same flaw"})
		}
		b, _ := json.Marshal(map[string]any{"matches": matches})
		sink.OnUsage(usage)
		return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Text: string(b), Usage: usage}, nil
	}
	sink.OnUsage(usage)
	return opencode.Result{OpenCodeSessionID: "phaseb-" + spec.SessionID.String(), Text: `{}`, Usage: usage}, nil
}

func newPhaseBManager(t *testing.T, runner opencode.Runner, delay time.Duration, limit int) *orchestrator.Manager {
	t.Helper()
	cipher, err := cryptoutil.New(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := testServer.ServiceToken()
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := orchestrator.Config{
		WorkDir: t.TempDir(), APIURL: testBaseURL, SessionTimeout: 10 * time.Second,
		PlannerTimeout: 10 * time.Second, MaxPlannerRounds: 3, MaxIntentsPerRound: 4,
		FindingThreshold: "high", ApprovalTimeout: time.Minute,
		Sandbox:         &sandbox.LocalManager{Root: t.TempDir()},
		AutoResumeDelay: delay, AutoResumeLimit: limit,
	}
	mgr := orchestrator.New(testServer.Store(), cfg, cipher, runner, token, testServer.PublishEvent, logger)
	mgr.SetAPIURL(testBaseURL)
	return mgr
}

func TestPhaseBEngagementConsentRulesAndBudgets(t *testing.T) {
	e := newEnv(t)
	scopeA := map[string]any{"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"}}
	// Missing consent is rejected.
	code, m, _ := e.request(http.MethodPost, "/api/engagements", map[string]any{
		"name": "no-consent", "scope_rules": scopeA,
	})
	if code != http.StatusBadRequest || errCode(m) != "validation_error" {
		t.Fatalf("missing consent = %d %v", code, m)
	}
	// Bare wildcard scopes are rejected.
	badScope := map[string]any{"allowed_domains": []string{"*"}, "allowed_schemes": []string{"https"}}
	code, m, _ = e.request(http.MethodPost, "/api/engagements", map[string]any{
		"name": "wild", "scope_rules": badScope,
		"authorized_by": "Owner", "authorization_reference": "ROE-1", "authorization_confirmed": true,
	})
	if code != http.StatusBadRequest || !strings.Contains(str(obj(m["error"])["message"]), "wildcard") {
		t.Fatalf("wildcard scope = %d %v", code, m)
	}
	eng := e.expect(http.MethodPost, "/api/engagements", map[string]any{
		"name": "phase-b-consent", "scope_rules": scopeA,
		"authorized_by": "Security Owner", "authorization_reference": "TICKET-123", "authorization_confirmed": true,
		"allow_scanners": false, "accept_invalid_tls": true, "max_requests_per_second": 7.5,
		"rules_notes": "no destructive tests", "budget_minutes": 15, "budget_usd": 3.5, "recon_enabled": true,
	}, http.StatusCreated)
	id := idOf(eng)
	defer e.expect(http.MethodDelete, "/api/engagements/"+id+"?confirm=true", nil, http.StatusNoContent)
	if eng["authorization_confirmed"] != true || eng["authorized_by"] != "Security Owner" ||
		eng["authorization_reference"] != "TICKET-123" || eng["allow_scanners"] != false ||
		eng["accept_invalid_tls"] != true || num(eng["max_requests_per_second"]) == 0 && eng["max_requests_per_second"] != 7.5 ||
		eng["rules_notes"] != "no destructive tests" || eng["recon_enabled"] != true {
		t.Fatalf("engagement fields = %v", eng)
	}
	if eng["authorization_scope_hash"] == "" || eng["authorization_confirmed_at"] == nil {
		t.Fatalf("consent metadata missing: %v", eng)
	}
	// Profile for task creation.
	prof := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "phaseb-prof-" + uuid.NewString()[:8], "format": "native", "base_url": "", "model": "fake/model",
	}, http.StatusCreated)
	// Omitted task budgets inherit the engagement defaults.
	task := e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": id, "goal": "phase b budget test", "llm_profile_id": idOf(prof), "approval_mode": "auto",
	}, http.StatusCreated)
	if task["budget_usd"] != 3.5 || num(task["budget_seconds"]) != 900 || task["auto_resume"] != false {
		t.Fatalf("task inherited budgets = %v", task)
	}
	// Scope change without re-confirmation clears consent and blocks new tasks.
	scopeB := map[string]any{"allowed_domains": []string{"other.example.com"}, "allowed_schemes": []string{"https"}}
	updated := e.expect(http.MethodPatch, "/api/engagements/"+id, map[string]any{"scope_rules": scopeB}, http.StatusOK)
	if updated["authorization_confirmed"] != false {
		t.Fatalf("scope change did not clear consent: %v", updated)
	}
	code, m, _ = e.request(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": id, "goal": "blocked after scope change", "llm_profile_id": idOf(prof),
	})
	if code != http.StatusConflict || errCode(m) != "consent_required" {
		t.Fatalf("task after scope drift = %d %v", code, m)
	}
	// Re-confirming restores it.
	reconfirmed := e.expect(http.MethodPatch, "/api/engagements/"+id, map[string]any{"authorization_confirmed": true}, http.StatusOK)
	if reconfirmed["authorization_confirmed"] != true || reconfirmed["authorization_scope_hash"] == eng["authorization_scope_hash"] {
		t.Fatalf("reconfirm = %v", reconfirmed)
	}
	task2 := e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": id, "goal": "after reconfirm", "llm_profile_id": idOf(prof),
		"budget_usd": 0, "budget_seconds": 0, "auto_resume": true,
	}, http.StatusCreated)
	task2ID := idOf(task2)
	if task2["auto_resume"] != true || task2["budget_usd"] != float64(0) {
		t.Fatalf("explicit task budgets = %v", task2)
	}
	patched := e.expect(http.MethodPatch, "/api/tasks/"+task2ID, map[string]any{
		"budget_usd": 2.5, "budget_seconds": 120, "auto_resume": false,
	}, http.StatusOK)
	if patched["budget_usd"] != 2.5 || num(patched["budget_seconds"]) != 120 || patched["auto_resume"] != false {
		t.Fatalf("patched task budgets = %v", patched)
	}
	e.expect(http.MethodPost, "/api/engagements", map[string]any{
		"name": "bad-rps", "scope_rules": scopeA, "authorized_by": "o", "authorization_reference": "r",
		"authorization_confirmed": true, "max_requests_per_second": 1000,
	}, http.StatusBadRequest)
}

func TestPhaseBReconProbeRoutesAndEndpoints(t *testing.T) {
	e := newEnv(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Home</title><a href="/about">about</a><script src="/app.js"></script><script>const api="/api/internal/secret";</script></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `<html><title>About</title>about</html>`) })
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const u="/api/v1/users"; fetch("/hidden-admin");`)
	})
	mux.HandleFunc("/api/internal/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"secret":true}`)
	})
	mux.HandleFunc("/api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"users":[]}`)
	})
	mux.HandleFunc("/hidden-admin", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><title>Hidden</title>hidden</html>`)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "User-agent: *\nDisallow: /robots-only\n") })
	mux.HandleFunc("/robots-only", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `<html><title>R</title>robots</html>`) })
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `<html><title>Admin</title>admin</html>`) })
	target := httptest.NewServer(mux)
	defer target.Close()
	port := target.Listener.Addr().(*net.TCPAddr).Port
	eng := e.expect(http.MethodPost, "/api/engagements", map[string]any{
		"name": "phase-b-recon", "authorized_by": "Owner", "authorization_reference": "ROE-2", "authorization_confirmed": true,
		"scope_rules": map[string]any{
			"allowed_domains": []string{"127.0.0.1"}, "allowed_cidrs": []string{"127.0.0.0/8"},
			"allowed_ports": []int{port}, "allowed_schemes": []string{"http"},
		},
	}, http.StatusCreated)
	engID := idOf(eng)
	defer e.expect(http.MethodDelete, "/api/engagements/"+engID+"?confirm=true", nil, http.StatusNoContent)
	e.expect(http.MethodPost, "/api/engagements/"+engID+"/assets", map[string]any{"type": "domain", "value": "127.0.0.1"}, http.StatusCreated)

	mgr := newPhaseBManager(t, &phaseBFakeRunner{}, time.Second, 3)
	testServer.SetPhaseBRunner(mgr)
	defer testServer.SetPhaseBRunner(nil)

	// Out-of-scope explicit base URL is rejected up front.
	e.expect(http.MethodPost, "/api/engagements/"+engID+"/recon-runs", map[string]any{"base_url": "https://out.example.org"}, http.StatusBadRequest)
	run := e.expect(http.MethodPost, "/api/engagements/"+engID+"/recon-runs", map[string]any{}, http.StatusCreated)
	runID := idOf(run)
	var got map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		got = e.expect(http.MethodGet, "/api/recon-runs/"+runID, nil, http.StatusOK)
		st := str(got["status"])
		return st == "completed" || st == "failed", "recon status=" + st + " err=" + str(got["error"])
	})
	if str(got["status"]) != "completed" {
		t.Fatalf("recon failed: %v", got)
	}
	if num(got["routes_found"]) < 6 || num(got["new_routes"]) < 6 || num(got["requests"]) == 0 {
		t.Fatalf("recon counters = %v", got)
	}
	routes := e.expect(http.MethodGet, "/api/engagements/"+engID+"/recon-routes?limit=200", nil, http.StatusOK)
	paths := map[string]bool{}
	for _, item := range items(routes) {
		paths[str(obj(item)["path"])] = true
	}
	for _, want := range []string{"/about", "/api/internal/secret", "/api/v1/users", "/hidden-admin", "/robots-only", "/admin"} {
		if !paths[want] {
			t.Errorf("missing recon route %s in %v", want, paths)
		}
	}
	endpoints := e.expect(http.MethodGet, "/api/engagements/"+engID+"/endpoints", nil, http.StatusOK)
	epPaths := map[string]bool{}
	for _, item := range items(endpoints) {
		epPaths[str(obj(item)["path"])] = true
	}
	for _, want := range []string{"/hidden-admin", "/api/internal/secret"} {
		if !epPaths[want] {
			t.Errorf("missing endpoint mirrored from recon: %s", want)
		}
	}
	runs := e.expect(http.MethodGet, "/api/engagements/"+engID+"/recon-runs", nil, http.StatusOK)
	if len(items(runs)) < 1 {
		t.Fatalf("recon runs list = %v", runs)
	}
}

func TestPhaseBCoverageLedgerNotesAndChains(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "phase-b-ledger", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	prof := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "phaseb-ledger-" + uuid.NewString()[:8], "format": "native", "base_url": "", "model": "fake/model",
	}, http.StatusCreated)
	task := idOf(e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": eng, "goal": "ledger chain test", "llm_profile_id": idOf(prof), "approval_mode": "auto",
	}, http.StatusCreated))
	sess := e.expect(http.MethodPost, "/api/tasks/"+task+"/sessions", map[string]any{
		"agent_role": "worker", "model_profile": "fake",
	}, http.StatusCreated)
	sessID := idOf(sess)
	// Auto-approved POST with a SQLi payload records a command-derived ledger row.
	gate := e.expect(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": sessID, "tool_name": "valari_http_request",
		"input": map[string]any{
			"method": "POST", "url": "https://app.example.com/api/users/42?search=1",
			"body": `{"name":"' OR 1=1--"}`, "vulnerability_class": "sqli",
		},
	}, http.StatusOK)
	if str(gate["decision"]) != "auto_approved" {
		t.Fatalf("gate = %v", gate)
	}
	callID := str(gate["tool_call_id"])
	e.expect(http.MethodPatch, "/api/tool-calls/"+callID, map[string]any{
		"status": "completed", "output": map[string]any{"status": 200},
	}, http.StatusOK)
	ledger := e.expect(http.MethodGet, "/api/engagements/"+eng+"/coverage-ledger", nil, http.StatusOK)
	if num(ledger["entries"]) < 1 || num(ledger["routes"]) < 1 {
		t.Fatalf("ledger summary = %v", ledger)
	}
	if !strings.Contains(str(ledger["text"]), "/api/users/{id}") {
		t.Fatalf("ledger text missing route: %v", ledger["text"])
	}
	foundSQLi := false
	for _, item := range items(ledger) {
		row := obj(item)
		if str(row["path"]) == "/api/users/{id}" {
			if cls, _ := row["vulnerability_classes"].([]any); len(cls) > 0 && str(cls[0]) == "SQLi" {
				foundSQLi = true
			}
		}
	}
	if !foundSQLi {
		t.Fatalf("ledger item did not record SQLi on templated path: %v", ledger["items"])
	}

	// Shared worker notes.
	note := e.expect(http.MethodPost, "/api/tasks/"+task+"/notes", map[string]any{
		"session_id": sessID, "kind": "hint", "text": "Found an unlinked /internal route",
	}, http.StatusCreated)
	if str(note["created_by"]) != "worker" || str(note["kind"]) != "hint" {
		t.Fatalf("note = %v", note)
	}
	notes := e.expect(http.MethodGet, "/api/tasks/"+task+"/notes", nil, http.StatusOK)
	if len(items(notes)) != 1 || !strings.Contains(str(obj(items(notes)[0])["text"]), "/internal") {
		t.Fatalf("notes list = %v", notes)
	}
	e.expect(http.MethodPost, "/api/tasks/"+task+"/notes", map[string]any{"text": ""}, http.StatusBadRequest)

	// Two findings plus the chaining pass.
	f1 := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "SQL injection in user search", "severity": "high",
		"vulnerability_class": "SQLi", "endpoint": "app.example.com", "method": "GET", "path": "/api/users",
	}, http.StatusCreated)
	f2 := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Excessive data exposure in user list", "severity": "medium",
		"vulnerability_class": "information_disclosure", "endpoint": "app.example.com", "method": "GET", "path": "/api/users",
	}, http.StatusCreated)
	mgr := newPhaseBManager(t, &phaseBFakeRunner{}, time.Minute, 3)
	testServer.SetPhaseBRunner(mgr)
	defer testServer.SetPhaseBRunner(nil)
	chain := e.expect(http.MethodPost, "/api/tasks/"+task+"/chains", nil, http.StatusAccepted)
	chainID := idOf(chain)
	var chainOut map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		chainOut = e.expect(http.MethodGet, "/api/chains/"+chainID, nil, http.StatusOK)
		st := str(chainOut["status"])
		return st == "completed" || st == "failed", "chain status=" + st + " err=" + str(chainOut["error"])
	})
	if str(chainOut["status"]) != "completed" {
		t.Fatalf("chain pass failed: %v", chainOut)
	}
	chains, _ := chainOut["chains"].([]any)
	if len(chains) != 1 {
		t.Fatalf("chains = %v", chainOut["chains"])
	}
	first := obj(chains[0])
	ids, _ := first["finding_ids"].([]any)
	if len(ids) != 2 || str(ids[0]) != idOf(f1) || str(ids[1]) != idOf(f2) {
		t.Fatalf("chain finding ids = %v", first["finding_ids"])
	}
	list := e.expect(http.MethodGet, "/api/tasks/"+task+"/chains", nil, http.StatusOK)
	if len(items(list)) < 1 {
		t.Fatalf("chain list = %v", list)
	}
}

func TestPhaseBKnownIssueRetestAndMatch(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "phase-b-known", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	prof := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "phaseb-known-" + uuid.NewString()[:8], "format": "native", "base_url": "", "model": "fake/model",
	}, http.StatusCreated)
	task := idOf(e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": eng, "goal": "known issue test", "llm_profile_id": idOf(prof), "approval_mode": "auto",
	}, http.StatusCreated))
	f := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Reflected XSS in search", "severity": "high",
		"vulnerability_class": "XSS", "endpoint": "app.example.com", "method": "GET", "path": "/search",
	}, http.StatusCreated)
	fid := idOf(f)
	goodScript := "#!/bin/bash\nif [ \"$1\" = \"control\" ]; then echo control; exit 1; fi\necho \"$BASE_URL\"\necho VALARI-POC-CONFIRMED\n"
	issue := e.expect(http.MethodPost, "/api/engagements/"+eng+"/known-issues", map[string]any{
		"finding_id": fid, "language": "bash", "poc_script": goodScript,
	}, http.StatusCreated)
	issueID := idOf(issue)
	if str(issue["title"]) != "Reflected XSS in search" || str(issue["vulnerability_class"]) != "XSS" {
		t.Fatalf("known issue auto-fields = %v", issue)
	}
	mgr := newPhaseBManager(t, &phaseBFakeRunner{}, time.Minute, 3)
	testServer.SetPhaseBRunner(mgr)
	defer testServer.SetPhaseBRunner(nil)
	run := e.expect(http.MethodPost, "/api/known-issues/"+issueID+"/retest", nil, http.StatusAccepted)
	var runOut map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		runOut = e.expect(http.MethodGet, "/api/known-issue-runs/"+idOf(run), nil, http.StatusOK)
		st := str(runOut["status"])
		return st == "reproduced" || st == "not_reproduced" || st == "inconclusive" || st == "failed", "retest status=" + st
	})
	if str(runOut["status"]) != "reproduced" {
		t.Fatalf("known-issue retest = %v", runOut)
	}
	if !strings.Contains(str(runOut["output"]), "https://app.example.com") {
		t.Fatalf("BASE_URL was not provided to the retest script: %v", runOut["output"])
	}
	gotIssue := e.expect(http.MethodGet, "/api/known-issues/"+issueID, nil, http.StatusOK)
	if str(gotIssue["last_result"]) != "reproduced" {
		t.Fatalf("issue last_result = %v", gotIssue)
	}
	// A script whose control run also shows the effect is inconclusive.
	badIssue := e.expect(http.MethodPost, "/api/engagements/"+eng+"/known-issues", map[string]any{
		"title": "Bad control", "language": "bash", "poc_script": "#!/bin/bash\necho VALARI-POC-CONFIRMED\n",
	}, http.StatusCreated)
	runBad := e.expect(http.MethodPost, "/api/known-issues/"+idOf(badIssue)+"/retest", nil, http.StatusAccepted)
	waitFor(t, 20*time.Second, func() (bool, string) {
		out := e.expect(http.MethodGet, "/api/known-issue-runs/"+idOf(runBad), nil, http.StatusOK)
		st := str(out["status"])
		return st == "inconclusive" || st == "failed", "bad retest status=" + st
	})
	badOut := e.expect(http.MethodGet, "/api/known-issue-runs/"+idOf(runBad), nil, http.StatusOK)
	if str(badOut["status"]) != "inconclusive" {
		t.Fatalf("bad control run = %v", badOut)
	}
	// A script that never shows the effect is not_reproduced.
	noEffect := e.expect(http.MethodPost, "/api/engagements/"+eng+"/known-issues", map[string]any{
		"title": "Fixed issue", "language": "bash", "poc_script": "#!/bin/bash\necho still-vulnerable-fixed\nexit 1\n",
	}, http.StatusCreated)
	runNo := e.expect(http.MethodPost, "/api/known-issues/"+idOf(noEffect)+"/retest", nil, http.StatusAccepted)
	waitFor(t, 20*time.Second, func() (bool, string) {
		out := e.expect(http.MethodGet, "/api/known-issue-runs/"+idOf(runNo), nil, http.StatusOK)
		st := str(out["status"])
		return st == "not_reproduced" || st == "failed", "no-effect status=" + st
	})
	noOut := e.expect(http.MethodGet, "/api/known-issue-runs/"+idOf(runNo), nil, http.StatusOK)
	if str(noOut["status"]) != "not_reproduced" {
		t.Fatalf("no-effect retest = %v", noOut)
	}

	// Advisory model matching links the first finding to the known issue and
	// never removes or rewrites the finding.
	f2 := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Another XSS", "severity": "medium",
		"vulnerability_class": "XSS", "endpoint": "app.example.com", "method": "GET", "path": "/other",
	}, http.StatusCreated)
	match := e.expect(http.MethodPost, "/api/engagements/"+eng+"/known-issues/match", map[string]any{"task_id": task}, http.StatusAccepted)
	matchID := idOf(match)
	var matchOut map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		matchOut = e.expect(http.MethodGet, "/api/known-issue-matches/"+matchID, nil, http.StatusOK)
		st := str(matchOut["status"])
		return st == "completed" || st == "failed", "match status=" + st + " err=" + str(matchOut["error"])
	})
	if str(matchOut["status"]) != "completed" {
		t.Fatalf("match pass = %v", matchOut)
	}
	matched := e.expect(http.MethodGet, "/api/findings/"+idOf(f2), nil, http.StatusOK)
	if str(matched["known_issue_id"]) != issueID || str(matched["known_issue_match_reason"]) == "" {
		t.Fatalf("finding known-issue match missing: %v", matched)
	}
	findings := e.expect(http.MethodGet, "/api/findings?engagement_id="+eng+"&limit=50", nil, http.StatusOK)
	if len(items(findings)) < 2 {
		t.Fatalf("matching changed findings count: %v", findings)
	}
}

func TestPhaseBProviderPresetsPricingTriageAndAgentHandoff(t *testing.T) {
	e := newEnv(t)
	presets := e.expect(http.MethodGet, "/api/llm-providers/presets", nil, http.StatusOK)
	keys := map[string]bool{}
	for _, it := range items(presets) {
		keys[str(obj(it)["key"])] = true
	}
	for _, want := range []string{"openai", "anthropic", "openrouter", "deepseek", "gemini", "ollama", "custom"} {
		if !keys[want] {
			t.Errorf("missing provider preset %s", want)
		}
	}
	prof := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "phaseb-priced-" + uuid.NewString()[:8], "provider": "custom",
		"format": "openai-compatible", "base_url": "http://127.0.0.1:9/v1", "model": "test-model",
		"reasoning_effort": "high", "input_price_per_m": 1.5, "output_price_per_m": 6.0,
	}, http.StatusCreated)
	if str(prof["provider"]) != "custom" || str(prof["reasoning_effort"]) != "high" || prof["input_price_per_m"] != 1.5 {
		t.Fatalf("profile breadth fields = %v", prof)
	}
	e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "bad-reasoning-" + uuid.NewString()[:8], "format": "native", "model": "x/y", "reasoning_effort": "extreme",
	}, http.StatusBadRequest)
	e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "bad-price-" + uuid.NewString()[:8], "format": "native", "model": "x/y", "input_price_per_m": -1,
	}, http.StatusBadRequest)
	// Model pricing CRUD and seeded rows.
	prices := e.expect(http.MethodGet, "/api/model-pricing", nil, http.StatusOK)
	if len(items(prices)) < 2 {
		t.Fatalf("seeded pricing rows missing: %v", prices)
	}
	upserted := e.expect(http.MethodPost, "/api/model-pricing", map[string]any{
		"pattern": "phaseb-test-*", "input_usd_per_m": 0.5, "output_usd_per_m": 2.0, "note": "test",
	}, http.StatusOK)
	priceID := idOf(upserted)
	e.expect(http.MethodDelete, "/api/model-pricing/"+priceID, nil, http.StatusNoContent)
	e.expect(http.MethodGet, "/api/model-pricing/"+priceID, nil, http.StatusNotFound)

	eng := makeEngagementWithScope(t, e, "phase-b-triage", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)
	ev := e.expect(http.MethodPost, "/api/evidence", map[string]any{
		"task_id": task, "method": "GET", "url": "https://app.example.com/search?q=x",
		"source": "tool",
		"request": map[string]any{
			"method": "GET", "url": "https://app.example.com/search?q=x",
			"headers": map[string]any{"Authorization": "Bearer SUPERSECRETTOKEN"},
		},
		"response": map[string]any{"status": 200, "body": "<script>alert(1)</script>"},
	}, http.StatusCreated)
	f := e.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Reflected XSS search", "severity": "high",
		"evidence_id": idOf(ev), "vulnerability_class": "XSS", "cwe": "CWE-79",
		"endpoint": "app.example.com", "method": "GET", "path": "/search",
		"remediation": "Encode output with context-aware escaping.",
	}, http.StatusCreated)
	fid := idOf(f)
	triaged := e.expect(http.MethodPatch, "/api/findings/"+fid+"/triage", map[string]any{
		"state": "resolved", "note": "fixed in release 1.2.3",
	}, http.StatusOK)
	if str(triaged["triage_state"]) != "resolved" || str(triaged["triage_note"]) != "fixed in release 1.2.3" ||
		str(triaged["triage_updated_by"]) != "admin" {
		t.Fatalf("triage = %v", triaged)
	}
	hist := e.expect(http.MethodGet, "/api/findings/"+fid+"/triage", nil, http.StatusOK)
	if len(items(hist)) != 1 || str(obj(items(hist)[0])["state"]) != "resolved" {
		t.Fatalf("triage history = %v", hist)
	}
	e.expect(http.MethodPatch, "/api/findings/"+fid+"/triage", map[string]any{"state": "nope"}, http.StatusBadRequest)
	// Dismissed toggle.
	dismissed := e.expect(http.MethodPatch, "/api/findings/"+fid+"/triage", map[string]any{"state": "dismissed", "note": "duplicate"}, http.StatusOK)
	if str(dismissed["triage_state"]) != "dismissed" {
		t.Fatalf("dismiss = %v", dismissed)
	}
	hidden := e.expect(http.MethodGet, "/api/findings?engagement_id="+eng+"&hide_dismissed=1", nil, http.StatusOK)
	if len(items(hidden)) != 0 {
		t.Fatalf("hide_dismissed returned %v", hidden)
	}
	visible := e.expect(http.MethodGet, "/api/findings?engagement_id="+eng, nil, http.StatusOK)
	if len(items(visible)) != 1 {
		t.Fatalf("default findings list = %v", visible)
	}
	// Copy for Agent Markdown redacts credentials.
	code, md, hdr := e.raw(http.MethodGet, "/api/findings/"+fid+"/agent.md")
	if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "text/markdown") {
		t.Fatalf("agent.md = %d %s", code, hdr.Get("Content-Type"))
	}
	for _, want := range []string{"# Security finding: Reflected XSS search", "Reproduction / PoC", "Task for the coding agent", "CWE-79", "triage"} {
		if !strings.Contains(strings.ToLower(md), strings.ToLower(want)) {
			t.Errorf("agent.md missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "SUPERSECRETTOKEN") {
		t.Fatalf("agent.md leaked a credential:\n%s", md)
	}
	// Carry-forward triage by fingerprint across a second task in the same engagement.
	ctx := context.Background()
	task2 := makeTask(t, e, eng)
	tk1 := uuid.MustParse(task)
	tk2 := uuid.MustParse(task2)
	fp := "carry-" + uuid.NewString()[:8]
	first, err := testServer.Store().CreateFinding(ctx, store.CreateFindingParams{
		TaskID: tk1, Title: "Carry first", Severity: "low", Status: "unverified", VulnerabilityClass: "XSS",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := testServer.Store().SetFindingFingerprint(ctx, first.ID, fp); err != nil {
		t.Fatal(err)
	}
	if _, err := testServer.Store().UpdateFindingTriage(ctx, first.ID, "resolved", "carried forward note", "admin"); err != nil {
		t.Fatal(err)
	}
	second, err := testServer.Store().CreateFinding(ctx, store.CreateFindingParams{
		TaskID: tk2, Title: "Carry second", Severity: "low", Status: "unverified", VulnerabilityClass: "XSS",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := testServer.Store().SetFindingFingerprint(ctx, second.ID, fp); err != nil {
		t.Fatal(err)
	}
	if ok, err := testServer.Store().CarryForwardTriage(ctx, second.ID); err != nil || !ok {
		t.Fatalf("carry forward = %v %v", ok, err)
	}
	carried, _ := testServer.Store().GetFinding(ctx, second.ID)
	if carried.TriageState != "resolved" || carried.TriageNote != "carried forward note" {
		t.Fatalf("carried triage = %+v", carried)
	}
}

func TestPhaseBBudgetCostPartialAndAutoResume(t *testing.T) {
	e := newEnv(t)
	// Profile priced so one fake planner session costs $1.20.
	prof := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "phaseb-cost-" + uuid.NewString()[:8], "format": "native", "base_url": "", "model": "fake/model",
		"input_price_per_m": 1000.0, "output_price_per_m": 1000.0,
	}, http.StatusCreated)
	profID := idOf(prof)
	eng := makeEngagementWithScope(t, e, "phase-b-budget", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)

	// USD budget: one session exceeds it -> partial + recorded cost.
	usage := opencode.Usage{InputTokens: 1000, OutputTokens: 200, Turns: 1}
	runner := &phaseBFakeRunner{usage: usage, budgetCheck: true}
	mgr := newPhaseBManager(t, runner, 100*time.Millisecond, 3)
	task := e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": eng, "goal": "usd budget partial", "llm_profile_id": profID,
		"budget_tokens": 0, "budget_turns": 0, "budget_usd": 1.0, "approval_mode": "auto",
	}, http.StatusCreated)
	taskID := idOf(task)
	if err := mgr.Start(uuid.MustParse(taskID)); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	waitFor(t, 15*time.Second, func() (bool, string) {
		got = e.expect(http.MethodGet, "/api/tasks/"+taskID, nil, http.StatusOK)
		st := str(got["status"])
		return st == "partial" || st == "failed" || st == "completed" || st == "stalled", "task status=" + st
	})
	if str(got["status"]) != "partial" || !strings.Contains(str(got["error"]), "USD budget") {
		t.Fatalf("USD budget task = %v", got)
	}
	if cost, _ := got["cost_usd"].(float64); cost < 1.19 || cost > 1.21 {
		t.Fatalf("task cost_usd = %v want ~1.2", got["cost_usd"])
	}
	usageOut := e.expect(http.MethodGet, "/api/tasks/"+taskID+"/usage", nil, http.StatusOK)
	totals := obj(usageOut["totals"])
	if c, _ := totals["cost_usd"].(float64); c < 1.19 {
		t.Fatalf("usage totals cost = %v", totals)
	}
	budget := obj(usageOut["budget"])
	if budget["usd"] != 1.0 {
		t.Fatalf("usage budget = %v", budget)
	}

	// Time budget: a sleeping planner is interrupted at the deadline -> partial.
	timeRunner := &phaseBFakeRunner{usage: opencode.Usage{InputTokens: 10, OutputTokens: 10, Turns: 1}, sleepPlanner: 2 * time.Second}
	timeMgr := newPhaseBManager(t, timeRunner, 100*time.Millisecond, 3)
	taskTime := e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": eng, "goal": "time budget partial", "llm_profile_id": profID,
		"budget_tokens": 0, "budget_turns": 0, "budget_usd": 0, "budget_seconds": 1, "approval_mode": "auto",
	}, http.StatusCreated)
	taskTimeID := idOf(taskTime)
	if err := timeMgr.Start(uuid.MustParse(taskTimeID)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, func() (bool, string) {
		out := e.expect(http.MethodGet, "/api/tasks/"+taskTimeID, nil, http.StatusOK)
		st := str(out["status"])
		return st == "partial" || st == "failed" || st == "completed" || st == "stalled", "time task status=" + st
	})
	gotTime := e.expect(http.MethodGet, "/api/tasks/"+taskTimeID, nil, http.StatusOK)
	if str(gotTime["status"]) != "partial" || !strings.Contains(str(gotTime["error"]), "time budget") {
		t.Fatalf("time budget task = %v", gotTime)
	}

	// Auto-resume: first planner fails with a transient 429, second run completes.
	resumeRunner := &phaseBFakeRunner{usage: opencode.Usage{InputTokens: 10, OutputTokens: 5, Turns: 1}, stallFirst: true}
	resumeMgr := newPhaseBManager(t, resumeRunner, 150*time.Millisecond, 3)
	taskResume := e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": eng, "goal": "auto resume test", "llm_profile_id": profID,
		"budget_tokens": 0, "budget_turns": 0, "budget_usd": 0, "auto_resume": true, "approval_mode": "auto",
	}, http.StatusCreated)
	taskResumeID := idOf(taskResume)
	if err := resumeMgr.Start(uuid.MustParse(taskResumeID)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 15*time.Second, func() (bool, string) {
		out := e.expect(http.MethodGet, "/api/tasks/"+taskResumeID, nil, http.StatusOK)
		st := str(out["status"])
		return st == "completed" || st == "failed" || st == "cancelled", "resume task status=" + st + " err=" + str(out["error"])
	})
	gotResume := e.expect(http.MethodGet, "/api/tasks/"+taskResumeID, nil, http.StatusOK)
	if str(gotResume["status"]) != "completed" {
		t.Fatalf("auto-resume task = %v", gotResume)
	}
	if num(gotResume["auto_resume_count"]) < 1 || num(gotResume["resume_count"]) < 1 {
		t.Fatalf("resume counters = %v", gotResume)
	}
}

func TestPhaseBScannersDisabledGate(t *testing.T) {
	e := newEnv(t)
	eng := e.expect(http.MethodPost, "/api/engagements", map[string]any{
		"name": "phase-b-scanners-off", "scope_rules": map[string]any{
			"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
		},
		"authorized_by": "Owner", "authorization_reference": "ROE-3", "authorization_confirmed": true,
		"allow_scanners": false,
	}, http.StatusCreated)
	engID := idOf(eng)
	defer e.expect(http.MethodDelete, "/api/engagements/"+engID+"?confirm=true", nil, http.StatusNoContent)
	task := str(e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": engID, "goal": "scanner rule test", "approval_mode": "auto",
	}, http.StatusCreated)["id"])
	sess := e.expect(http.MethodPost, "/api/tasks/"+task+"/sessions", map[string]any{
		"agent_role": "worker", "model_profile": "fake",
	}, http.StatusCreated)
	code, m, raw := e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": idOf(sess), "tool_name": "valari_tool_nuclei",
		"input": map[string]any{"target": "https://app.example.com"},
	})
	if code != http.StatusForbidden || errCode(m) != "scanners_disabled" {
		t.Fatalf("scanners disabled gate = %d %s", code, raw)
	}
	e.expect(http.MethodPatch, "/api/engagements/"+engID, map[string]any{"allow_scanners": true}, http.StatusOK)
	code, m, raw = e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": idOf(sess), "tool_name": "valari_tool_nuclei",
		"input": map[string]any{"target": "https://app.example.com"},
	})
	if code == http.StatusForbidden && errCode(m) == "scanners_disabled" {
		t.Fatalf("scanners still blocked after enabling: %s", raw)
	}
}
