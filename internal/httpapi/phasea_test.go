package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/cryptoutil"
	"github.com/dhinesh2411/valari/internal/opencode"
	"github.com/dhinesh2411/valari/internal/orchestrator"
	"github.com/dhinesh2411/valari/internal/sandbox"
)

// phaseAFakeRunner is a deterministic tool-less opencode runner for Phase A
// orchestration tests. It inspects the user prompt and returns scripted JSON.
type phaseAFakeRunner struct{}

func (phaseAFakeRunner) Run(ctx context.Context, spec opencode.SessionSpec, sink opencode.Sink) (opencode.Result, error) {
	sink.OnSessionID("phasea-" + spec.SessionID.String())
	usage := opencode.Usage{InputTokens: 1000, OutputTokens: 200, Turns: 1}
	sink.OnUsage(usage)
	prompt := spec.Prompt
	text := `{"findings":[]}`
	switch {
	case strings.Contains(prompt, "ROLE: advocate"):
		text = `{"verdict":"validated","reason":"the evidence supports the claim","severity":"high","cwe":"CWE-95","evidence":"eval(req.query.code)","remediation":"avoid eval; use a safe parser"}`
	case strings.Contains(prompt, "ROLE: skeptic"):
		text = `{"verdict":"validated","reason":"no guard prevents the sink in the excerpt","severity":"high","cwe":"CWE-95","evidence":"eval(req.query.code)","remediation":"avoid eval; use a safe parser"}`
	case strings.Contains(prompt, "ROLE: judge"):
		text = `{"verdict":"validated","reason":"all three reviews agree the input reaches eval unsanitized","severity":"high","cwe":"CWE-95","evidence":"eval(req.query.code)","remediation":"avoid eval; use a safe parser"}`
	case strings.Contains(prompt, "Merge duplicates of the same root cause"):
		text = `{"groups":[]}`
	case strings.Contains(prompt, "Review this source packet"):
		text = `{"findings":[{"title":"Eval injection in handler","severity":"high","cwe":"CWE-95","vulnerability_class":"command_injection","file":"src/app.ts","line":2,"end_line":2,"summary":"request query value reaches eval without validation","evidence":"export function h(req) { return eval(req.query.code); }","data_flow":"req.query.code -> eval","impact":"arbitrary JavaScript execution in the process","remediation":"Remove eval and use a safe parser or allowlist."}]}`
	case strings.Contains(prompt, "FINDING CONTEXT"):
		text = `{"possible":true,"language":"bash","prerequisites":"none","script":"#!/bin/bash\nif [ \"$1\" = \"control\" ]; then echo CONTROL; exit 1; fi\necho VALARI-POC-CONFIRMED\n","expected":"prints marker","reason":""}`
	}
	return opencode.Result{OpenCodeSessionID: "phasea-" + spec.SessionID.String(), Text: text, Usage: usage}, nil
}

func newPhaseAManager(t *testing.T) *orchestrator.Manager {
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
	mgr := orchestrator.New(testServer.Store(), orchestrator.Config{
		WorkDir: t.TempDir(), APIURL: testBaseURL, SessionTimeout: 10 * time.Second,
		PlannerTimeout: 10 * time.Second, FindingThreshold: "high", ApprovalTimeout: time.Minute,
		Sandbox: &sandbox.LocalManager{Root: t.TempDir()},
	}, cipher, phaseAFakeRunner{}, token, testServer.PublishEvent, logger)
	mgr.SetAPIURL(testBaseURL)
	return mgr
}

func waitFor(t *testing.T, timeout time.Duration, fn func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok, msg := fn(); ok {
			return
		} else if msg != "" {
			// keep polling; msg is only reported on timeout
			_ = msg
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ok, msg := fn(); !ok {
		t.Fatalf("timed out waiting: %s", msg)
	}
}

func TestPhaseASourceScanCouncilReviewAndPoC(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "phase-a-source", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	profile := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "phasea-fake-" + uuid.NewString()[:8], "format": "native", "base_url": "", "model": "fake/model",
	}, http.StatusCreated)

	root := t.TempDir()
	t.Setenv("VALARI_SOURCE_SCAN_ROOTS", root)
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "app.ts"),
		[]byte("import { x } from './lib';\nexport function h(req) { return eval(req.query.code); }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	scan := e.expect(http.MethodPost, "/api/source-scans", map[string]any{
		"engagement_id": eng, "name": "phase-a-source-scan", "root_path": root,
		"llm_profile_id": idOf(profile), "options": map[string]any{"max_batches": 2, "skip_poc": true},
	}, http.StatusCreated)
	scanID := idOf(scan)
	if str(scan["status"]) != "queued" {
		t.Fatalf("new scan status = %v", scan)
	}

	mgr := newPhaseAManager(t)
	testServer.SetPhaseARunner(mgr)
	defer testServer.SetPhaseARunner(nil)

	e.expect(http.MethodPost, "/api/source-scans/"+scanID+"/start", nil, http.StatusAccepted)
	var done map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/source-scans/"+scanID, nil, http.StatusOK)
		done = got
		st := str(got["status"])
		return st == "completed" || st == "partial" || st == "failed", "status=" + st + " error=" + str(got["error"])
	})
	if str(done["status"]) == "failed" {
		t.Fatalf("source scan failed: %v", done)
	}
	summary := obj(done["summary"])
	if num(summary["validated"]) < 1 || num(summary["findings_created"]) < 1 {
		t.Fatalf("source scan summary = %v", summary)
	}
	cands := e.expect(http.MethodGet, "/api/source-scans/"+scanID+"/candidates", nil, http.StatusOK)
	if len(items(cands)) < 1 {
		t.Fatalf("no candidates: %v", cands)
	}
	cand := obj(items(cands)[0])
	if str(cand["state"]) != "validated" || str(cand["finding_id"]) == "" {
		t.Fatalf("candidate = %v", cand)
	}
	fid := str(cand["finding_id"])
	taskID := str(done["task_id"])
	findings := e.expect(http.MethodGet, "/api/findings?task_id="+taskID, nil, http.StatusOK)
	if len(items(findings)) < 1 {
		t.Fatalf("source finding missing: %v", findings)
	}

	// Validation council for the generated finding.
	council := e.expect(http.MethodPost, "/api/findings/"+fid+"/councils", nil, http.StatusAccepted)
	councilID := idOf(council)
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/councils/"+councilID, nil, http.StatusOK)
		st := str(got["status"])
		return st == "completed" || st == "failed", "council status=" + st
	})
	council = e.expect(http.MethodGet, "/api/councils/"+councilID, nil, http.StatusOK)
	if str(council["status"]) != "completed" || str(council["verdict"]) != "validated" {
		t.Fatalf("council = %v", council)
	}
	listCouncils := e.expect(http.MethodGet, "/api/findings/"+fid+"/councils", nil, http.StatusOK)
	if len(items(listCouncils)) < 1 {
		t.Fatalf("councils list = %v", listCouncils)
	}

	// Consolidation review for the task.
	review := e.expect(http.MethodPost, "/api/tasks/"+taskID+"/reviews", nil, http.StatusAccepted)
	reviewID := idOf(review)
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/reviews/"+reviewID, nil, http.StatusOK)
		st := str(got["status"])
		return st == "completed" || st == "failed", "review status=" + st
	})
	review = e.expect(http.MethodGet, "/api/reviews/"+reviewID, nil, http.StatusOK)
	if str(review["status"]) != "completed" {
		t.Fatalf("review = %v", review)
	}
	reviews := e.expect(http.MethodGet, "/api/tasks/"+taskID+"/reviews", nil, http.StatusOK)
	if len(items(reviews)) < 1 {
		t.Fatalf("reviews list = %v", reviews)
	}

	// PoC script proof: attack prints the marker, control does not.
	script := "#!/bin/bash\nif [ \"$1\" = \"control\" ]; then echo CONTROL-ONLY; exit 1; fi\necho VALARI-POC-CONFIRMED\n"
	run := e.expect(http.MethodPost, "/api/findings/"+fid+"/poc-runs", map[string]any{"script": script, "language": "bash"}, http.StatusAccepted)
	runID := idOf(run)
	var finalRun map[string]any
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/poc-runs/"+runID, nil, http.StatusOK)
		finalRun = got
		st := str(got["status"])
		return st == "proven" || st == "unproven" || st == "failed", "poc status=" + st + " reason=" + str(got["reason"])
	})
	if str(finalRun["status"]) != "proven" || !strings.Contains(str(finalRun["output"]), "VALARI-POC-CONFIRMED") ||
		!strings.Contains(str(finalRun["control_output"]), "CONTROL-ONLY") {
		t.Fatalf("poc run = %v", finalRun)
	}
	runs := e.expect(http.MethodGet, "/api/findings/"+fid+"/poc-runs", nil, http.StatusOK)
	if len(items(runs)) < 1 {
		t.Fatalf("poc runs list = %v", runs)
	}

	// A broken control (same effect) must be marked unproven.
	badScript := "#!/bin/bash\necho VALARI-POC-CONFIRMED\n"
	run2 := e.expect(http.MethodPost, "/api/findings/"+fid+"/poc-runs", map[string]any{"script": badScript}, http.StatusAccepted)
	run2ID := idOf(run2)
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/poc-runs/"+run2ID, nil, http.StatusOK)
		st := str(got["status"])
		return st == "proven" || st == "unproven" || st == "failed", "poc2 status=" + st
	})
	run2Out := e.expect(http.MethodGet, "/api/poc-runs/"+run2ID, nil, http.StatusOK)
	if str(run2Out["status"]) != "unproven" {
		t.Fatalf("bad-control poc run = %v", run2Out)
	}
}

func TestPhaseADestructiveGuardrailBlocksBeforeApproval(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "phase-a-guardrail", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng) // approval_mode auto (full-auto)
	sess := e.expect(http.MethodPost, "/api/tasks/"+task+"/sessions", map[string]any{
		"agent_role": "worker", "model_profile": "fake",
	}, http.StatusCreated)
	code, m, raw := e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": idOf(sess), "tool_name": "valari_run_command",
		"input": map[string]any{"command": "psql -c 'DROP TABLE users'"},
	})
	if code != http.StatusForbidden || errCode(m) != "destructive_command_blocked" {
		t.Fatalf("destructive command gate = %d %s", code, raw)
	}
	if !strings.Contains(raw, "sql_damage") {
		t.Fatalf("expected guardrail rule in response: %s", raw)
	}

	// With allow_destructive explicitly enabled, the same command passes the
	// guardrail (the normal scope/approval path still applies).
	e.expect(http.MethodPatch, "/api/engagements/"+eng, map[string]any{"allow_destructive": true}, http.StatusOK)
	code, m, raw = e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": idOf(sess), "tool_name": "valari_run_command",
		"input": map[string]any{"command": "psql -c 'DROP TABLE users'"},
	})
	if code == http.StatusForbidden && errCode(m) == "destructive_command_blocked" {
		t.Fatalf("allow_destructive engagement still blocked: %s", raw)
	}
}

var _ = json.Marshal
