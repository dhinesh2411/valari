package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/cryptoutil"
	"github.com/dhinesh2411/valari/internal/opencode"
	"github.com/dhinesh2411/valari/internal/orchestrator"
)

// tokenFlowRunner makes one planner round with a worker, then an empty
// planner round, recording the API token supplied to every session.
type tokenFlowRunner struct {
	mu          sync.Mutex
	tokens      []string
	plannerRuns int
}

func (r *tokenFlowRunner) Run(ctx context.Context, spec opencode.SessionSpec, sink opencode.Sink) (opencode.Result, error) {
	token := ""
	for _, e := range spec.Env {
		if strings.HasPrefix(e, "VALARI_API_TOKEN=") {
			token = strings.TrimPrefix(e, "VALARI_API_TOKEN=")
		}
	}
	r.mu.Lock()
	r.tokens = append(r.tokens, token)
	r.mu.Unlock()
	usage := opencode.Usage{InputTokens: 10, OutputTokens: 5, Turns: 1}
	sink.OnSessionID("tok-" + spec.SessionID.String())
	sink.OnUsage(usage)
	outDir := filepath.Join(spec.Workspace, "output")
	_ = os.MkdirAll(outDir, 0o700)
	switch spec.Agent {
	case "planner":
		r.mu.Lock()
		r.plannerRuns++
		call := r.plannerRuns
		r.mu.Unlock()
		doc := map[string]any{"intents": []any{}}
		if call == 1 {
			doc = map[string]any{"intents": []any{map[string]any{
				"goal": "probe http://app.example.com/login", "rationale": "token test", "asset_ids": []string{},
			}}}
		}
		b, _ := json.Marshal(doc)
		_ = os.WriteFile(filepath.Join(outDir, "intents.json"), b, 0o600)
	case "worker":
		_ = os.WriteFile(filepath.Join(outDir, "worker_report.json"), []byte(`{"facts":[],"hints":[],"new_assets":[]}`), 0o600)
	}
	return opencode.Result{OpenCodeSessionID: "tok-" + spec.SessionID.String(), Usage: usage, Text: "ok"}, nil
}

func TestRunSessionMintsFreshServiceTokenPerSession(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "dynamic-token", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	prof := e.expect(http.MethodPost, "/api/llm-profiles", map[string]any{
		"name": "tok-prof-" + uuid.NewString()[:8], "format": "native", "base_url": "", "model": "fake/model",
	}, http.StatusCreated)
	task := e.expect(http.MethodPost, "/api/tasks", map[string]any{
		"engagement_id": eng, "goal": "dynamic token per session", "llm_profile_id": idOf(prof),
		"approval_mode": "auto", "max_workers": 1,
	}, http.StatusCreated)
	taskID := idOf(task)

	cipher, err := cryptoutil.New(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := testServer.ServiceToken()
	if err != nil {
		t.Fatal(err)
	}
	runner := &tokenFlowRunner{}
	mgr := orchestrator.New(testServer.Store(), orchestrator.Config{
		WorkDir: t.TempDir(), APIURL: testBaseURL, SessionTimeout: 10 * time.Second,
		PlannerTimeout: 10 * time.Second, MaxPlannerRounds: 4, MaxIntentsPerRound: 1,
		FindingThreshold: "high", ApprovalTimeout: time.Minute,
	}, cipher, runner, token, testServer.PublishEvent, slog.New(slog.NewTextHandler(io.Discard, nil)))
	mgr.SetAPIURL(testBaseURL)
	var mu sync.Mutex
	minted := 0
	mgr.SetTokenFunc(func() (string, error) {
		mu.Lock()
		minted++
		n := minted
		mu.Unlock()
		return fmt.Sprintf("fresh-token-%d", n), nil
	})
	if err := mgr.Start(uuid.MustParse(taskID)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, func() (bool, string) {
		got := e.expect(http.MethodGet, "/api/tasks/"+taskID, nil, http.StatusOK)
		st := str(got["status"])
		return st == "completed" || st == "failed" || st == "stalled" || st == "cancelled", "task status=" + st
	})
	got := e.expect(http.MethodGet, "/api/tasks/"+taskID, nil, http.StatusOK)
	if str(got["status"]) != "completed" {
		t.Fatalf("task status = %v error=%v", got["status"], got["error"])
	}
	runner.mu.Lock()
	tokens := append([]string{}, runner.tokens...)
	runner.mu.Unlock()
	if len(tokens) < 2 {
		t.Fatalf("expected multiple sessions, got tokens=%v", tokens)
	}
	seen := map[string]bool{}
	for i, tok := range tokens {
		want := fmt.Sprintf("fresh-token-%d", i+1)
		if tok != want {
			t.Fatalf("session %d token = %q want %q (all=%v)", i+1, tok, want, tokens)
		}
		if seen[tok] {
			t.Fatalf("duplicate token reused: %v", tokens)
		}
		seen[tok] = true
	}
	mu.Lock()
	callCount := minted
	mu.Unlock()
	if callCount != len(tokens) {
		t.Fatalf("token callback calls=%d sessions=%d", callCount, len(tokens))
	}
}
