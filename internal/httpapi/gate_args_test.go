package httpapi_test

import (
	"net/http"
	"testing"
)

func TestRegistryToolArgsScopeAndDangerousFlags(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "args-gate", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng) // approval_mode auto (full-auto)
	sess := e.expect(http.MethodPost, "/api/tasks/"+task+"/sessions", map[string]any{
		"agent_role": "worker", "model_profile": "fake",
	}, http.StatusCreated)
	sessID := idOf(sess)

	// Out-of-scope URL hidden in registry args[] must be scope-denied before approval rules.
	code, m, raw := e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": sessID, "tool_name": "valari_tool_ffuf",
		"input": map[string]any{
			"target": "https://app.example.com",
			"args":   []string{"-u", "https://evil.example.net/x", "-silent"},
		},
	})
	if code != http.StatusForbidden || errCode(m) != "scope_denied" {
		t.Fatalf("out-of-scope args gate = %d %s", code, raw)
	}

	// Benign flags/headers/payloads in args must not break auto-approval.
	code, m, raw = e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
		"session_id": sessID, "tool_name": "valari_tool_ffuf",
		"input": map[string]any{
			"target": "https://app.example.com",
			"args":   []string{"-u", "https://app.example.com/FUZZ", "-H", "X-Test: 1", "-d", "a=b", "-w", "/usr/share/seclists/common.txt"},
		},
	})
	if code != http.StatusOK || str(m["decision"]) != "auto_approved" {
		t.Fatalf("benign args gate = %d %s", code, raw)
	}

	// Dangerous opaque-target/proxy/redirect flags must force human approval even in full-auto.
	for _, args := range [][]string{
		{"-l", "/tmp/targets.txt"},
		{"--targets-file", "/tmp/hosts.txt"},
		{"--proxy", "https://app.example.com:443"},
		{"--follow-redirects"},
		{"-x", "https://app.example.com:443"},
	} {
		code, m, raw = e.request(http.MethodPost, "/api/tasks/"+task+"/tool-calls", map[string]any{
			"session_id": sessID, "tool_name": "valari_tool_ffuf",
			"input": map[string]any{"target": "https://app.example.com", "args": args},
		})
		if code != http.StatusAccepted || str(m["decision"]) != "pending" {
			t.Fatalf("dangerous args %v gate = %d %s", args, code, raw)
		}
	}
}
