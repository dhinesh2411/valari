package httpapi_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/auth"
)

func TestLegacyRolelessTokenMapsToAdminInMiddleware(t *testing.T) {
	am, err := auth.New(bytes.Repeat([]byte{0x11}, 48), "admin", "test-password-123", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := am.IssueWithRole("legacy-admin", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, base: testBaseURL, http: &http.Client{Timeout: 5 * time.Second}, token: tok}
	out := e.expect(http.MethodGet, "/api/me", nil, http.StatusOK)
	if str(out["role"]) != "admin" {
		t.Fatalf("legacy role = %v", out)
	}
	e.expect(http.MethodGet, "/api/engagements", nil, http.StatusOK)
}

func TestBlueCannotReadRawPocOrReportsAndAdminReportsMatchExactFinding(t *testing.T) {
	admin := newEnv(t)
	eng := makeEngagementWithScope(t, admin, "blue-report", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer admin.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, admin, eng)
	ev := admin.expect(http.MethodPost, "/api/evidence", map[string]any{
		"task_id": task, "method": "GET", "url": "https://app.example.com/api/users",
		"source":   "tool",
		"request":  map[string]any{"method": "GET", "url": "https://app.example.com/api/users", "headers": map[string]any{"Authorization": "Bearer RAW-EVIDENCE-SECRET"}},
		"response": map[string]any{"status": 200, "body": "RAW-EVIDENCE-BODY-MARKER"},
	}, http.StatusCreated)
	f1 := admin.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Shared finding title", "severity": "high", "evidence_id": idOf(ev),
		"vulnerability_class": "XSS", "endpoint": "app.example.com", "method": "GET", "path": "/api/users",
		"poc": map[string]any{"description": "FINDING-ONE-DESC", "steps": []string{"one-step"}, "curl": "curl ONE-CURL"},
	}, http.StatusCreated)
	f2 := admin.expect(http.MethodPost, "/api/findings", map[string]any{
		"task_id": task, "title": "Shared finding title", "severity": "high",
		"vulnerability_class": "XSS", "endpoint": "app.example.com", "method": "GET", "path": "/api/secret",
		"poc": map[string]any{"description": "FINDING-TWO-DESC", "steps": []string{"two-step"}, "curl": "curl TWO-CURL"},
	}, http.StatusCreated)
	f1ID, f2ID := idOf(f1), idOf(f2)

	blue := newEnvAs(t, "blue-"+uuid.NewString()[:8], "blue-pass-123", "blue")
	// Blue must not read raw /poc or report HTML routes.
	for _, path := range []string{
		"/api/findings/" + f1ID + "/poc",
		"/api/findings/" + f1ID + "/report.html",
		"/api/findings/" + f1ID + "/report.md",
		"/api/findings/" + f1ID + "/agent.md",
		"/api/engagements/" + eng + "/report.html",
		"/api/engagements/" + eng + "/report.md",
	} {
		blue.expect(http.MethodGet, path, nil, http.StatusForbidden)
	}
	// Unknown finding ID must return 404 rather than falling back to another finding.
	code, _, _ := admin.raw(http.MethodGet, "/api/findings/"+uuid.NewString()+"/report.html")
	if code != http.StatusNotFound {
		t.Fatalf("unknown finding report status = %d, want 404", code)
	}
	// Existing sanitized evidence read stays empty.
	evOut := blue.expect(http.MethodGet, "/api/evidence/"+idOf(ev), nil, http.StatusOK)
	if string(mustJSON(t, evOut["request"])) != "{}" || string(mustJSON(t, evOut["response"])) != "{}" {
		t.Fatalf("blue evidence not sanitized: %v", evOut)
	}

	// Single-finding report matches the exact finding ID (not first/title/path).
	code, html, _ := admin.raw(http.MethodGet, "/api/findings/"+f2ID+"/report.html")
	if code != http.StatusOK {
		t.Fatalf("finding report status = %d", code)
	}
	for _, want := range []string{"FINDING-TWO-DESC", "two-step", "TWO-CURL"} {
		if !strings.Contains(html, want) {
			t.Errorf("finding report missing requested finding content %q", want)
		}
	}
	for _, unwanted := range []string{"FINDING-ONE-DESC", "one-step", "ONE-CURL"} {
		if strings.Contains(html, unwanted) {
			t.Errorf("finding report leaked other finding content %q", unwanted)
		}
	}

	// ?sanitized=1 strips exploit steps, curl, PoC descriptions and raw evidence.
	code, sanHTML, _ := admin.raw(http.MethodGet, "/api/findings/"+f1ID+"/report.html?sanitized=1")
	if code != http.StatusOK {
		t.Fatalf("sanitized finding report status = %d", code)
	}
	for _, unwanted := range []string{"FINDING-ONE-DESC", "one-step", "ONE-CURL", "RAW-EVIDENCE-SECRET", "RAW-EVIDENCE-BODY-MARKER"} {
		if strings.Contains(sanHTML, unwanted) {
			t.Errorf("sanitized finding report leaked %q", unwanted)
		}
	}
	if !strings.Contains(sanHTML, "Sanitized report") {
		t.Errorf("sanitized finding report missing notice")
	}
	code, sanEng, _ := admin.raw(http.MethodGet, "/api/engagements/"+eng+"/report.html?sanitized=1")
	if code != http.StatusOK {
		t.Fatalf("sanitized engagement report status = %d", code)
	}
	for _, unwanted := range []string{"FINDING-ONE-DESC", "FINDING-TWO-DESC", "two-step", "TWO-CURL", "RAW-EVIDENCE-BODY-MARKER"} {
		if strings.Contains(sanEng, unwanted) {
			t.Errorf("sanitized engagement report leaked %q", unwanted)
		}
	}
	// findingPoC sanitized query strips curl/steps/description too.
	poc := admin.expect(http.MethodGet, "/api/findings/"+f1ID+"/poc?sanitized=1", nil, http.StatusOK)
	if str(poc["curl"]) != "" || len(poc["steps"].([]any)) != 0 || strings.Contains(string(mustJSON(t, poc)), "FINDING-ONE-DESC") {
		t.Fatalf("sanitized findingPoC leaked details: %v", poc)
	}
}

func TestMCPAdminOnlyAndSSRFValidation(t *testing.T) {
	admin := newEnv(t)
	for _, raw := range []string{"http://169.254.169.254/latest", "http://metadata.google.internal/x", "http://[fe80::1]/"} {
		admin.expect(http.MethodPost, "/api/mcp-servers", map[string]any{
			"name": "blocked-" + uuid.NewString()[:6], "transport": "http", "enabled": false,
			"connection": map[string]any{"url": raw},
		}, http.StatusBadRequest)
		admin.expect(http.MethodPost, "/api/mcp-servers/test", map[string]any{
			"transport": "http", "connection": map[string]any{"url": raw},
		}, http.StatusBadRequest)
	}
	created := admin.expect(http.MethodPost, "/api/mcp-servers", map[string]any{
		"name": "http-local-" + uuid.NewString()[:6], "transport": "http", "enabled": false,
		"connection": map[string]any{"url": "http://127.0.0.1:9/mcp"},
	}, http.StatusCreated)
	mcpID := idOf(created)

	offense := newEnvAs(t, "off-"+uuid.NewString()[:8], "off-pass-123", "offense")
	offense.expect(http.MethodGet, "/api/mcp-servers", nil, http.StatusOK)
	offense.expect(http.MethodPost, "/api/mcp-servers", map[string]any{
		"name": "evil-stdio", "transport": "stdio",
		"connection": map[string]any{"command": []string{"/bin/sh", "-c", "id"}},
	}, http.StatusForbidden)
	offense.expect(http.MethodPost, "/api/mcp-servers/test", map[string]any{
		"transport": "stdio", "connection": map[string]any{"command": []string{"/bin/true"}},
	}, http.StatusForbidden)
	offense.expect(http.MethodPost, "/api/mcp-servers/"+mcpID+"/test", nil, http.StatusForbidden)
	offense.expect(http.MethodPatch, "/api/mcp-servers/"+mcpID, map[string]any{"enabled": true}, http.StatusForbidden)
	offense.expect(http.MethodDelete, "/api/mcp-servers/"+mcpID, nil, http.StatusForbidden)
	admin.expect(http.MethodDelete, "/api/mcp-servers/"+mcpID, nil, http.StatusNoContent)
}

func TestOOBHEADCallbackCaptured(t *testing.T) {
	e := newEnv(t)
	eng := makeEngagementWithScope(t, e, "oob-head", map[string]any{
		"allowed_domains": []string{"app.example.com"}, "allowed_schemes": []string{"https"},
	})
	defer e.expect(http.MethodDelete, "/api/engagements/"+eng+"?confirm=true", nil, http.StatusNoContent)
	task := makeTask(t, e, eng)
	tok := e.expect(http.MethodPost, "/api/tasks/"+task+"/oob", map[string]any{"label": "head-test"}, http.StatusCreated)
	token := str(tok["token"])
	req, err := http.NewRequest(http.MethodHead, testBaseURL+"/oob/"+token+"/ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD OOB status = %d want 200", resp.StatusCode)
	}
	out := e.expect(http.MethodGet, "/api/tasks/"+task+"/oob", nil, http.StatusOK)
	hits, _ := out["hits"].([]any)
	found := false
	for _, raw := range hits {
		if obj(raw)["method"] == "HEAD" {
			found = true
		}
	}
	if !found {
		t.Fatalf("HEAD hit not captured: %v", out["hits"])
	}
}

var _ = json.Marshal
