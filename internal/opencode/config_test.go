package opencode

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestModelRef(t *testing.T) {
	native := ResolvedProfile{Name: "gem", Format: "native", Model: "google/gemini-2.5-flash-lite"}
	ref, err := ModelRef(native)
	if err != nil || ref != "google/gemini-2.5-flash-lite" {
		t.Fatalf("native ref = %q %v", ref, err)
	}
	bad := ResolvedProfile{Name: "gem", Format: "native", Model: "no-provider"}
	if _, err := ModelRef(bad); err == nil {
		t.Fatal("native model without provider accepted")
	}
	custom := ResolvedProfile{ID: uuid.MustParse("11111111-2222-3333-4444-555555555555"), Name: "Deep Seek", Format: "openai-compatible", Model: "deepseek-v4.1-flash"}
	ref, err = ModelRef(custom)
	if err != nil || !strings.HasPrefix(ref, "hb_deep_seek_11111111/") {
		t.Fatalf("custom ref = %q %v", ref, err)
	}
}

func TestRenderPermissionsAndRedaction(t *testing.T) {
	planner := ResolvedProfile{ID: uuid.New(), Name: "planner", Format: "native", Model: "google/gemini"}
	worker := ResolvedProfile{
		ID: uuid.New(), Name: "worker", Format: "openai-compatible",
		BaseURL: "http://127.0.0.1:11434/v1", Model: "local", APIKey: "sk-secret-value",
		Extra: map[string]string{"X-Team": "red"},
	}
	raw, err := Render(RenderOptions{Agents: []AgentSpec{
		{Agent: "planner", Profile: planner, Model: "google/gemini", Prompt: "p", Steps: 5},
		{Agent: "worker", Profile: worker, Model: mustRef(t, worker), Prompt: "w", Steps: 10},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "sk-secret-value") {
		t.Fatal("unredacted render should carry the provider key")
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	agents := cfg["agent"].(map[string]any)
	plannerPerm := agents["planner"].(map[string]any)["permission"].(map[string]any)
	workerPerm := agents["worker"].(map[string]any)["permission"].(map[string]any)
	if plannerPerm["*"] != "deny" || plannerPerm["valari_submit_intents"] != "allow" {
		t.Fatalf("planner permissions = %v", plannerPerm)
	}
	if plannerPerm["valari_http_request"] != nil {
		t.Fatalf("planner can use http_request: %v", plannerPerm)
	}
	if workerPerm["valari_http_request"] != "allow" || workerPerm["valari_record_finding"] != "allow" || workerPerm["valari_list_findings"] != "allow" || workerPerm["valari_share_note"] != "allow" || workerPerm["valari_oob"] != "allow" || workerPerm["valari_h1_search"] != "allow" || workerPerm["valari_submit_intents"] != nil {
		t.Fatalf("worker permissions = %v", workerPerm)
	}
	providers := cfg["provider"].(map[string]any)
	var found bool
	for _, p := range providers {
		pm := p.(map[string]any)
		if pm["npm"] == "@ai-sdk/openai-compatible" {
			found = true
			if pm["options"].(map[string]any)["apiKey"] != "sk-secret-value" {
				t.Fatalf("provider = %v", pm)
			}
			if pm["headers"].(map[string]any)["X-Team"] != "red" {
				t.Fatalf("headers = %v", pm["headers"])
			}
		}
	}
	if !found {
		t.Fatal("openai-compatible provider missing")
	}

	redacted, err := Render(RenderOptions{Agents: []AgentSpec{
		{Agent: "worker", Profile: worker, Model: mustRef(t, worker), Prompt: "w", Steps: 10},
	}, Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redacted), "sk-secret-value") || !strings.Contains(string(redacted), `"apiKey": "***"`) {
		t.Fatalf("redaction failed: %s", redacted)
	}
}

func mustRef(t *testing.T, p ResolvedProfile) string {
	t.Helper()
	ref, err := ModelRef(p)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestBuildEnvDoesNotLeakValariSecrets(t *testing.T) {
	ws := &Workspace{Root: "/tmp/ws", ConfigDir: "/tmp/ws/config", OutputDir: "/tmp/ws/output", TmpDir: "/tmp/ws/tmp"}
	env := BuildEnv(EnvOptions{
		Workspace: ws, Home: "/home/tester", APIURL: "http://127.0.0.1:8080", APIToken: "jwt",
		TaskID:           uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		SessionID:        uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		IntentNodeID:     func() *uuid.UUID { u := uuid.MustParse("33333333-3333-3333-3333-333333333333"); return &u }(),
		FindingThreshold: "high", ProviderEnv: map[string]string{"GEMINI_API_KEY": "provider-key"},
	})
	joined := strings.Join(env, "\n")
	for _, want := range []string{"XDG_CONFIG_HOME=/tmp/ws/config", "HOME=/home/tester", "VALARI_API_TOKEN=jwt", "VALARI_INTENT_NODE_ID=33333333", "GEMINI_API_KEY=provider-key"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("env missing %q:\n%s", want, joined)
		}
	}
	for _, leak := range []string{"VALARI_JWT_SECRET", "VALARI_DATABASE_URL", "VALARI_ENCRYPTION_KEY", "VALARI_AUTH_PASSWORD"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("env leaked %q", leak)
		}
	}
}

func TestPluginSourceSyntax(t *testing.T) {
	src := PluginSource()
	for _, want := range []string{"codemode: false", "valari_http_request", "valari_record_finding", "valari_submit_intents"} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("plugin missing %q", want)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	path := filepath.Join(t.TempDir(), "valari.mjs")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, "--check", path).CombinedOutput()
	if err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}

func TestRenderExactAllowedToolsAndBrowserOnlyPermissions(t *testing.T) {
	prof := ResolvedProfile{ID: uuid.New(), Name: "native", Format: "native", Model: "provider/model"}
	raw, err := Render(RenderOptions{Agents: []AgentSpec{{
		Agent: "worker", Profile: prof, Model: "provider/model", Prompt: "w", Steps: 10,
		AllowedTools: []string{"valari_tool_httpx", "valari_browser"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	perms := cfg["agent"].(map[string]any)["worker"].(map[string]any)["permission"].(map[string]any)
	if perms["*"] != "deny" {
		t.Fatalf("exact-tool session must keep wildcard deny: %v", perms)
	}
	for _, name := range []string{"valari_tool_httpx", "valari_browser", "valari_http_request", "valari_record_finding"} {
		if perms[name] != "allow" {
			t.Fatalf("permission for %s = %v, want allow (all=%v)", name, perms[name], perms)
		}
	}
	for _, builtin := range []string{"bash", "webfetch", "websearch", "edit", "read", "execute"} {
		if perms[builtin] != "deny" {
			t.Fatalf("builtin %s permission = %v, want deny", builtin, perms[builtin])
		}
	}
	if perms["valari_verify_finding"] != "allow" || perms["valari_redteam_arsenal"] != "allow" || perms["valari_login"] != "allow" {
		t.Fatalf("worker plugin tools missing exact allow: %v", perms)
	}

	// Browser-only session: http/shell denied at config layer too.
	raw, err = Render(RenderOptions{Agents: []AgentSpec{{
		Agent: "worker", Profile: prof, Model: "provider/model", Prompt: "w", Steps: 10,
		AllowedTools: []string{"valari_browser"}, DisableHTTPShell: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg = nil
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	perms = cfg["agent"].(map[string]any)["worker"].(map[string]any)["permission"].(map[string]any)
	for _, want := range []string{"valari_http_request", "valari_run_command"} {
		if perms[want] != "deny" {
			t.Fatalf("browser-only %s permission = %v, want deny (all=%v)", want, perms[want], perms)
		}
	}
	if perms["*"] != "deny" || perms["execute"] != "deny" || perms["bash"] != "deny" || perms["valari_browser"] != "allow" {
		t.Fatalf("browser-only permissions = %v", perms)
	}
}

func TestAgentPermissionsDisableHTTPShellAndDynamicMCP(t *testing.T) {
	// Browser-only worker: HTTP/shell tools are explicitly denied at the
	// opencode permission layer even though worker sessions normally allow them.
	perms := agentPermissionsForSpec(AgentSpec{
		Agent: "worker", AllowedTools: []string{"valari_tool_httpx", "valari_browser"}, DisableHTTPShell: true,
	})
	for _, want := range []string{"valari_http_request", "valari_run_command"} {
		if perms[want] != "deny" {
			t.Errorf("browser-only %s = %v, want deny", want, perms[want])
		}
	}
	for _, want := range []string{"valari_tool_httpx", "valari_browser", "valari_record_finding", "valari_share_note"} {
		if perms[want] != "allow" {
			t.Errorf("browser-only %s = %v, want allow", want, perms[want])
		}
	}
	for _, builtin := range []string{"bash", "webfetch", "websearch", "edit", "read", "task", "execute", "skill"} {
		if perms[builtin] != "deny" {
			t.Errorf("browser-only builtin %s = %v, want deny", builtin, perms[builtin])
		}
	}
	if perms["*"] != "deny" {
		t.Errorf("browser-only without MCP wildcard = %v, want deny", perms["*"])
	}

	// Dynamic MCP requires the wildcard fallback; DisableHTTPShell must still
	// win over the worker defaults and non-worker roles must deny worker tools.
	ext := agentPermissionsForSpec(AgentSpec{
		Agent: "worker", AllowExternal: true, DisableHTTPShell: true, AllowedTools: []string{"valari_browser"},
	})
	if ext["*"] != "allow" || ext["valari_http_request"] != "deny" || ext["valari_run_command"] != "deny" ||
		ext["valari_browser"] != "allow" || ext["execute"] != "deny" || ext["bash"] != "deny" {
		t.Fatalf("browser-only+external permissions = %v", ext)
	}
	plannerExt := agentPermissionsForSpec(AgentSpec{Agent: "planner", AllowExternal: true})
	if plannerExt["*"] != "allow" || plannerExt["valari_submit_intents"] != "allow" {
		t.Fatalf("planner external permissions = %v", plannerExt)
	}
	for _, name := range []string{
		"valari_http_request", "valari_run_command", "valari_record_finding",
		"valari_submit_worker_report", "valari_share_note", "valari_browser", "valari_verify_finding",
	} {
		if plannerExt[name] != "deny" {
			t.Errorf("planner external permission for %s = %v, want deny", name, plannerExt[name])
		}
	}
	if plannerExt["bash"] != "deny" || plannerExt["execute"] != "deny" {
		t.Fatalf("planner external builtins not denied: %v", plannerExt)
	}

	withSkills := agentPermissionsForSpec(AgentSpec{Agent: "worker", AllowSkills: true})
	if withSkills["skill"] != "allow" || withSkills["execute"] != "deny" {
		t.Fatalf("AllowSkills permissions = %v", withSkills)
	}
}
