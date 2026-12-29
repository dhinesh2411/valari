package opencode

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"
)

// ResolvedProfile is an llm_profiles row plus its decrypted API key.
type ResolvedProfile struct {
	ID      uuid.UUID
	Name    string
	Format  string
	BaseURL string
	Model   string
	APIKey  string
	Extra   map[string]string
}

// AgentSpec is one role's rendered configuration.
type AgentSpec struct {
	Agent            string
	Profile          ResolvedProfile
	Model            string // resolved provider/model (see ModelRef)
	Prompt           string
	Steps            int
	AllowExternal    bool     // allow dynamic MCP/custom tool names (wildcard; still plugin-gated)
	AllowedTools     []string // exact plugin/registry tool names allowed for this session
	DisableHTTPShell bool     // browser-only worker: deny http_request and run_command
	AllowSkills      bool     // allow the opencode skill loader for this session
	ReasoningEffort  string   // optional model reasoning effort option
}

// MCPServerSpec is one custom MCP server rendered into opencode.json.
type MCPServerSpec struct {
	Name        string
	Type        string // local | remote
	Command     []string
	Environment map[string]string
	CWD         string
	URL         string
	Headers     map[string]string
}

// ToolSpec is one registry tool exposed to the worker plugin.
type ToolSpec struct {
	Name            string          `json:"name"`
	Description     string          `json:"description"`
	RiskTier        string          `json:"risk_tier"`
	Invocation      json.RawMessage `json:"invocation"`
	RequiresNetwork bool            `json:"requires_network"`
}

// RenderOptions describes one per-session opencode.json.
type RenderOptions struct {
	Agents []AgentSpec
	MCP    []MCPServerSpec
	Redact bool // replace API keys with "***" (config preview)
}

type providerModelConfig struct {
	Name string `json:"name"`
}

type providerConfig struct {
	NPM     string                         `json:"npm"`
	Name    string                         `json:"name"`
	Options map[string]any                 `json:"options,omitempty"`
	Headers map[string]string              `json:"headers,omitempty"`
	Models  map[string]providerModelConfig `json:"models,omitempty"`
}

type agentConfig struct {
	Description string            `json:"description,omitempty"`
	Mode        string            `json:"mode"`
	Model       string            `json:"model"`
	Prompt      string            `json:"prompt"`
	Steps       int               `json:"steps,omitempty"`
	Permission  map[string]string `json:"permission"`
	Options     map[string]any    `json:"options,omitempty"`
}

type rootConfig struct {
	Schema   string                    `json:"$schema"`
	Provider map[string]providerConfig `json:"provider,omitempty"`
	MCP      map[string]any            `json:"mcp,omitempty"`
	Agent    map[string]agentConfig    `json:"agent"`
}

// ProviderID is deterministic per profile (avoids slug collisions).
func ProviderID(p ResolvedProfile) string {
	slug := slugify(p.Name)
	if slug == "" {
		slug = "profile"
	}
	id := p.ID.String()
	short := strings.ReplaceAll(id, "-", "")
	if len(short) > 8 {
		short = short[:8]
	}
	if short == "" {
		short = "00000000"
	}
	return "hb_" + slug + "_" + short
}

// ModelRef returns the opencode "provider/model" string. Native profiles are
// passed through unchanged: opencode's own configured provider/auth is used.
func ModelRef(p ResolvedProfile) (string, error) {
	switch p.Format {
	case "native":
		if !strings.Contains(p.Model, "/") {
			return "", fmt.Errorf("native profile %q model must be provider/model", p.Name)
		}
		return p.Model, nil
	case "anthropic", "openai", "openai-compatible":
		if p.Model == "" {
			return "", fmt.Errorf("profile %q has no model", p.Name)
		}
		return ProviderID(p) + "/" + p.Model, nil
	default:
		return "", fmt.Errorf("profile %q has unsupported format %q", p.Name, p.Format)
	}
}

// Render builds the opencode.json for a session.
func Render(opts RenderOptions) ([]byte, error) {
	root := rootConfig{
		Schema: "https://opencode.ai/config.json",
		Agent:  map[string]agentConfig{},
	}
	providers := map[string]providerConfig{}

	for _, a := range opts.Agents {
		if a.Agent == "" || a.Model == "" {
			return nil, fmt.Errorf("agent spec missing agent/model")
		}
		if a.Profile.Format != "native" {
			pid := ProviderID(a.Profile)
			pc, ok := providers[pid]
			if !ok {
				pc = providerConfig{
					NPM:     providerNPM(a.Profile.Format),
					Name:    "Valari: " + a.Profile.Name,
					Options: map[string]any{},
					Models:  map[string]providerModelConfig{},
				}
				if a.Profile.BaseURL != "" {
					pc.Options["baseURL"] = a.Profile.BaseURL
				}
				if a.Profile.APIKey != "" {
					if opts.Redact {
						pc.Options["apiKey"] = "***"
					} else {
						pc.Options["apiKey"] = a.Profile.APIKey
					}
				}
				if len(a.Profile.Extra) > 0 {
					pc.Headers = map[string]string{}
					for k, v := range a.Profile.Extra {
						pc.Headers[k] = v
					}
				}
				providers[pid] = pc
			}
			pc.Models[a.Profile.Model] = providerModelConfig{Name: a.Profile.Model}
		}
		ac := agentConfig{
			Description: "Valari " + a.Agent + " agent",
			Mode:        "all",
			Model:       a.Model,
			Prompt:      a.Prompt,
			Steps:       a.Steps,
			Permission:  agentPermissionsForSpec(a),
		}
		if a.ReasoningEffort != "" {
			ac.Options = map[string]any{"reasoningEffort": a.ReasoningEffort}
		}
		root.Agent[a.Agent] = ac
	}
	if len(providers) > 0 {
		root.Provider = providers
	}
	if len(opts.MCP) > 0 {
		root.MCP = map[string]any{}
		for _, m := range opts.MCP {
			if m.Name == "" {
				continue
			}
			if m.Type == "remote" {
				cfg := map[string]any{"type": "remote", "url": m.URL, "enabled": true}
				if len(m.Headers) > 0 {
					cfg["headers"] = m.Headers
				}
				root.MCP[m.Name] = cfg
				continue
			}
			cfg := map[string]any{"type": "local", "command": m.Command, "enabled": true}
			if len(m.Environment) > 0 {
				cfg["environment"] = m.Environment
			}
			if m.CWD != "" {
				cfg["cwd"] = m.CWD
			}
			root.MCP[m.Name] = cfg
		}
	}
	return json.MarshalIndent(root, "", "  ")
}

func providerNPM(format string) string {
	switch format {
	case "anthropic":
		return "@ai-sdk/anthropic"
	case "openai":
		return "@ai-sdk/openai"
	default:
		return "@ai-sdk/openai-compatible"
	}
}

// agentPermissions default-deny every tool and then allow only the plugin tools
// that role needs. Kept as a compatibility wrapper for callers/tests that use
// the original signature; Render uses agentPermissionsForSpec so exact tool
// names and browser-only sessions are enforced.
func agentPermissions(role string, allowExternal, allowSkills bool) map[string]string {
	return agentPermissionsForSpec(AgentSpec{Agent: role, AllowExternal: allowExternal, AllowSkills: allowSkills})
}

// agentPermissionsForSpec builds the opencode permission map.
//
// Built-in tools stay explicitly denied. Dynamic MCP tools are not known at
// config-render time, so AllowExternal (only set when MCP servers are
// configured) permits the wildcard while keeping the built-in denies below.
// Known registry/plugin tools are allowed by exact name instead of via "*".
// `execute` is Code Mode's JS runtime (it has its own fetch), so it is covered
// by the wildcard deny. Go sorts map keys, so "*" precedes explicit entries
// and opencode's last-match-wins permission lookup keeps the specific rules.
func agentPermissionsForSpec(a AgentSpec) map[string]string {
	role := a.Agent
	perms := map[string]string{
		"*":                  "deny",
		"bash":               "deny",
		"webfetch":           "deny",
		"websearch":          "deny",
		"edit":               "deny",
		"read":               "deny",
		"glob":               "deny",
		"grep":               "deny",
		"list":               "deny",
		"task":               "deny",
		"external_directory": "deny",
		"todowrite":          "deny",
		"question":           "deny",
		"skill":              "deny",
		"lsp":                "deny",
		"execute":            "deny",
	}
	if a.AllowExternal {
		// Dynamic MCP/custom tool names cannot be enumerated at render time;
		// the plugin's execute.before hook still gates every one of them and
		// built-ins remain explicitly denied below. Because the wildcard also
		// matches the globally-registered plugin tools, non-worker roles get
		// explicit denies for every worker-only tool below.
		perms["*"] = "allow"
		if role != "worker" {
			for _, name := range []string{
				"valari_http_request", "valari_run_command", "valari_record_finding",
				"valari_submit_worker_report", "valari_share_note", "valari_list_findings",
				"valari_h1_search", "valari_redteam_arsenal", "valari_redteam_playbook",
				"valari_oob", "valari_verify_finding", "valari_endpoint_import",
				"valari_login", "valari_as", "valari_browser",
			} {
				perms[name] = "deny"
			}
		}
	}
	for _, name := range a.AllowedTools {
		name = strings.TrimSpace(name)
		if name == "" || !strings.HasPrefix(name, "valari_") {
			continue
		}
		perms[name] = "allow"
	}
	if a.AllowSkills {
		perms["skill"] = "allow"
	}
	switch role {
	case "planner":
		perms["valari_submit_intents"] = "allow"
	case "worker":
		perms["valari_http_request"] = "allow"
		perms["valari_run_command"] = "allow"
		perms["valari_record_finding"] = "allow"
		perms["valari_list_findings"] = "allow"
		perms["valari_share_note"] = "allow"
		perms["valari_h1_search"] = "allow"
		perms["valari_redteam_arsenal"] = "allow"
		perms["valari_redteam_playbook"] = "allow"
		perms["valari_oob"] = "allow"
		perms["valari_verify_finding"] = "allow"
		perms["valari_endpoint_import"] = "allow"
		perms["valari_login"] = "allow"
		perms["valari_as"] = "allow"
		perms["valari_submit_worker_report"] = "allow"
	}
	if a.DisableHTTPShell {
		// Browser-only sessions do not expose the HTTP or shell plugin tools.
		perms["valari_http_request"] = "deny"
		perms["valari_run_command"] = "deny"
	}
	return perms
}

// AgentNames returns the roles in stable order.
func AgentNames() []string { return []string{"planner", "worker", "reporter"} }

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastUnderscore := false
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// SortedProviderIDs is a test/debug helper.
func SortedProviderIDs(m map[string]providerConfig) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
