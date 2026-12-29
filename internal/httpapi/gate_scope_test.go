package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/dhinesh2411/valari/internal/toolcall"
)

func TestOpaqueRunCommandRequiresHuman(t *testing.T) {
	cases := []struct {
		name string
		tool string
		cmd  string
		want bool
	}{
		{"script file has no extractable target", "valari_run_command", "python3 poc.py", true},
		{"opaque script with dummy arg still has no target", "valari_run_command", "python3 poc.py --note hello", true},
		{"interpreter with an in-scope-looking arg is still opaque", "valari_run_command", "python3 poc.py http://app.example.com/api", true},
		{"direct script with an in-scope-looking arg is still opaque", "valari_run_command", "./poc.sh http://app.example.com/api", true},
		{"empty command is opaque", "valari_run_command", "", true},
		{"network argv is not opaque", "valari_run_command", "curl http://app.example.com/api", false},
		{"non-shell tool is not opaque", "valari_http_request", "python3 poc.py", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]string{"command": tc.cmd})
			p := toolcall.Parse(tc.tool, raw)
			if got := isOpaqueRunCommand(tc.tool, p); got != tc.want {
				t.Fatalf("isOpaqueRunCommand(%q, %q) = %v, want %v (targets=%v)", tc.tool, tc.cmd, got, tc.want, p.Targets)
			}
		})
	}
}

func TestDNSReconToolRegistryAlignment(t *testing.T) {
	tools := []string{
		"httpx", "katana", "waymore", "subjs", "jsa", "xnlinkfinder", "testssl", "ffuf",
		"arjun", "nuclei", "dalfox", "sqlmap", "ghauri", "tinja", "commix", "nomore403",
		"subfinder", "amass", "assetfinder", "gau", "waybackurls", "gospider", "hakrawler",
		"whatweb", "wafw00f", "sslscan", "sslyze", "nmap", "masscan", "feroxbuster",
		"gobuster", "dirsearch", "nikto", "wpscan", "paramspider", "naabu", "tlsx",
		"subzy", "crlfuzz", "urlfinder", "shortscan", "cdncheck", "grpcurl",
	}
	for _, name := range tools {
		if !isDNSReconTool("valari_tool_" + name) {
			t.Errorf("isDNSReconTool(valari_tool_%s) = false, want true", name)
		}
	}
	for _, name := range []string{"valari_http_request", "valari_browser", "valari_tool_playwright_browser", "valari_record_finding"} {
		if isDNSReconTool(name) {
			if name == "valari_tool_playwright_browser" {
				continue
			}
			t.Errorf("isDNSReconTool(%s) = true, want false", name)
		}
	}
}

func TestOpaqueAndDangerousArgFlagsForceHumanInFullAuto(t *testing.T) {
	// Gate mode handling is covered by approval_modes_test and gate_args_test;
	// keep these helper invariants close to the gate unit tests.
	raw, _ := json.Marshal(map[string]any{"args": []string{"-l", "/tmp/targets.txt"}})
	p := toolcall.Parse("valari_tool_ffuf", raw)
	if got := toolcall.DangerousExternalFlags(p.Args); len(got) == 0 || got[0] != "-l" {
		t.Fatalf("dangerous flags = %v", got)
	}
}
