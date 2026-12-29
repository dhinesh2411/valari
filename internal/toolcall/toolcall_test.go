package toolcall

import (
	"encoding/json"
	"strings"
	"testing"
)

func targetStrings(p Parsed) []string {
	out := make([]string, 0, len(p.Targets))
	for _, x := range p.Targets {
		out = append(out, x.String())
	}
	return out
}

func TestHTTPTool(t *testing.T) {
	in := json.RawMessage(`{"method":"post","url":"https://app.example.com/api/users","headers":{"X":"y"},"body":"{\"next\":\"http://evil.net\"}"}`)
	p := Parse("http_request", in)
	if p.Canonical != "POST https://app.example.com/api/users" {
		t.Fatalf("canonical = %q", p.Canonical)
	}
	got := targetStrings(p)
	if len(got) != 1 || got[0] != "https://app.example.com:443/api/users" {
		t.Fatalf("targets = %v", got)
	}
}

func TestHTTPToolDefaultMethod(t *testing.T) {
	p := Parse("http_fetch", json.RawMessage(`{"url":"https://app.example.com/x"}`))
	if p.Canonical != "GET https://app.example.com/x" {
		t.Fatalf("canonical = %q", p.Canonical)
	}
}

func TestHostKeys(t *testing.T) {
	p := Parse("custom_tool", json.RawMessage(`{"host":"10.20.0.5","target":"api.example.com"}`))
	got := targetStrings(p)
	if len(got) != 2 {
		t.Fatalf("targets = %v", got)
	}
}

func TestShellCurl(t *testing.T) {
	p := Parse("bash", json.RawMessage(`{"command":"curl -sS -H 'X-A: 1' https://app.example.com/api?x=1 -o /tmp/out.json"}`))
	got := targetStrings(p)
	if len(got) != 1 || got[0] != "https://app.example.com:443/api" {
		t.Fatalf("targets = %v", got)
	}
	if p.Canonical == "" || p.Command == "" {
		t.Fatal("missing canonical/command")
	}
}

func TestShellBareDomainsAndFalsePositives(t *testing.T) {
	p := Parse("shell", json.RawMessage(`{"command":"nmap -sV -oN scan.txt app.example.com 10.20.0.0/24"}`))
	got := targetStrings(p)
	if len(got) != 2 {
		t.Fatalf("targets = %v", got)
	}
	want := map[string]bool{"app.example.com": true, "10.20.0.0/24": true}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("unexpected target %q (all=%v)", g, got)
		}
	}
}

func TestShellDoesNotTreatFilesAsTargets(t *testing.T) {
	for _, cmd := range []string{
		"python3 exploit.py",
		"go run ./cmd/valari",
		"bash ./run.sh",
		"grep -r foo ./internal",
		"cat /etc/passwd",
		"tar czf backup.tar.gz /var/log",
	} {
		p := Parse("bash", json.RawMessage(`{"command":`+mustJSON(cmd)+`}`))
		if got := targetStrings(p); len(got) != 0 {
			t.Errorf("%q extracted %v, want none", cmd, got)
		}
	}
}

func TestNoTargets(t *testing.T) {
	p := Parse("read_file", json.RawMessage(`{"path":"/etc/hosts"}`))
	if len(p.Targets) != 0 {
		t.Fatalf("targets = %v", targetStrings(p))
	}
}

func TestTokenize(t *testing.T) {
	got := tokenize(`curl -s "https://a.example.com/x y" -H 'A: b' http://b.example.com; echo ok`)
	want := []string{"curl", "-s", "https://a.example.com/x y", "-H", "A: b", "http://b.example.com", "echo", "ok"}
	if len(got) != len(want) {
		t.Fatalf("tokens = %#v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("token %d = %q want %q (%#v)", i, got[i], want[i], got)
		}
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestSimpleCommandTokens(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string
		ok   bool
	}{
		{"nmap -sV host.example.com", []string{"nmap", "host.example.com"}, true},
		{"/usr/bin/curl -sS https://x.example.com/a", []string{"curl", "https://x.example.com/a"}, true},
		{"FOO=bar nmap -sS 10.0.0.1", []string{"nmap", "10.0.0.1"}, true},
		{"nmap -p 443 host.example.com", []string{"nmap", "443", "host.example.com"}, true},
		{"curl https://x | tee out", nil, false},
		{"curl https://x > out", nil, false},
		{"cd /tmp && curl https://x", nil, false},
		{"curl $URL", nil, false},
		{"bash -c 'curl https://x'", nil, false},
		{"python3 -c 'print(1)'", nil, false},
		{"echo 'a|b'", []string{"echo", "a|b"}, true},
	}
	for _, tc := range cases {
		got, ok := SimpleCommandTokens(tc.cmd)
		if ok != tc.ok {
			t.Errorf("%q ok=%v want %v", tc.cmd, ok, tc.ok)
			continue
		}
		if tc.ok && strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%q tokens=%v want %v", tc.cmd, got, tc.want)
		}
	}
}

func TestRedTeamArsenalToolsAreInternal(t *testing.T) {
	for _, name := range []string{"valari_redteam_arsenal", "valari_redteam_playbook"} {
		if !IsInternal(name) {
			t.Fatalf("%s must be internal (no network target)", name)
		}
	}
}

func TestRegistryArgsExtractTargetsAndIgnorePayloads(t *testing.T) {
	cases := []struct {
		name string
		tool string
		args []string
		want []string
	}{
		{
			name: "url flag and target",
			tool: "valari_tool_ffuf",
			args: []string{"-u", "https://app.example.com/FUZZ", "-H", "Host: app.example.com", "-d", "user=test"},
			want: []string{"https://app.example.com:443/FUZZ"},
		},
		{
			name: "out of scope url in args equals form",
			tool: "valari_tool_httpx",
			args: []string{"--url=https://evil.example.net/x", "-silent"},
			want: []string{"https://evil.example.net:443/x"},
		},
		{
			name: "wordlist and header not targets",
			tool: "valari_tool_ffuf",
			args: []string{"-w", "/usr/share/seclists/common.txt", "-H", "Authorization: Bearer x", "-mc", "200,204"},
			want: nil,
		},
		{
			name: "subfinder dash d domain",
			tool: "valari_tool_subfinder",
			args: []string{"-d", "evil.example.net", "-silent"},
			want: []string{"evil.example.net"},
		},
		{
			name: "ffuf dash d is data payload",
			tool: "valari_tool_ffuf",
			args: []string{"-d", "evil.example.net", "-u", "https://app.example.com/x"},
			want: []string{"https://app.example.com:443/x"},
		},
		{
			name: "host:port and cidr",
			tool: "valari_tool_naabu",
			args: []string{"-host", "10.20.30.40:443", "192.168.1.0/24"},
			want: []string{"10.20.30.40:443", "192.168.1.0/24"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"args": tc.args})
			p := Parse(tc.tool, raw)
			got := targetStrings(p)
			if len(got) != len(tc.want) {
				t.Fatalf("targets = %v want %v", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("targets = %v want %v", got, tc.want)
				}
			}
			if len(p.Args) != len(tc.args) {
				t.Fatalf("parsed args = %v", p.Args)
			}
		})
	}
}

func TestDangerousExternalFlags(t *testing.T) {
	dangerous := [][]string{
		{"-l", "/tmp/targets.txt"},
		{"--proxy", "http://127.0.0.1:8080"},
		{"-x=http://127.0.0.1:8080"},
		{"-L"},
		{"--follow-redirects"},
		{"--targets-file", "/tmp/hosts"},
		{"--request-file=/tmp/req.txt"},
		{"-r", "/tmp/request.txt"},
		{"--resolve", "app.example.com:443:169.254.169.254"},
	}
	for _, args := range dangerous {
		if got := DangerousExternalFlags(args); len(got) == 0 {
			t.Errorf("DangerousExternalFlags(%v) = none, want flagged", args)
		}
	}
	benign := [][]string{
		{"-u", "https://app.example.com", "-H", "X-Test: 1", "-d", "a=b"},
		{"-w", "/usr/share/seclists/common.txt", "-silent", "-mc", "200,204"},
		{"--batch", "--level=2", "--risk=1"},
	}
	for _, args := range benign {
		if got := DangerousExternalFlags(args); len(got) != 0 {
			t.Errorf("DangerousExternalFlags(%v) = %v, want none", args, got)
		}
	}
}
