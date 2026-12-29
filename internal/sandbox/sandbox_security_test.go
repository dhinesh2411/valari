package sandbox

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDockerPlanPassesFullScopeRulesToProxy(t *testing.T) {
	fr := &fakeRunner{}
	d := NewDockerManager(DockerConfig{Runner: fr, AgentImage: "agent:test", ProxyImage: "proxy:test", ProxyPort: "3128"})
	rules := json.RawMessage(`{"allowed_domains":["app.example.com"],"denied_domains":["admin.app.example.com"],"allowed_cidrs":["10.0.0.0/24"],"denied_cidrs":["10.0.0.5/32"],"allowed_ports":[443],"allowed_schemes":["https"],"allowed_path_prefixes":["/api"],"denied_path_prefixes":["/api/admin"]}`)
	plan := d.PlanSandbox(Spec{
		EngagementID: "eng-1",
		Scope:        []string{"app.example.com"},
		ScopeRules:   rules,
		MaxRPS:       4,
	})
	proxyJoined := strings.Join(plan.ProxyArgs, " ")
	if !strings.Contains(proxyJoined, "VALARI_PROXY_SCOPE_RULES="+string(rules)) {
		t.Fatalf("proxy args missing full scope rules: %s", proxyJoined)
	}
	if !strings.Contains(proxyJoined, "VALARI_PROXY_SCOPE=app.example.com") {
		t.Fatalf("proxy args missing legacy scope: %s", proxyJoined)
	}
}

func TestDockerInterpreterFallbackByExtension(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"poc.py", "interp=python3"},
		{"poc.js", "interp=node"},
		{"poc.sh", "interp=bash"},
		{"poc", "interp=bash"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fr := &fakeRunner{}
			ex := &DockerExecutor{
				cfg:  DockerConfig{Runner: fr, DockerBin: "docker"},
				plan: Plan{Agent: "agent", Proxy: "proxy"},
			}
			res := ex.RunScriptEnv(context.Background(), tc.name, "echo ok\n", nil, map[string]string{"BASE_URL": "https://app.example.com"}, 5*time.Second)
			if res.Err != "" {
				t.Fatalf("RunScriptEnv err = %s", res.Err)
			}
			if len(fr.calls) < 2 {
				t.Fatalf("expected write + exec calls, got %v", fr.calls)
			}
			last := fr.calls[len(fr.calls)-1]
			cmdLine := strings.Join(last, " ")
			if !strings.Contains(cmdLine, tc.want) {
				t.Fatalf("docker exec for %s missing %q: %s", tc.name, tc.want, cmdLine)
			}
			writeLine := strings.Join(fr.calls[0], " ")
			if !strings.Contains(writeLine, "cat > '/work/"+tc.name+"'") {
				t.Fatalf("script write command unexpected: %s", writeLine)
			}
		})
	}
}
