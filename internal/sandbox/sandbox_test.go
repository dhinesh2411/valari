package sandbox

import (
	"context"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls [][]string
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, string, int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return "", "", 0, nil
}
func (f *fakeRunner) RunInput(ctx context.Context, input []byte, name string, args ...string) (string, string, int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return "", "", 0, nil
}

func TestDockerPlanHasIsolationAndScopeSettings(t *testing.T) {
	fr := &fakeRunner{}
	d := NewDockerManager(DockerConfig{Runner: fr, AgentImage: "agent:test", ProxyImage: "proxy:test", ProxyPort: "3128"})
	plan := d.PlanSandbox(Spec{
		EngagementID: "eng-1",
		Scope:        []string{"app.example.com", "api.example.com"},
		MaxRPS:       4,
		AllowPrivate: false,
	})
	joined := strings.Join(plan.AgentArgs, " ")
	for _, want := range []string{"--read-only", "--cap-drop ALL", "--security-opt no-new-privileges:true", "--network " + plan.Network, "HTTP_PROXY=http://proxy:3128", "VALARI_MARKER_HEADER=X-Valari-Engagement", "VALARI_MARKER_VALUE=eng-1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("agent args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "--privileged") || strings.Contains(joined, " -v ") || strings.Contains(joined, "--volume") || strings.Contains(joined, "docker.sock") {
		t.Errorf("agent args contain privileged/host mount: %s", joined)
	}
	proxyJoined := strings.Join(plan.ProxyArgs, " ")
	for _, want := range []string{"VALARI_PROXY_SCOPE=app.example.com,api.example.com", "VALARI_PROXY_ENGAGEMENT_ID=eng-1", "VALARI_PROXY_RPS=4", "VALARI_PROXY_ALLOW_PRIVATE=false", "--read-only", "--cap-drop ALL"} {
		if !strings.Contains(proxyJoined, want) {
			t.Errorf("proxy args missing %q: %s", want, proxyJoined)
		}
	}
	if !strings.Contains(strings.Join(plan.NetworkArgs, " "), "--internal") {
		t.Errorf("network must be internal: %v", plan.NetworkArgs)
	}
}

func TestDockerManagerStartStopLifecycle(t *testing.T) {
	fr := &fakeRunner{}
	d := NewDockerManager(DockerConfig{Runner: fr, AgentImage: "agent:test", ProxyImage: "proxy:test"})
	ex, err := d.Start(context.Background(), Spec{EngagementID: "eng-1", Scope: []string{"app.example.com"}, MaxRPS: 5})
	if err != nil {
		t.Fatal(err)
	}
	if ex.Name() != "docker" {
		t.Fatalf("executor name = %s", ex.Name())
	}
	if err := ex.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	// network create, proxy run, proxy connect, agent run, rm -f, network rm
	if len(fr.calls) < 6 {
		t.Fatalf("expected docker lifecycle calls, got %d", len(fr.calls))
	}
	if fr.calls[len(fr.calls)-2][1] != "rm" || fr.calls[len(fr.calls)-1][1] != "network" {
		t.Fatalf("cleanup calls missing: %v", fr.calls)
	}
}

func TestLocalExecutorRunsAttackAndControlStyleScript(t *testing.T) {
	lm := &LocalManager{Root: t.TempDir()}
	ex, err := lm.Start(context.Background(), Spec{EngagementID: "eng-1"})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close(context.Background())
	script := "#!/bin/bash\nif [ \"$1\" = \"control\" ]; then echo CONTROL; exit 1; fi\necho VALARI-POC-CONFIRMED\n"
	r := ex.RunScript(context.Background(), "poc.sh", script, nil, 5*1e9)
	if r.ExitCode != 0 || !strings.Contains(r.Stdout, "VALARI-POC-CONFIRMED") {
		t.Fatalf("attack run = %+v", r)
	}
	r2 := ex.RunScript(context.Background(), "poc.sh", script, []string{"control"}, 5*1e9)
	if r2.ExitCode == 0 || !strings.Contains(r2.Stdout, "CONTROL") {
		t.Fatalf("control run = %+v", r2)
	}
}
