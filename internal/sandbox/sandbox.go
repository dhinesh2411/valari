// Package sandbox creates the isolated execution environment used to run
// model-written PoC scripts. The production implementation uses two Docker
// containers: a read-only, capability-free agent container on an internal
// network, and an egress proxy that is the only exit and enforces scope, rate
// limits and (for plain HTTP) the engagement marker header.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Spec is one sandbox launch request.
type Spec struct {
	EngagementID string
	Scope        []string
	// ScopeRules is the full engagement scope_rules JSON. The egress proxy
	// enforces it with internal/scope (denies, ports, schemes, paths, CIDRs).
	ScopeRules   json.RawMessage
	MaxRPS       float64
	AllowPrivate bool
}

// Result is one executed command result.
type Result struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	TimedOut bool   `json:"timed_out"`
	Err      string `json:"error,omitempty"`
}

// Executor runs scripts inside one isolated environment.
type Executor interface {
	Name() string
	RunScript(ctx context.Context, scriptName, script string, args []string, timeout time.Duration) Result
	RunScriptEnv(ctx context.Context, scriptName, script string, args []string, env map[string]string, timeout time.Duration) Result
	Close(ctx context.Context) error
}

// Manager creates sandboxes.
type Manager interface {
	Start(ctx context.Context, spec Spec) (Executor, error)
}

// CommandRunner abstracts docker CLI execution for tests.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr string, exit int, err error)
	RunInput(ctx context.Context, input []byte, name string, args ...string) (stdout, stderr string, exit int, err error)
}

// ExecRunner executes real commands.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return out.String(), errb.String(), code, err
}

func (ExecRunner) RunInput(ctx context.Context, input []byte, name string, args ...string) (string, string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(input)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return out.String(), errb.String(), code, err
}

// DockerConfig configures the Docker sandbox manager.
type DockerConfig struct {
	AgentImage   string
	ProxyImage   string
	ProxyPort    string
	DockerBin    string
	Marker       string // marker header name (default X-Valari-Engagement)
	Runner       CommandRunner
	WorkspaceDir string
}

// DockerManager starts isolated agent + egress-proxy containers.
type DockerManager struct {
	cfg DockerConfig
}

// NewDockerManager returns a Docker-backed sandbox manager.
func NewDockerManager(cfg DockerConfig) *DockerManager {
	if cfg.DockerBin == "" {
		cfg.DockerBin = "docker"
	}
	if cfg.AgentImage == "" {
		cfg.AgentImage = envOr("VALARI_SANDBOX_AGENT_IMAGE", "valari-agent:latest")
	}
	if cfg.ProxyImage == "" {
		cfg.ProxyImage = envOr("VALARI_SANDBOX_PROXY_IMAGE", "valari-egress-proxy:latest")
	}
	if cfg.ProxyPort == "" {
		cfg.ProxyPort = envOr("VALARI_SANDBOX_PROXY_PORT", "3128")
	}
	if cfg.Marker == "" {
		cfg.Marker = "X-Valari-Engagement"
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
	}
	if cfg.WorkspaceDir == "" {
		cfg.WorkspaceDir = envOr("VALARI_SANDBOX_WORKDIR", filepath.Join(os.TempDir(), "valari-sandboxes"))
	}
	return &DockerManager{cfg: cfg}
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// Container names / args for one sandbox.
type Plan struct {
	ID          string
	Network     string
	Proxy       string
	Agent       string
	NetworkArgs []string
	ProxyArgs   []string
	AgentArgs   []string
}

// PlanSandbox builds deterministic Docker arguments (kept separate for tests).
func (d *DockerManager) PlanSandbox(spec Spec) Plan {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	plan := Plan{
		ID:      id,
		Network: "valari-net-" + id,
		Proxy:   "valari-proxy-" + id,
		Agent:   "valari-agent-" + id,
	}
	plan.NetworkArgs = []string{"network", "create", "--internal", "--label", "valari.sandbox=" + id, plan.Network}
	scope := strings.Join(spec.Scope, ",")
	proxyEnv := []string{
		"--env", "VALARI_PROXY_SCOPE=" + scope,
		"--env", "VALARI_PROXY_ENGAGEMENT_ID=" + spec.EngagementID,
		"--env", fmt.Sprintf("VALARI_PROXY_RPS=%g", spec.MaxRPS),
		"--env", fmt.Sprintf("VALARI_PROXY_ALLOW_PRIVATE=%t", spec.AllowPrivate),
		"--env", "VALARI_PROXY_LISTEN=:" + d.cfg.ProxyPort,
	}
	if len(bytes.TrimSpace(spec.ScopeRules)) > 0 {
		proxyEnv = append(proxyEnv, "--env", "VALARI_PROXY_SCOPE_RULES="+string(spec.ScopeRules))
	}
	plan.ProxyArgs = append([]string{
		"run", "-d", "--name", plan.Proxy, "--label", "valari.sandbox=" + id,
		"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--memory", "256m", "--pids-limit", "256",
	}, proxyEnv...)
	plan.ProxyArgs = append(plan.ProxyArgs, d.cfg.ProxyImage)
	agentEnv := []string{
		"--env", "HTTP_PROXY=http://proxy:" + d.cfg.ProxyPort,
		"--env", "HTTPS_PROXY=http://proxy:" + d.cfg.ProxyPort,
		"--env", "http_proxy=http://proxy:" + d.cfg.ProxyPort,
		"--env", "https_proxy=http://proxy:" + d.cfg.ProxyPort,
		"--env", "NO_PROXY=", "--env", "no_proxy=",
		"--env", "VALARI_MARKER_HEADER=" + d.cfg.Marker,
		"--env", "VALARI_MARKER_VALUE=" + spec.EngagementID,
		"--env", "HOME=/home/agent",
	}
	plan.AgentArgs = append([]string{
		"run", "-d", "--name", plan.Agent, "--label", "valari.sandbox=" + id,
		"--network", plan.Network,
		"--read-only", "--tmpfs", "/tmp:rw,nosuid,size=512m,uid=10001,gid=10001",
		"--tmpfs", "/work:rw,nosuid,size=2g,uid=10001,gid=10001",
		"--tmpfs", "/home/agent:rw,nosuid,size=256m,uid=10001,gid=10001",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
		"--memory", "4g", "--pids-limit", "1024", "--user", "10001:10001",
	}, agentEnv...)
	plan.AgentArgs = append(plan.AgentArgs, d.cfg.AgentImage, "sleep", "infinity")
	return plan
}

// Start launches the sandbox.
func (d *DockerManager) Start(ctx context.Context, spec Spec) (Executor, error) {
	plan := d.PlanSandbox(spec)
	if out, errb, code, err := d.cfg.Runner.Run(ctx, d.cfg.DockerBin, plan.NetworkArgs...); err != nil || code != 0 {
		return nil, fmt.Errorf("sandbox network create failed: %s %s", out, errb)
	}
	cleanup := func() {
		_, _, _, _ = d.cfg.Runner.Run(context.Background(), d.cfg.DockerBin, "rm", "-f", plan.Proxy, plan.Agent)
		_, _, _, _ = d.cfg.Runner.Run(context.Background(), d.cfg.DockerBin, "network", "rm", plan.Network)
	}
	if out, errb, code, err := d.cfg.Runner.Run(ctx, d.cfg.DockerBin, plan.ProxyArgs...); err != nil || code != 0 {
		cleanup()
		return nil, fmt.Errorf("sandbox proxy start failed: %s %s", out, errb)
	}
	// Connect the proxy to the internal network using its alias.
	if out, errb, code, err := d.cfg.Runner.Run(ctx, d.cfg.DockerBin, "network", "connect", "--alias", "proxy", plan.Network, plan.Proxy); err != nil || code != 0 {
		cleanup()
		return nil, fmt.Errorf("sandbox proxy attach failed: %s %s", out, errb)
	}
	if out, errb, code, err := d.cfg.Runner.Run(ctx, d.cfg.DockerBin, plan.AgentArgs...); err != nil || code != 0 {
		cleanup()
		return nil, fmt.Errorf("sandbox agent start failed: %s %s", out, errb)
	}
	return &DockerExecutor{cfg: d.cfg, plan: plan}, nil
}

// DockerExecutor runs commands inside a started sandbox.
type DockerExecutor struct {
	cfg  DockerConfig
	plan Plan
}

func (e *DockerExecutor) Name() string { return "docker" }

// RunScript copies script into /work and runs it via its shebang (or bash),
// passing args (e.g. "control").
func (e *DockerExecutor) RunScript(ctx context.Context, scriptName, script string, args []string, timeout time.Duration) Result {
	return e.RunScriptEnv(ctx, scriptName, script, args, nil, timeout)
}

// RunScriptEnv is RunScript with extra environment variables passed to the
// container process (for example BASE_URL for known-issue retests).
func (e *DockerExecutor) RunScriptEnv(ctx context.Context, scriptName, script string, args []string, env map[string]string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	name := filepath.Base(scriptName)
	if name == "" || name == "." || name == "/" {
		name = "poc.sh"
	}
	path := "/work/" + name
	if out, errb, code, err := e.cfg.Runner.RunInput(runCtx, []byte(script), e.cfg.DockerBin, "exec", "-i", e.plan.Agent,
		"sh", "-c", "cat > "+shellQuote(path)+" && chmod +x "+shellQuote(path)); err != nil || code != 0 {
		return Result{Stderr: out + errb, ExitCode: code, Err: "write script: " + firstNonEmpty(errb, out, errString(err))}
	}
	argText := ""
	for _, a := range args {
		argText += " " + shellQuote(a)
	}
	fallbackInterp := "bash"
	switch strings.ToLower(filepath.Ext(name)) {
	case ".py":
		fallbackInterp = "python3"
	case ".js":
		fallbackInterp = "node"
	}
	shell := `interp=$(head -n 1 ` + shellQuote(path) + ` | sed -n 's/^#! *//p'); [ -n "$interp" ] || interp=` + fallbackInterp + `; $interp ` + shellQuote(path) + argText
	argv := []string{"exec", "-i"}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		argv = append(argv, "-e", k+"="+env[k])
	}
	argv = append(argv, e.plan.Agent, "sh", "-c", shell)
	out, errb, code, err := e.cfg.Runner.Run(runCtx, e.cfg.DockerBin, argv...)
	res := Result{Stdout: out, Stderr: errb, ExitCode: code}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = 124
		res.Err = "timed out"
	}
	if err != nil && res.Err == "" {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			res.Err = err.Error()
		}
	}
	return res
}

func (e *DockerExecutor) Close(ctx context.Context) error {
	_, _, _, _ = e.cfg.Runner.Run(ctx, e.cfg.DockerBin, "rm", "-f", e.plan.Agent, e.plan.Proxy)
	_, _, _, _ = e.cfg.Runner.Run(ctx, e.cfg.DockerBin, "network", "rm", e.plan.Network)
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// LocalManager is a development/test fallback that executes scripts in an
// isolated temp directory on the host. It is never selected unless explicitly
// configured (VALARI_SANDBOX_MODE=local) because it lacks container isolation.
type LocalManager struct {
	Root string
}

func (m *LocalManager) Start(ctx context.Context, spec Spec) (Executor, error) {
	root := m.Root
	if root == "" {
		root = filepath.Join(os.TempDir(), "valari-local-sandbox")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(root, "run-"+strconv.FormatInt(time.Now().UnixNano(), 10)+"-")
	if err != nil {
		return nil, err
	}
	return &localExecutor{dir: dir, spec: spec}, nil
}

type localExecutor struct {
	dir  string
	spec Spec
}

func (e *localExecutor) Name() string { return "local" }

func (e *localExecutor) RunScript(ctx context.Context, scriptName, script string, args []string, timeout time.Duration) Result {
	return e.RunScriptEnv(ctx, scriptName, script, args, nil, timeout)
}

func (e *localExecutor) RunScriptEnv(ctx context.Context, scriptName, script string, args []string, env map[string]string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	name := filepath.Base(scriptName)
	if name == "" || name == "." || name == "/" {
		name = "poc.sh"
	}
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		return Result{ExitCode: -1, Err: err.Error()}
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	interp := "bash"
	if first := strings.SplitN(script, "\n", 2)[0]; strings.HasPrefix(first, "#!") {
		interp = strings.TrimSpace(strings.TrimPrefix(first, "#!"))
	} else if strings.HasSuffix(strings.ToLower(name), ".py") {
		interp = "python3"
	} else if strings.HasSuffix(strings.ToLower(name), ".js") {
		interp = "node"
	}
	fields := strings.Fields(interp)
	if len(fields) == 0 {
		fields = []string{"bash"}
	}
	argv := append(append(fields, p), args...)
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = e.dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + e.dir, "TMPDIR=" + e.dir,
		"VALARI_MARKER_HEADER=X-Valari-Engagement", "VALARI_MARKER_VALUE=" + e.spec.EngagementID,
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cmd.Env = append(cmd.Env, k+"="+env[k])
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = 124
		res.Err = "timed out"
		return res
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
			res.Err = err.Error()
		}
	}
	return res
}

func (e *localExecutor) Close(ctx context.Context) error { return os.RemoveAll(e.dir) }

// FromEnv chooses the sandbox manager from VALARI_SANDBOX_MODE. Docker is
// the default; "local" is an explicit development fallback without container
// isolation and should not be used for untrusted tenants.
func FromEnv() Manager {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("VALARI_SANDBOX_MODE")), "local") {
		return &LocalManager{}
	}
	return NewDockerManager(DockerConfig{})
}
