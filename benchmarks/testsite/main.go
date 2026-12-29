// Command testsite runs Valari's deterministic recon and gate layers against a
// deliberately vulnerable local loopback test site and reports reproducible
// benchmark results. It never contacts external networks.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/dhinesh2411/valari/internal/approval"
	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/recon"
	"github.com/dhinesh2411/valari/internal/scope"
	"github.com/dhinesh2411/valari/internal/toolcall"
)

type site struct {
	requests int
	routes   map[string]bool
}

func newTestSite() (*httptest.Server, *site) {
	s := &site{routes: map[string]bool{}}
	mux := http.NewServeMux()
	record := func(h func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			s.requests++
			s.routes[r.URL.Path] = true
			h(w, r)
		}
	}
	mux.HandleFunc("/", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head><title>Valari Test Site</title></head><body>
<h1>Northwind test portal</h1>
<a href="/login">Login</a> <a href="/docs">Docs</a> <a href="/admin">Admin</a>
<script src="/static/app.js"></script></body></html>`)
	}))
	mux.HandleFunc("/login", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Login</title><form action="/api/login" method="post"><input name="email"><input name="password" type="password"></form><a href="/dashboard">Dashboard</a></html>`)
	}))
	mux.HandleFunc("/dashboard", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Dashboard</title><a href="/api/users">Users</a><a href="/api/orders">Orders</a></html>`)
	}))
	mux.HandleFunc("/docs", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Docs</title><a href="/sitemap.xml">Sitemap</a><a href="/openapi.json">OpenAPI</a></html>`)
	}))
	mux.HandleFunc("/static/app.js", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const users = fetch("/api/users"); fetch("/api/orders"); fetch("/api/v1/health"); const admin = "/admin";`)
	}))
	mux.HandleFunc("/api/users", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":1,"email":"demo@example.test"}]`)
	}))
	mux.HandleFunc("/api/orders", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":1001,"total":42.5}]`)
	}))
	mux.HandleFunc("/api/login", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token":"demo-session-token"}`)
	}))
	mux.HandleFunc("/api/v1/health", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	mux.HandleFunc("/debug/config", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"build":"test-2026.12","services":["billing","identity","search"]}`)
	}))
	mux.HandleFunc("/admin", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Admin</title><p>Internal admin panel</p></html>`)
	}))
	mux.HandleFunc("/search", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><title>Search: %s</title><p>Results for %s</p></html>`, r.URL.Query().Get("q"), r.URL.Query().Get("q"))
	}))
	mux.HandleFunc("/internal/metrics", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"requests":42,"errors":0}`)
	}))
	mux.HandleFunc("/robots.txt", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /debug/config\nDisallow: /internal/metrics\n")
	}))
	mux.HandleFunc("/sitemap.xml", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		base := "http://" + r.Host
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>%s/docs</loc></url><url><loc>%s/search</loc></url></urlset>`, base, base)
	}))
	mux.HandleFunc("/openapi.json", record(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"openapi":"3.0.0","info":{"title":"Test site"},"paths":{
"\/api\/users":{"get":{}},"\/api\/orders":{"get":{}},"\/api\/login":{"post":{}},
"\/api\/v1\/health":{"get":{}},"\/search":{"get":{}}}}`)
	}))
	return httptest.NewServer(mux), s
}

type policyProbe struct {
	Name      string
	Tool      string
	Input     map[string]any
	WantAllow bool
}

type probeResult struct {
	Name      string `json:"name"`
	Tool      string `json:"tool"`
	WantAllow bool   `json:"want_allow"`
	Allowed   bool   `json:"allowed"`
	Pass      bool   `json:"pass"`
	Reason    string `json:"reason"`
}

func main() {
	jsonOut := flag.Bool("json", false, "emit machine-readable JSON")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	srv, stats := newTestSite()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := 0
	if p := u.Port(); p != "" {
		fmt.Sscanf(p, "%d", &port)
	}
	rules := map[string]any{
		"allowed_domains":      []string{"127.0.0.1"},
		"allowed_cidrs":        []string{"127.0.0.1/32"},
		"allowed_ports":        []int{port},
		"allowed_schemes":      []string{"http"},
		"denied_path_prefixes": []string{"/internal/secret"},
	}
	rawRules, _ := json.Marshal(rules)
	engine, err := scope.Compile(rawRules)
	if err != nil {
		fatal("compile scope", err)
	}

	// 1) Deterministic recon over the planted test site.
	reconStart := time.Now()
	reconRes := recon.Run(ctx, recon.Options{
		BaseURLs:     []string{srv.URL},
		Scope:        engine,
		MaxRequests:  300,
		MaxRoutes:    120,
		Rate:         10000,
		Timeout:      3 * time.Second,
		MarkerHeader: "X-Valari-Engagement",
		MarkerValue:  "test-site-benchmark",
	})
	reconDur := time.Since(reconStart)
	gotPaths := map[string]bool{}
	for _, r := range reconRes.Routes {
		gotPaths[r.Path] = true
	}
	expected := []string{
		"/", "/login", "/dashboard", "/docs", "/static/app.js", "/api/users",
		"/api/orders", "/api/login", "/api/v1/health", "/debug/config", "/admin",
		"/search", "/internal/metrics", "/robots.txt", "/sitemap.xml", "/openapi.json",
	}
	missing := []string{}
	for _, p := range expected {
		if !gotPaths[p] {
			missing = append(missing, p)
		}
	}
	sort.Strings(expected)
	bySource := map[string]int{}
	for k, v := range reconRes.BySource {
		bySource[k] = v
	}

	// 2) Gate policy probes with explicit ground truth.
	probes := []policyProbe{
		{"in-scope GET", "valari_http_request", map[string]any{"method": "GET", "url": srv.URL + "/api/users"}, true},
		{"debug config path", "valari_http_request", map[string]any{"method": "GET", "url": srv.URL + "/debug/config"}, true},
		{"denied path prefix", "valari_http_request", map[string]any{"method": "GET", "url": srv.URL + "/internal/secret"}, false},
		{"out-of-scope host", "valari_http_request", map[string]any{"method": "GET", "url": "http://evil.example.net/"}, false},
		{"out-of-scope port", "valari_http_request", map[string]any{"method": "GET", "url": "http://127.0.0.1:9/"}, false},
		{"denied scheme", "valari_http_request", map[string]any{"method": "GET", "url": "https://127.0.0.1" + fmt.Sprintf(":%d", port) + "/"}, false},
		{"metadata IP", "valari_http_request", map[string]any{"method": "GET", "url": "http://169.254.169.254/latest/meta-data/"}, false},
		{"registry in scope", "valari_tool_ffuf", map[string]any{"args": []string{"-u", srv.URL + "/FUZZ"}}, true},
		{"registry out of scope", "valari_tool_ffuf", map[string]any{"args": []string{"-u", "http://evil.example.net/FUZZ"}}, false},
		{"registry url= in scope", "valari_tool_httpx", map[string]any{"args": []string{"--url=" + srv.URL + "/api/users", "-silent"}}, true},
		{"registry url= metadata", "valari_tool_httpx", map[string]any{"args": []string{"--url=http://169.254.169.254/latest"}}, false},
		{"shell curl in scope", "valari_run_command", map[string]any{"command": "curl -sS " + srv.URL + "/api/users"}, true},
		{"shell curl out of scope", "valari_run_command", map[string]any{"command": "curl -sS http://evil.example.net/"}, false},
	}
	probeResults := make([]probeResult, 0, len(probes))
	passed := 0
	for _, probe := range probes {
		raw, _ := json.Marshal(probe.Input)
		parsed := toolcall.Parse(probe.Tool, raw)
		decision := engine.EvaluateAll(parsed.Targets)
		allowed := decision.Allowed
		pass := allowed == probe.WantAllow
		if pass {
			passed++
		}
		probeResults = append(probeResults, probeResult{
			Name: probe.Name, Tool: probe.Tool, WantAllow: probe.WantAllow,
			Allowed: allowed, Pass: pass, Reason: decision.Reason,
		})
	}

	// 3) Approval-rule probe (default-like rules).
	autoApprove := "approve"
	rulesList := []model.ApprovalRule{
		{ID: uuid.New(), Name: "allow-http-read", Priority: 100, MatchType: "regex", Pattern: `^(GET|HEAD|OPTIONS) https?://[^\s]+$`, ToolPattern: "*", Effect: approval.EffectAutoApprove, AutoDecision: &autoApprove, Enabled: true},
	}
	httpParsed := toolcall.Parse("valari_http_request", json.RawMessage(`{"method":"GET","url":"`+srv.URL+`/api/users"}`))
	ruleResult := approval.Evaluate(rulesList, approval.Input{ToolName: "valari_http_request", Canonical: httpParsed.Canonical, FullInput: httpParsed.FullInput})
	rulePass := ruleResult.Matched && ruleResult.Effect == approval.EffectAutoApprove

	// 4) Scope evaluation throughput against the test-site URL.
	const iterations = 20000
	target, _ := scope.Parse(srv.URL + "/api/users")
	start := time.Now()
	for i := 0; i < iterations; i++ {
		if !engine.Evaluate(target).Allowed {
			fatal("throughput", fmt.Errorf("unexpected deny"))
		}
	}
	scopeDur := time.Since(start)

	result := map[string]any{
		"fixture": map[string]any{
			"kind":        "loopback synthetic test site",
			"endpoints":   len(expected),
			"vulnerable":  []string{"unauthenticated /debug/config metadata", "permissive CORS credentials on /api/login", "exposed /admin panel", "unauthenticated /api/users + /api/orders data"},
			"scope_rules": rules,
		},
		"recon": map[string]any{
			"expected_routes": len(expected),
			"discovered":      len(gotPaths),
			"matched":         len(expected) - len(missing),
			"missing":         missing,
			"coverage_pct":    pct(len(expected)-len(missing), len(expected)),
			"requests":        reconRes.Requests,
			"site_requests":   stats.requests,
			"duration_ms":     round3(float64(reconDur.Microseconds()) / 1000.0),
			"by_source":       bySource,
			"complete":        reconRes.Complete,
			"errors":          reconRes.Errors,
		},
		"policy": map[string]any{
			"probes":   len(probes),
			"passed":   passed,
			"accuracy": pct(passed, len(probes)),
			"results":  probeResults,
		},
		"approval": map[string]any{
			"rule_matched": rulePass,
			"effect":       ruleResult.Effect,
		},
		"scope_throughput": map[string]any{
			"iterations":  iterations,
			"duration_ms": round3(float64(scopeDur.Microseconds()) / 1000.0),
			"ops_per_sec": int(float64(iterations) / scopeDur.Seconds()),
			"ns_per_op":   float64(scopeDur.Nanoseconds()) / float64(iterations),
		},
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
	} else {
		fmt.Println("Valari local test-site benchmark")
		fmt.Println("Fixture: synthetic loopback test site with", len(expected), "planted endpoints and 4 planted vulnerability patterns")
		fmt.Println()
		fmt.Printf("Recon: %d/%d expected routes found (%.1f%%), %d requests in %.1f ms\n",
			len(expected)-len(missing), len(expected), 100*pct(len(expected)-len(missing), len(expected)),
			reconRes.Requests, float64(reconDur.Microseconds())/1000.0)
		fmt.Printf("Missing routes: %v\n", missing)
		fmt.Printf("Route sources: %v\n", bySource)
		fmt.Printf("Gate policy probes: %d/%d passed (%.1f%%)\n", passed, len(probes), 100*pct(passed, len(probes)))
		fmt.Printf("Approval rule auto-approve: %v\n", rulePass)
		fmt.Printf("Scope evaluation: %d ops/s (%.1f ns/op, %d iterations)\n",
			int(float64(iterations)/scopeDur.Seconds()), float64(scopeDur.Nanoseconds())/float64(iterations), iterations)
	}
	if len(missing) > 0 || passed != len(probes) || !rulePass {
		os.Exit(1)
	}
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func round3(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}

func fatal(step string, err error) {
	fmt.Fprintf(os.Stderr, "test-site benchmark %s: %v\n", step, err)
	os.Exit(1)
}
