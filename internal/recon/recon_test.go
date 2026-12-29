package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dhinesh2411/valari/internal/scope"
)

func TestRunFindsLinkedScriptedAndStandardRoutes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Valari-Engagement") != "eng-1" {
			t.Errorf("missing marker on /")
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Home</title><a href="/about">about</a><script src="/app.js"></script><script>const api="/api/internal/secret";</script></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>About</title><a href="/contact">contact</a></html>`)
	})
	mux.HandleFunc("/contact", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Contact</title>contact</html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const x="/api/v1/users"; fetch("/hidden-admin");`)
	})
	mux.HandleFunc("/api/internal/secret", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"secret":true}`)
	})
	mux.HandleFunc("/api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"users":[]}`)
	})
	mux.HandleFunc("/hidden-admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Admin</title>Admin</html>`)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /robots-only\n")
	})
	mux.HandleFunc("/robots-only", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>RobotsOnly</title>ok</html>`)
	})
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"paths": map[string]any{"/api/openapi-route": map[string]any{"get": map[string]any{}}}})
	})
	mux.HandleFunc("/api/openapi-route", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>AdminPanel</title>wordlist hit</html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	raw, _ := json.Marshal(map[string]any{"allowed_domains": []string{"127.0.0.1"}, "allowed_cidrs": []string{"127.0.0.0/8"}, "allowed_ports": []int{srv.Listener.Addr().(*net.TCPAddr).Port}, "allowed_schemes": []string{"http"}})
	eng, err := scope.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), Options{
		BaseURLs: []string{srv.URL}, Scope: eng, AllowScanners: true, MaxRequests: 400,
		Rate: 1000, Timeout: 3 * time.Second, MarkerHeader: "X-Valari-Engagement", MarkerValue: "eng-1",
	})
	got := map[string]string{}
	for _, r := range res.Routes {
		got[r.Path] = r.Source
	}
	for _, want := range []string{"/", "/about", "/contact", "/app.js", "/api/internal/secret", "/api/v1/users", "/hidden-admin", "/robots.txt", "/robots-only", "/openapi.json", "/api/openapi-route", "/admin"} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing route %s in %v (routes=%v errors=%v)", want, got, res.Routes, res.Errors)
		}
	}
	if res.Requests == 0 || !res.Complete {
		t.Fatalf("requests=%d complete=%v", res.Requests, res.Complete)
	}
	if res.BySource["link"] == 0 || res.BySource["script"] == 0 || res.BySource["robots"] == 0 || res.BySource["openapi"] == 0 || res.BySource["wordlist"] == 0 {
		t.Fatalf("by_source = %v", res.BySource)
	}
}

func TestRunRespectsScopeAndScannersOff(t *testing.T) {
	outOfScope := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "OUT") }))
	defer outOfScope.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprintf(w, `<a href="%s/secret">out</a><a href="/in">in</a>`, outOfScope.URL)
			return
		}
		if r.URL.Path == "/in" {
			fmt.Fprint(w, "IN")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	u := strings.TrimPrefix(srv.URL, "http://")
	raw, _ := json.Marshal(map[string]any{"allowed_domains": []string{u}, "allowed_schemes": []string{"http"}})
	eng, _ := scope.Compile(raw)
	res := Run(context.Background(), Options{BaseURLs: []string{srv.URL}, Scope: eng, AllowScanners: false, Rate: 1000})
	for _, r := range res.Routes {
		if strings.Contains(r.URL, "secret") {
			t.Fatalf("out-of-scope route recorded: %+v", r)
		}
	}
	found := false
	for _, r := range res.Routes {
		if r.Path == "/in" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected /in route: %+v", res.Routes)
	}
}

func TestRunBlocksMetadataIPWithNetguardDialer(t *testing.T) {
	raw := []byte(`{"allowed_cidrs":["169.254.0.0/16"],"allowed_schemes":["http"]}`)
	eng, err := scope.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res := Run(context.Background(), Options{
		BaseURLs: []string{"http://169.254.169.254/latest/meta-data/"},
		Scope:    eng, MaxRequests: 5, Timeout: 2 * time.Second,
	})
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("recon metadata attempt took %s; expected immediate netguard block", elapsed)
	}
	if len(res.Routes) != 0 {
		t.Fatalf("metadata target produced routes: %+v", res.Routes)
	}
	blocked := false
	for _, e := range res.Errors {
		lower := strings.ToLower(e)
		if strings.Contains(lower, "blocked") || strings.Contains(lower, "link-local") || strings.Contains(lower, "metadata") {
			blocked = true
			break
		}
	}
	if !blocked {
		t.Fatalf("metadata dial error was not netguard-blocked: %v", res.Errors)
	}
}
