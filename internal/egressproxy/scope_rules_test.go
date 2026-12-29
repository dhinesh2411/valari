package egressproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func proxyHTTPClient(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
			return url.Parse(proxyURL)
		}},
	}
}

func TestProxyEnforcesFullScopeRules(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	port, _ := strconv.Atoi(u.Port())

	rules, _ := json.Marshal(map[string]any{
		"allowed_cidrs":         []string{"127.0.0.1/32"},
		"allowed_ports":         []int{port},
		"allowed_schemes":       []string{"http"},
		"allowed_path_prefixes": []string{"/allowed"},
		"denied_path_prefixes":  []string{"/allowed/denied"},
	})
	p := New(Config{ScopeRules: rules, AllowPrivate: true, MaxRPS: 1000})
	if err := p.ScopeError(); err != nil {
		t.Fatalf("ScopeError: %v", err)
	}
	proxy := httptest.NewServer(p)
	defer proxy.Close()
	client := proxyHTTPClient(t, proxy.URL)

	get := func(target string) int {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(upstream.URL + "/allowed/ok"); got != 200 {
		t.Fatalf("allowed path status = %d, want 200", got)
	}
	if got := get(upstream.URL + "/allowed/denied"); got != http.StatusForbidden {
		t.Fatalf("denied path status = %d, want 403", got)
	}
	if got := get(upstream.URL + "/other"); got != http.StatusForbidden {
		t.Fatalf("path outside allowed prefixes status = %d, want 403", got)
	}

	// A different port is not in allowed_ports.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()
	if got := get(other.URL + "/allowed/ok"); got != http.StatusForbidden {
		t.Fatalf("non-allowed port status = %d, want 403", got)
	}

	// Denied domains/CIDRs, schemes, ports and CIDRs via HostAllowed.
	rules2 := []byte(`{
		"allowed_domains":["app.example.com","*.example.com"],
		"denied_domains":["admin.example.com"],
		"allowed_cidrs":["10.0.0.0/24"],
		"denied_cidrs":["10.0.0.5/32"],
		"allowed_ports":[443],
		"allowed_schemes":["https"]
	}`)
	p2 := New(Config{ScopeRules: rules2, AllowPrivate: true})
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"app.example.com", 443, true},
		{"api.example.com", 443, true},
		{"admin.example.com", 443, false}, // denied domain beats wildcard
		{"app.example.com", 80, false},    // http scheme not allowed
		{"app.example.com", 8443, false},  // port/scheme not allowed
		{"10.0.0.9", 443, true},           // allowed CIDR
		{"10.0.0.5", 443, false},          // denied CIDR
		{"evil.example.net", 443, false},
	}
	for _, tc := range cases {
		if got := p2.HostAllowed(tc.host, tc.port); got != tc.want {
			t.Errorf("HostAllowed(%s,%d)=%v want %v", tc.host, tc.port, got, tc.want)
		}
	}

	// Invalid rules fail closed.
	p3 := New(Config{ScopeRules: []byte(`{"allowed_domains":`), AllowPrivate: true})
	if p3.ScopeError() == nil {
		t.Fatal("invalid ScopeRules reported no compile error")
	}
	if p3.HostAllowed("app.example.com", 443) {
		t.Fatal("invalid ScopeRules allowed a host")
	}
	proxy3 := httptest.NewServer(p3)
	defer proxy3.Close()
	resp, err := proxyHTTPClient(t, proxy3.URL).Get("http://app.example.com/allowed")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid rules proxy status = %d, want 403", resp.StatusCode)
	}

	// Legacy Scope entries also understand CIDRs.
	p4 := New(Config{Scope: []string{"10.20.30.0/24"}})
	if !p4.HostAllowed("10.20.30.40", 80) {
		t.Fatal("legacy CIDR scope did not match address")
	}
	if p4.HostAllowed("10.20.31.1", 80) {
		t.Fatal("legacy CIDR scope matched outside address")
	}
}

func TestProxyPinsDialToValidatedIPAndUsesDialerForConnect(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pinned")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	port, _ := strconv.Atoi(u.Port())

	var (
		mu       sync.Mutex
		dialed   []string
		dialHits atomic.Int32
	)
	rules, _ := json.Marshal(map[string]any{
		"allowed_domains": []string{"localhost"},
		"allowed_ports":   []int{port},
		"allowed_schemes": []string{"http"},
	})
	p := New(Config{
		ScopeRules: rules, AllowPrivate: true, MaxRPS: 1000,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, address)
			mu.Unlock()
			dialHits.Add(1)
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
		},
	})
	proxy := httptest.NewServer(p)
	defer proxy.Close()
	resp, err := proxyHTTPClient(t, proxy.URL).Get("http://localhost:" + strconv.Itoa(port) + "/pin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "pinned" {
		t.Fatalf("pinned request = %d %q", resp.StatusCode, body)
	}
	mu.Lock()
	seen := append([]string{}, dialed...)
	mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("custom DialContext was not called")
	}
	for _, addr := range seen {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(strings.Trim(host, "[]")) == nil {
			t.Fatalf("dial address was not a pinned IP literal: %q", addr)
		}
	}

	// CONNECT must also go through the configured DialContext (and a pinned IP).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(100 * time.Millisecond); c.Close() }()
		}
	}()
	var connectHits atomic.Int32
	var connectAddr atomic.Value
	p2 := New(Config{
		Scope: []string{ln.Addr().String()}, AllowPrivate: true, MaxRPS: 1000,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			connectHits.Add(1)
			connectAddr.Store(address)
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, address)
		},
	})
	proxy2 := httptest.NewServer(p2)
	defer proxy2.Close()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxy2.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", ln.Addr().String(), ln.Addr().String())
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT response = %q", line)
	}
	if connectHits.Load() == 0 {
		t.Fatal("CONNECT bypassed configured DialContext")
	}
	if addr, _ := connectAddr.Load().(string); addr == "" {
		t.Fatal("CONNECT dial address was empty")
	}
}

func TestProxyDialPinnedBlocksInternalWithoutCallingDialer(t *testing.T) {
	var calls atomic.Int32
	p := New(Config{
		Scope: []string{"localhost:80", "169.254.169.254:80"},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			calls.Add(1)
			return nil, fmt.Errorf("unexpected dial to %s", address)
		},
	})
	for _, target := range []string{"localhost:80", "169.254.169.254:80"} {
		start := time.Now()
		_, err := p.dialPinned(context.Background(), "tcp", target)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "blocked") {
			t.Fatalf("dialPinned(%s) err = %v, want blocked-by-egress-policy", target, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("dialPinned(%s) took %s", target, time.Since(start))
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("blocked addresses reached DialContext %d times", calls.Load())
	}
}
