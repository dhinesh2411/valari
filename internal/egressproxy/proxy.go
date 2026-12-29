// Package egressproxy implements the scope-limited HTTP/HTTPS egress proxy
// used by sandboxed workers. It only dials hosts in the engagement scope,
// refuses internal/link-local destinations unless explicitly allowed for a
// local lab, paces requests, and marks plain-HTTP traffic with the
// X-Valari-Engagement header so a target owner can identify the test.
package egressproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dhinesh2411/valari/internal/scope"
)

// MarkerHeader is the header name carried by every proxied request.
const MarkerHeader = "X-Valari-Engagement"

// Config configures a Proxy.
type Config struct {
	// Scope is the legacy comma-separated host allowlist. Prefer ScopeRules,
	// which carries the full engagement scope (denies, ports, schemes, paths,
	// CIDRs) and is enforced with internal/scope.
	Scope        []string
	ScopeRules   json.RawMessage
	EngagementID string
	MaxRPS       float64
	AllowPrivate bool
	MarkerHeader string // override for tests; default X-Valari-Engagement
	Logger       *log.Logger
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)
}

// Event is one audit line emitted for an allowed or blocked request.
type Event struct {
	Time         string  `json:"time"`
	EngagementID string  `json:"engagement_id"`
	Method       string  `json:"method"`
	Host         string  `json:"host"`
	Path         string  `json:"path"`
	Status       int     `json:"status"`
	Blocked      bool    `json:"blocked"`
	Reason       string  `json:"reason,omitempty"`
	Bytes        int64   `json:"bytes"`
	DurationMS   float64 `json:"duration_ms"`
}

type rateLimiter struct {
	mu     sync.Mutex
	rps    float64
	burst  float64
	tokens float64
	last   time.Time
}

func newRateLimiter(rps float64) *rateLimiter {
	if rps <= 0 {
		rps = 20
	}
	return &rateLimiter{rps: rps, burst: rps, tokens: rps, last: time.Now()}
}

func (l *rateLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	l.last = now
	l.tokens += elapsed * l.rps
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// Proxy is an http.Handler implementing an HTTP proxy.
type Proxy struct {
	cfg         Config
	limiter     *rateLimiter
	client      *http.Transport
	marker      string
	scopeEngine *scope.Engine
	scopeErr    error
	baseDial    func(ctx context.Context, network, address string) (net.Conn, error)
}

// New creates a Proxy. When ScopeRules is present it is compiled once and
// enforced with internal/scope; an invalid ruleset fails closed (all requests
// blocked, ScopeError reports the compile error).
func New(cfg Config) *Proxy {
	if cfg.MaxRPS <= 0 {
		cfg.MaxRPS = 20
	}
	marker := cfg.MarkerHeader
	if marker == "" {
		marker = MarkerHeader
	}
	var engine *scope.Engine
	var scopeErr error
	if len(bytes.TrimSpace(cfg.ScopeRules)) > 0 {
		engine, scopeErr = scope.Compile(cfg.ScopeRules)
	}
	p := &Proxy{cfg: cfg, limiter: newRateLimiter(cfg.MaxRPS), marker: marker, scopeEngine: engine, scopeErr: scopeErr}
	dial := cfg.DialContext
	if dial == nil {
		d := &net.Dialer{
			Timeout: 10 * time.Second, KeepAlive: 30 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				ip := net.ParseIP(strings.Trim(host, "[]"))
				if ip == nil {
					return fmt.Errorf("dial address is not an IP: %s", host)
				}
				if !p.cfg.AllowPrivate && isInternalIP(ip) {
					return fmt.Errorf("internal IP %s is blocked by egress policy", ip)
				}
				return nil
			},
		}
		dial = d.DialContext
	}
	p.baseDial = dial
	p.client = &http.Transport{
		Proxy:               nil, // never inherit host proxy env
		DialContext:         p.dialPinned,
		MaxIdleConns:        32,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableCompression:  false,
	}
	return p
}

// ScopeError returns the scope_rules compile error, if any. When non-nil the
// proxy fails closed and blocks every request.
func (p *Proxy) ScopeError() error { return p.scopeErr }

// HostAllowed reports whether host:port is matched by the engagement scope.
// With ScopeRules it evaluates the full scope (denies, ports, schemes, paths,
// CIDR); with legacy Scope entries, host/host:port/wildcards and CIDRs match,
// and bare wildcards are rejected.
func (p *Proxy) HostAllowed(host string, port int) bool {
	scheme := ""
	if port == 443 {
		scheme = "https"
	} else if port == 80 {
		scheme = "http"
	}
	return p.authorizeTarget(host, port, scheme, "") == nil
}

func (p *Proxy) authorizeTarget(host string, port int, scheme, reqPath string) error {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	host = strings.Trim(host, "[]")
	if host == "" {
		return fmt.Errorf("empty host")
	}
	if p.scopeErr != nil {
		return fmt.Errorf("engagement scope is invalid: %v", p.scopeErr)
	}
	if p.scopeEngine == nil {
		if !p.hostAllowedLegacy(host, port) {
			return fmt.Errorf("host %s is not in the engagement scope", host)
		}
		return nil
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port > 0 {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	raw := hostPort
	if scheme != "" {
		raw = scheme + "://" + hostPort
		if reqPath != "" {
			if !strings.HasPrefix(reqPath, "/") {
				reqPath = "/" + reqPath
			}
			raw += reqPath
		}
	}
	t, err := scope.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", raw, err)
	}
	res := p.scopeEngine.Evaluate(t)
	if !res.Allowed {
		return fmt.Errorf("scope denied: %s", res.Reason)
	}
	return nil
}

func (p *Proxy) hostAllowedLegacy(host string, port int) bool {
	if host == "" || len(p.cfg.Scope) == 0 {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, raw := range p.cfg.Scope {
			entry := strings.TrimSpace(raw)
			if entry == "" || entry == "*" || entry == "*.*" {
				continue
			}
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		}
	}
	for _, raw := range p.cfg.Scope {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if entry == "" || entry == "*" || entry == "*.*" || (strings.HasPrefix(entry, "*") && !strings.HasPrefix(entry, "*.")) {
			continue
		}
		h, ep, err := net.SplitHostPort(entry)
		if err == nil {
			if port != 0 && ep != "" && ep != strconv.Itoa(port) {
				continue
			}
			entry = h
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := entry[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
			continue
		}
		if host == entry {
			return true
		}
	}
	return false
}

func isInternalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	// Carrier-grade NAT (100.64.0.0/10) is not covered by IsPrivate in older Go.
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}

func (p *Proxy) resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	resolver := net.DefaultResolver
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// resolveAllowed resolves host and refuses internal destinations when the
// proxy is not configured for a local lab. It returns the first address.
func (p *Proxy) resolveAllowed(ctx context.Context, host string) (string, error) {
	ips, err := p.resolveHost(ctx, host)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if !p.cfg.AllowPrivate && isInternalIP(ip) {
			return "", fmt.Errorf("%s resolves to internal address %s (blocked by egress policy)", host, ip)
		}
	}
	return ips[0].String(), nil
}

// dialPinned resolves and validates all addresses, then dials a validated IP
// literal (never the hostname) so DNS cannot be rebound between validation and
// connection. The default net.Dialer also enforces the internal-IP policy in
// Dialer.Control.
func (p *Proxy) dialPinned(ctx context.Context, network, address string) (net.Conn, error) {
	if p.scopeErr != nil {
		return nil, fmt.Errorf("engagement scope is invalid: %w", p.scopeErr)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address: %w", err)
	}
	host = strings.Trim(host, "[]")
	ips, err := p.resolveHost(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if !p.cfg.AllowPrivate && isInternalIP(ip) {
			return nil, fmt.Errorf("%s resolves to internal address %s (blocked by egress policy)", host, ip)
		}
	}
	var lastErr error
	for _, ip := range ips {
		conn, derr := p.baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no addresses resolved for %s", host)
	}
	return nil, lastErr
}

func (p *Proxy) emit(ev Event) {
	if p.cfg.Logger == nil {
		return
	}
	ev.Time = time.Now().UTC().Format(time.RFC3339Nano)
	ev.EngagementID = p.cfg.EngagementID
	line := fmt.Sprintf("egress method=%s host=%s path=%q status=%d blocked=%v bytes=%d duration_ms=%.1f",
		ev.Method, ev.Host, ev.Path, ev.Status, ev.Blocked, ev.Bytes, ev.DurationMS)
	if ev.Reason != "" {
		line += " reason=" + strconv.Quote(ev.Reason)
	}
	p.cfg.Logger.Print(line)
}

func (p *Proxy) block(w http.ResponseWriter, r *http.Request, reason string, start time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = fmt.Fprintf(w, `{"error":"blocked by the engagement scope","reason":%q}`+"\n", reason)
	p.emit(Event{Method: r.Method, Host: r.Host, Path: r.URL.Path, Status: http.StatusForbidden,
		Blocked: true, Reason: reason, DurationMS: time.Since(start).Seconds() * 1000})
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r, start)
		return
	}
	if !r.URL.IsAbs() || r.URL.Host == "" {
		http.Error(w, "proxy requires an absolute http(s) URL", http.StatusBadRequest)
		return
	}
	host := strings.ToLower(r.URL.Hostname())
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		p.block(w, r, "unsupported proxy scheme", start)
		return
	}
	port := 0
	if ps := r.URL.Port(); ps != "" {
		port, _ = strconv.Atoi(ps)
	}
	if port == 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if err := p.authorizeTarget(host, port, scheme, r.URL.Path); err != nil {
		p.block(w, r, err.Error(), start)
		return
	}
	if _, err := p.resolveAllowed(r.Context(), host); err != nil {
		p.block(w, r, err.Error(), start)
		return
	}
	if !p.limiter.allow() {
		p.block(w, r, fmt.Sprintf("rate limit exceeded (%.2f requests/second)", p.cfg.MaxRPS), start)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header.Del("Proxy-Connection")
	out.Header.Del("Proxy-Authorization")
	// Mark plain-HTTP traffic; override any value supplied by the agent.
	out.Header.Set(p.marker, p.cfg.EngagementID)
	resp, err := p.client.RoundTrip(out)
	if err != nil {
		p.emit(Event{Method: r.Method, Host: host, Path: r.URL.Path, Status: http.StatusBadGateway,
			Blocked: false, Reason: err.Error(), DurationMS: time.Since(start).Seconds() * 1000})
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	p.emit(Event{Method: r.Method, Host: host, Path: r.URL.Path, Status: resp.StatusCode,
		Bytes: n, DurationMS: time.Since(start).Seconds() * 1000})
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request, start time.Time) {
	host, portText, err := net.SplitHostPort(r.Host)
	if err != nil {
		p.block(w, r, "CONNECT target must be host:port", start)
		return
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		p.block(w, r, "invalid CONNECT port", start)
		return
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if err := p.authorizeTarget(host, port, "https", ""); err != nil {
		p.block(w, r, err.Error(), start)
		return
	}
	if _, err := p.resolveAllowed(r.Context(), host); err != nil {
		p.block(w, r, err.Error(), start)
		return
	}
	if !p.limiter.allow() {
		p.block(w, r, "rate limit exceeded", start)
		return
	}
	dialCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	upstream, err := p.dialPinned(dialCtx, "tcp", net.JoinHostPort(host, portText))
	if err != nil {
		p.emit(Event{Method: http.MethodConnect, Host: host, Path: "", Status: http.StatusBadGateway,
			Reason: err.Error(), DurationMS: time.Since(start).Seconds() * 1000})
		http.Error(w, "upstream dial failed", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = buf.Flush()
	p.emit(Event{Method: http.MethodConnect, Host: host, Path: net.JoinHostPort(host, portText), Status: 200,
		DurationMS: time.Since(start).Seconds() * 1000})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, clientConn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(clientConn, upstream); done <- struct{}{} }()
	<-done
	_ = clientConn.Close()
	_ = upstream.Close()
}
