// Package recon implements a deterministic, scope-safe mechanical mapper for
// authorized web targets. It follows links, reads scripts, standard files
// (robots/sitemap/OpenAPI) and optionally a small built-in wordlist, returning
// a route inventory without involving a model.
package recon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dhinesh2411/valari/internal/netguard"
	"github.com/dhinesh2411/valari/internal/scope"
)

// Options controls one recon run.
type Options struct {
	BaseURLs         []string
	Scope            *scope.Engine
	AllowScanners    bool
	AcceptInvalidTLS bool
	MaxRequests      int
	MaxRoutes        int
	MaxPages         int
	MaxScripts       int
	Rate             float64 // requests per second; <= 0 means unlimited
	Timeout          time.Duration
	MarkerHeader     string
	MarkerValue      string
	UserAgent        string
}

// Route is one discovered application route.
type Route struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Kind       string `json:"kind"`
	Source     string `json:"source"`
	Allow      string `json:"allow,omitempty"`
}

// Result is the completed inventory.
type Result struct {
	Routes   []Route        `json:"routes"`
	Requests int            `json:"requests"`
	Complete bool           `json:"complete"`
	BySource map[string]int `json:"by_source"`
	Errors   []string       `json:"errors,omitempty"`
}

// BuiltInWordlist is a compact clean-room list of common unlinked paths.
var BuiltInWordlist = []string{
	"admin", "api", "api/v1", "api/v2", "api/internal", "api/admin", "api/private",
	"api/debug", "api/health", "api/status", "api/users", "api/me", "api/auth",
	"api/login", "api/register", "api/orders", "api/products", "api/files",
	"api/upload", "api/config", "api/settings", "api/docs", "api/swagger",
	"api/graphql", "api/search", "api/export", "api/import", "api/reports",
	"api/stats", "api/metrics", "api/logs", "api/webhooks", "api/keys",
	"api/tokens", "api/payments", "api/invoices", "api/coupons", "api/reviews",
	"api/cart", "api/redirect", "api/backup",
	"graphql", "graphiql", "swagger", "swagger-ui", "swagger.json",
	"openapi.json", "api-docs", "v3/api-docs", "docs", "redoc", "health",
	"healthz", "status", "metrics", "debug", "test", "dev", "staging", "backup",
	"backups", "old", "tmp", "logs", "config", "settings", "setup", "install",
	"actuator", "actuator/env", "actuator/health", "actuator/mappings",
	"server-status", "phpinfo.php", "info.php", "env", ".env", ".git/config",
	".git/HEAD", "login", "logout", "signin", "signup", "register", "account",
	"profile", "users", "orders", "checkout", "cart", "payment", "invoices",
	"reports", "export", "download", "uploads", "files", "static", "assets",
	"search", "redirect", "callback", "oauth", "sso", "auth", "reset",
	"reset-password", "forgot-password", "invite", "support", "contact", "about",
	"terms", "privacy", "sitemap.xml", "robots.txt",
}

var (
	reAttr       = regexp.MustCompile(`(?i)(?:href|src|action|data-href|data-url)\s*=\s*["']([^"'#\s>]+)`)
	reQuotedPath = regexp.MustCompile("[\"'`](/(?:[A-Za-z0-9_\\-./{}:$@~%]{1,200}))(?:\\?[^\"'`\\s]{0,120})?[\"'`]")
	reAbsURL     = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{1,300}`)
	reTitle      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reLoc        = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)
	reRobotsLine = regexp.MustCompile(`(?i)^\s*(Disallow|Allow|Sitemap)\s*:\s*(\S+)`)
	reStaticExt  = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|ico|webp|avif|css|woff2?|ttf|eot|map|mp4|webm|mp3|pdf|zip|gz|tar|tgz|js|mjs)$`)
)

type prober struct {
	opts     Options
	client   *http.Client
	mu       sync.Mutex
	nextSlot time.Time
	requests int
	stopped  bool
	seen     map[string]bool
	routes   map[string]*Route
	fetched  map[string]fetched
	errors   []string
	bySource map[string]int
	baseHost map[string]bool
	baseline []signature
}

type fetched struct {
	status int
	body   []byte
	header http.Header
	url    string
}

type signature struct {
	status int
	length int
	title  string
}

// Run executes the recon stages. Failures are recorded in the result; Run only
// returns early when ctx is cancelled or the request/route bounds are hit.
func Run(ctx context.Context, opts Options) Result {
	if opts.MaxRequests <= 0 {
		opts.MaxRequests = 400
	}
	if opts.MaxRoutes <= 0 {
		opts.MaxRoutes = 300
	}
	if opts.MaxPages <= 0 {
		opts.MaxPages = 80
	}
	if opts.MaxScripts <= 0 {
		opts.MaxScripts = 60
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "Valari-Recon/1.0 (authorized security assessment)"
	}
	tr := &http.Transport{
		Proxy:           nil,
		DialContext:     netguard.DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.AcceptInvalidTLS}, //nolint:gosec // explicit engagement rule
	}
	p := &prober{
		opts: opts, client: &http.Client{Transport: tr, Timeout: opts.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }},
		seen: map[string]bool{}, routes: map[string]*Route{}, fetched: map[string]fetched{},
		bySource: map[string]int{}, baseHost: map[string]bool{},
	}
	origins := []string{}
	seenOrigin := map[string]bool{}
	for _, raw := range opts.BaseURLs {
		u, err := normalizeBase(raw)
		if err != nil {
			p.addError("base_url: " + err.Error())
			continue
		}
		if p.opts.Scope != nil {
			if res := p.allowed(u.String()); !res {
				p.addError("base_url is out of scope: " + u.String())
				continue
			}
		}
		p.baseHost[u.Host] = true
		key := u.Scheme + "://" + u.Host
		if !seenOrigin[key] {
			seenOrigin[key] = true
			origins = append(origins, key)
		}
	}
	for _, origin := range origins {
		p.crawl(ctx, origin)
		p.standardFiles(ctx, origin)
	}
	// Extract paths found in scripts/robots/sitemaps/openapi that were queued
	// as candidates; probe the ones not yet requested.
	queue := []*url.URL{}
	for k := range p.seen {
		if strings.HasPrefix(k, "probe:") {
			raw := strings.TrimPrefix(k, "probe:")
			if u, err := url.Parse(raw); err == nil {
				queue = append(queue, u)
			}
		}
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i].String() < queue[j].String() })
	for _, u := range queue {
		if p.limitReached() {
			break
		}
		p.verify(ctx, u, "candidate")
	}
	if opts.AllowScanners {
		p.fuzz(ctx, origins)
	}
	routes := make([]Route, 0, len(p.routes))
	for _, r := range p.routes {
		routes = append(routes, *r)
	}
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].Path != routes[j].Path {
			return routes[i].Path < routes[j].Path
		}
		return routes[i].Method < routes[j].Method
	})
	return Result{Routes: routes, Requests: p.requests, Complete: !p.limitReached() && ctx.Err() == nil,
		BySource: p.bySource, Errors: p.errors}
}

func normalizeBase(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty base url")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid base url %q", raw)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""
	return u, nil
}

func (p *prober) allowed(raw string) bool {
	if p.opts.Scope == nil {
		return true
	}
	t, err := scope.Parse(raw)
	if err != nil {
		return false
	}
	return p.opts.Scope.Evaluate(t).Allowed
}

func (p *prober) limitReached() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.requests >= p.opts.MaxRequests || len(p.routes) >= p.opts.MaxRoutes {
		p.stopped = true
	}
	return p.stopped
}

func (p *prober) addError(msg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.errors) < 20 {
		p.errors = append(p.errors, msg)
	}
}

func (p *prober) pace() {
	if p.opts.Rate <= 0 || p.opts.Rate >= 1000 {
		return
	}
	p.mu.Lock()
	now := time.Now()
	slot := p.nextSlot
	if slot.Before(now) {
		slot = now
	}
	p.nextSlot = slot.Add(time.Duration(float64(time.Second) / p.opts.Rate))
	p.mu.Unlock()
	if wait := time.Until(slot); wait > 0 {
		time.Sleep(wait)
	}
}

func (p *prober) get(ctx context.Context, u *url.URL, method string) (fetched, bool) {
	if ctx.Err() != nil || p.limitReached() {
		return fetched{}, false
	}
	raw := u.String()
	if !p.allowed(raw) {
		return fetched{}, false
	}
	// Reuse a GET body for identical URLs; never fetch the same URL twice.
	key := strings.ToUpper(method) + " " + raw
	p.mu.Lock()
	if f, ok := p.fetched[key]; ok {
		p.mu.Unlock()
		return f, true
	}
	if p.requests >= p.opts.MaxRequests || p.stopped {
		p.mu.Unlock()
		return fetched{}, false
	}
	p.requests++
	p.mu.Unlock()
	p.pace()
	req, err := http.NewRequestWithContext(ctx, method, raw, nil)
	if err != nil {
		return fetched{}, false
	}
	req.Header.Set("User-Agent", p.opts.UserAgent)
	req.Header.Set("Accept", "text/html,application/json,text/plain,*/*")
	if p.opts.MarkerHeader != "" && p.opts.MarkerValue != "" {
		req.Header.Set(p.opts.MarkerHeader, p.opts.MarkerValue)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		p.addError(fmt.Sprintf("%s %s: %v", method, raw, err))
		return fetched{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	f := fetched{status: resp.StatusCode, body: body, header: resp.Header, url: raw}
	p.mu.Lock()
	p.fetched[key] = f
	p.mu.Unlock()
	return f, true
}

func (p *prober) crawl(ctx context.Context, origin string) {
	root, _ := url.Parse(origin + "/")
	start, _ := p.get(ctx, root, http.MethodGet)
	if start.status == 0 {
		return
	}
	p.record(root, start, "page", "base")
	links, scripts := p.parsePage(root, start)
	pages := append([]*url.URL{}, links...)
	pageCount := 1
	scriptCount := 0
	seenPages := map[string]bool{root.String(): true}
	for i := 0; i < len(pages) && pageCount < p.opts.MaxPages && !p.limitReached(); i++ {
		page := pages[i]
		if seenPages[page.String()] || isStatic(page.Path) || !p.allowed(page.String()) {
			continue
		}
		seenPages[page.String()] = true
		pageCount++
		f, ok := p.get(ctx, page, http.MethodGet)
		if !ok {
			continue
		}
		if !p.exists(f) {
			continue
		}
		p.record(page, f, kindFor(page.Path, f.header.Get("Content-Type")), "link")
		moreLinks, moreScripts := p.parsePage(page, f)
		pages = append(pages, moreLinks...)
		scripts = append(scripts, moreScripts...)
	}
	seenScript := map[string]bool{}
	for _, script := range scripts {
		if scriptCount >= p.opts.MaxScripts || p.limitReached() || !p.allowed(script.String()) {
			break
		}
		if seenScript[script.String()] {
			continue
		}
		seenScript[script.String()] = true
		scriptCount++
		f, ok := p.get(ctx, script, http.MethodGet)
		if !ok {
			continue
		}
		p.record(script, f, "script", "script")
		body := string(f.body)
		for _, m := range reQuotedPath.FindAllStringSubmatch(body, -1) {
			if strings.HasPrefix(m[1], "//") {
				continue
			}
			if u := resolvePath(script, m[1]); u != nil {
				p.queueCandidate(u)
			}
		}
		for _, m := range reAbsURL.FindAllString(body, -1) {
			if u, err := url.Parse(m); err == nil && u.Host != "" {
				p.queueCandidate(u)
			}
		}
	}
}

func (p *prober) parsePage(page *url.URL, f fetched) (links, scripts []*url.URL) {
	body := string(f.body)
	for _, m := range reAttr.FindAllStringSubmatch(body, -1) {
		u, err := page.Parse(strings.TrimSpace(m[1]))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		u.Fragment = ""
		lower := strings.ToLower(m[1])
		if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") {
			scripts = append(scripts, u)
			continue
		}
		if isStatic(u.Path) {
			continue
		}
		if u.Host == page.Host {
			links = append(links, u)
		}
	}
	// Inline script paths and API references.
	for _, m := range reQuotedPath.FindAllStringSubmatch(body, -1) {
		if strings.HasPrefix(m[1], "//") {
			continue
		}
		if u := resolvePath(page, m[1]); u != nil {
			p.queueCandidate(u)
		}
	}
	return links, scripts
}

func resolvePath(base *url.URL, raw string) *url.URL {
	u, err := base.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}
	u.Fragment = ""
	if isStatic(u.Path) {
		return nil
	}
	return u
}

func (p *prober) queueCandidate(u *url.URL) {
	if p.isBaseOrigin(u) {
		p.mu.Lock()
		p.seen["probe:"+u.String()] = true
		p.mu.Unlock()
	}
}

func (p *prober) isBaseOrigin(u *url.URL) bool {
	if p.baseHost[u.Host] {
		return true
	}
	for host := range p.baseHost {
		if strings.EqualFold(host, u.Host) {
			return true
		}
	}
	return false
}

func (p *prober) standardFiles(ctx context.Context, origin string) {
	for _, path := range []string{"/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs"} {
		if p.limitReached() {
			return
		}
		u, _ := url.Parse(origin + path)
		f, ok := p.get(ctx, u, http.MethodGet)
		if !ok || f.status == 404 || f.status >= 500 {
			continue
		}
		if path == "/robots.txt" && f.status < 300 {
			p.record(u, f, "file", "robots")
			for _, line := range strings.Split(string(f.body), "\n") {
				if m := reRobotsLine.FindStringSubmatch(line); m != nil {
					val := strings.TrimSpace(m[2])
					if strings.HasPrefix(val, "http") {
						if su, err := url.Parse(val); err == nil && su.Host != "" {
							p.queueCandidate(su)
						}
						continue
					}
					if strings.HasPrefix(val, "/") {
						if cu := resolvePath(u, val); cu != nil {
							p.queueCandidate(cu)
						}
					}
				}
			}
		} else if path == "/sitemap.xml" && f.status < 300 {
			p.record(u, f, "file", "sitemap")
			for _, m := range reLoc.FindAllStringSubmatch(string(f.body), -1) {
				if su, err := url.Parse(m[1]); err == nil && su.Host != "" {
					p.queueCandidate(su)
				}
			}
		} else if strings.HasSuffix(path, "json") || path == "/api-docs" || path == "/v3/api-docs" {
			if paths := openapiPaths(f.body); len(paths) > 0 {
				p.record(u, f, "doc", "openapi")
				for _, rp := range paths {
					if cu := resolvePath(u, rp); cu != nil {
						p.queueCandidate(cu)
					}
				}
			}
		}
	}
}

func openapiPaths(body []byte) []string {
	var doc struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if json.Unmarshal(body, &doc) != nil || len(doc.Paths) == 0 {
		return nil
	}
	out := []string{}
	for k := range doc.Paths {
		if strings.HasPrefix(k, "/") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

func (p *prober) verify(ctx context.Context, u *url.URL, source string) {
	if p.limitReached() || !p.allowed(u.String()) {
		return
	}
	f, ok := p.get(ctx, u, http.MethodGet)
	if !ok {
		return
	}
	if !p.exists(f) {
		return
	}
	path := cleanPath(u.Path)
	if path == "/" {
		return
	}
	if _, ok := p.routes["GET "+path]; ok {
		return
	}
	p.record(u, f, kindFor(path, f.header.Get("Content-Type")), source)
	if strings.Contains(strings.ToLower(f.header.Get("Content-Type")), "text/html") && len(f.body) > 0 {
		links, _ := p.parsePage(u, f)
		for _, link := range links {
			if p.isBaseOrigin(link) {
				p.queueCandidate(link)
			}
		}
	}
}

func (p *prober) fuzz(ctx context.Context, origins []string) {
	for _, origin := range origins {
		if p.limitReached() {
			return
		}
		root, _ := url.Parse(origin + "/")
		p.calibrate(ctx, root)
		words := append([]string{}, BuiltInWordlist...)
		// Wordlists under discovered directory prefixes (bounded).
		dirs := map[string]bool{}
		for _, r := range p.routes {
			parts := strings.Split(strings.Trim(r.Path, "/"), "/")
			if len(parts) >= 2 && parts[0] != "" {
				dirs["/"+parts[0]] = true
				if len(parts) >= 3 && len(parts[0])+len(parts[1]) < 30 {
					dirs["/"+parts[0]+"/"+parts[1]] = true
				}
			}
		}
		if len(dirs) > 12 {
			trimmed := make([]string, 0, 12)
			for d := range dirs {
				trimmed = append(trimmed, d)
			}
			sort.Strings(trimmed)
			dirs = map[string]bool{}
			for _, d := range trimmed[:12] {
				dirs[d] = true
			}
		}
		short := BuiltInWordlist[:min(40, len(BuiltInWordlist))]
		for dir := range dirs {
			for _, w := range short {
				words = append(words, strings.TrimRight(dir, "/")+"/"+w)
			}
		}
		seen := map[string]bool{}
		count := 0
		for _, w := range words {
			if count >= p.opts.MaxRequests/2+100 || p.limitReached() || ctx.Err() != nil {
				break
			}
			w = strings.TrimLeft(w, "/")
			if w == "" || seen[w] {
				continue
			}
			seen[w] = true
			u, _ := url.Parse(origin + "/" + w)
			if p.baseFetched(u) {
				continue
			}
			count++
			f, ok := p.get(ctx, u, http.MethodGet)
			if !ok || !p.exists(f) || p.isBaseline(f) {
				continue
			}
			path := cleanPath(u.Path)
			if _, exists := p.routes["GET "+path]; exists {
				continue
			}
			p.record(u, f, kindFor(path, f.header.Get("Content-Type")), "wordlist")
			if strings.Contains(strings.ToLower(f.header.Get("Content-Type")), "text/html") {
				links, _ := p.parsePage(u, f)
				for _, link := range links {
					if p.isBaseOrigin(link) && !p.limitReached() {
						p.queueCandidate(link)
					}
				}
			}
		}
	}
}

func (p *prober) calibrate(ctx context.Context, root *url.URL) {
	p.mu.Lock()
	p.baseline = nil
	p.mu.Unlock()
	for i := 0; i < 2; i++ {
		u, _ := root.Parse(fmt.Sprintf("/hp-%d-%d-%d", time.Now().UnixNano()%100000, i, 7319))
		// calibrate probes bypass the fetched cache key; count them as requests.
		if f, ok := p.get(ctx, u, http.MethodGet); ok {
			p.mu.Lock()
			p.baseline = append(p.baseline, signatureOf(f))
			p.mu.Unlock()
		}
	}
}

func (p *prober) baseFetched(u *url.URL) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.fetched["GET "+u.String()]
	return ok
}

func (p *prober) exists(f fetched) bool {
	if f.status == 0 || f.status == 404 || f.status == 410 || f.status >= 500 {
		return false
	}
	return !p.isBaseline(f)
}

func (p *prober) isBaseline(f fetched) bool {
	if len(p.baseline) == 0 {
		return false
	}
	sig := signatureOf(f)
	for _, b := range p.baseline {
		// Same status and very similar length (within 8%) means soft-404.
		if b.status == sig.status && similarLength(b.length, sig.length) {
			return true
		}
	}
	return false
}

func signatureOf(f fetched) signature {
	title := ""
	if m := reTitle.FindSubmatch(f.body); m != nil {
		title = strings.TrimSpace(string(m[1]))
		if len(title) > 60 {
			title = title[:60]
		}
	}
	return signature{status: f.status, length: len(f.body), title: title}
}

func similarLength(a, b int) bool {
	if a == 0 && b == 0 {
		return true
	}
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	base := a
	if base < b {
		base = b
	}
	return float64(diff)/float64(base) <= 0.08
}

func (p *prober) record(u *url.URL, f fetched, kind, source string) {
	path := cleanPath(u.Path)
	if path == "" {
		path = "/"
	}
	if path != "/" && isStatic(path) && kind != "script" {
		return
	}
	key := "GET " + path
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.routes[key]; ok {
		if r.StatusCode == 0 || !strings.EqualFold(r.Kind, kind) && kind == "api" {
			r.StatusCode = f.status
			r.Kind = kind
		}
		return
	}
	if len(p.routes) >= p.opts.MaxRoutes {
		p.stopped = true
		return
	}
	p.routes[key] = &Route{
		Method: "GET", Path: path, URL: u.String(), StatusCode: f.status,
		Kind: kind, Source: source, Allow: f.header.Get("Allow"),
	}
	p.bySource[source]++
}

func kindFor(path, contentType string) string {
	lowPath := strings.ToLower(path)
	lowCT := strings.ToLower(contentType)
	if strings.Contains(lowCT, "json") || strings.HasPrefix(lowPath, "/api") || strings.HasPrefix(lowPath, "/graphql") ||
		strings.HasPrefix(lowPath, "/v1") || strings.HasPrefix(lowPath, "/v2") || strings.HasPrefix(lowPath, "/rest") {
		return "api"
	}
	if strings.HasSuffix(lowPath, ".js") || strings.HasSuffix(lowPath, ".mjs") {
		return "script"
	}
	if strings.HasSuffix(lowPath, ".txt") || strings.HasSuffix(lowPath, ".xml") || strings.HasSuffix(lowPath, ".json") {
		return "doc"
	}
	return "page"
}

func isStatic(path string) bool {
	return reStaticExt.MatchString(strings.ToLower(path))
}

func cleanPath(raw string) string {
	if raw == "" {
		return "/"
	}
	parts := strings.Split(raw, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return "/"
	}
	return "/" + strings.Join(out, "/")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
