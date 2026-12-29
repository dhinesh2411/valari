// Package coverage derives a route x attack-class x identity ledger from the
// commands and tool calls an agent actually ran, then computes gaps for the
// planner. It is deliberately conservative: attack classes come from explicit
// metadata plus clear payload signatures, never from prose claims.
package coverage

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/dhinesh2411/valari/internal/model"
)

var (
	reUUID      = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reHexID     = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
	reNumber    = regexp.MustCompile(`^\d+$`)
	reSQLi      = regexp.MustCompile(`(?i)(union\s+(all\s+)?select|or\s+1\s*=\s*1|'\s*(--|#)|\bsleep\s*\(\s*\d|benchmark\s*\(|xp_cmdshell|waitfor\s+delay|extractvalue\s*\(|updatexml\s*\()`)
	reXSS       = regexp.MustCompile(`(?i)(<\s*script\b|on(error|load|mouseover|focus)\s*=|javascript\s*:|document\.cookie|alert\s*\(|"><\s*script)`)
	reTraversal = regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|win\.ini|boot\.ini)`)
	reCMDI      = regexp.MustCompile(`(?i)(;\s*(id|whoami|cat|ls|uname)\b|\|\s*(id|whoami|cat|ls)\b|\$\((id|whoami|cat|uname)\b|` + "`" + `(id|whoami|cat|uname)` + "`" + `|%0a\s*(id|whoami))`)
	reSSTI      = regexp.MustCompile(`(?i)(\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}|\$\{\{.*\}\}|<%=\s*7\s*\*\s*7|#\{\s*7\s*\*\s*7)`)
	reXXE       = regexp.MustCompile(`(?is)<!DOCTYPE|<!ENTITY`)
	reMeta      = regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)`)
	reStatic    = regexp.MustCompile(`(?i)\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|map|mp4|webm|mp3|pdf|zip|gz)$`)
)

// Observation is what one executed tool call contributes to the ledger.
type Observation struct {
	Method     string
	Host       string
	Path       string
	Classes    []string
	Identities []string
	Excerpt    string
}

var mutationMethod = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// Observe extracts a coverage observation from a tool call's input and the
// scope target summary. It returns false when the call has no concrete HTTP
// route (internal tools, DNS sweeps, opaque shell without a URL).
func Observe(toolName string, input json.RawMessage, targetSummary string) (Observation, bool) {
	name := strings.ToLower(strings.TrimSpace(toolName))
	if strings.HasPrefix(name, "valari_") {
		switch strings.TrimPrefix(name, "valari_") {
		case "submit_intents", "submit_worker_report", "record_finding", "list_findings",
			"oob", "h1_search", "redteam_arsenal", "redteam_playbook", "verify_finding",
			"share_note", "endpoint_import", "browser_request":
			return Observation{}, false
		}
	}
	var obj map[string]any
	if len(input) > 0 {
		_ = json.Unmarshal(input, &obj)
	}
	if obj == nil {
		obj = map[string]any{}
	}

	rawURL, method, body := extractRequest(name, obj, targetSummary)
	if rawURL == "" {
		return Observation{}, false
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + strings.TrimPrefix(rawURL, "/")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return Observation{}, false
	}
	routePath := normalizePath(u.Path)
	if routePath == "" || reStatic.MatchString(routePath) {
		return Observation{}, false
	}
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)
	if method == "HEAD" || method == "OPTIONS" {
		return Observation{}, false
	}

	identities := []string{"anonymous"}
	if pid := stringField(obj, "principal_id"); pid != "" {
		identities = []string{"principal:" + pid}
	} else if strings.Contains(name, "login") || strings.Contains(name, "as_") {
		identities = []string{"authenticated"}
	}

	payload := strings.Join([]string{
		u.RawQuery, body, stringField(obj, "command"), stringField(obj, "payload"),
		stringField(obj, "data"), stringField(obj, "body"),
	}, " ")

	classSet := map[string]bool{}
	add := func(c string) {
		if c = model.CanonicalVulnClass(c); c != "" {
			classSet[c] = true
		}
	}
	add(stringField(obj, "vulnerability_class"))
	add(stringField(obj, "coverage_class"))
	add(stringField(obj, "attack_class"))
	if kind := stringField(obj, "kind"); kind != "" && strings.Contains(name, "vuln") {
		add(kind)
	}
	if reSQLi.MatchString(payload) {
		add("SQLi")
	}
	if reXSS.MatchString(payload) {
		add("XSS")
	}
	if reTraversal.MatchString(payload) {
		add("path_traversal")
	}
	if reCMDI.MatchString(payload) {
		add("command_injection")
	}
	if reSSTI.MatchString(payload) {
		add("SSTI")
	}
	if reXXE.MatchString(payload) {
		add("XXE")
	}
	if reMeta.MatchString(payload) || (hasURLValue(obj) && looksLikeSSRFParam(u.RawQuery, body)) {
		add("SSRF")
	}
	if hasField(obj, "filename") || hasField(obj, "content_base64") || hasField(obj, "file_content") ||
		strings.Contains(strings.ToLower(stringField(obj, "mime_type")), "multipart") {
		add("file_upload")
	}
	if looksLikeOpenRedirect(u.RawQuery, body) {
		add("open_redirect")
	}
	if strings.Contains(name, "login") || strings.Contains(name, "as_") || strings.Contains(name, "jwt") ||
		looksLikeAuthBypass(payload) {
		add("auth_bypass")
	}
	if hasKey(obj, "coupon") || hasKey(obj, "price") || hasKey(obj, "discount") || hasKey(obj, "quantity") {
		add("business_logic")
	}
	if strings.Contains(routePath, "{id}") && strings.Contains(name, "as_") {
		add("IDOR")
	}

	classes := sortedKeys(classSet)
	excerpt := payload
	excerpt = strings.Join(strings.Fields(excerpt), " ")
	if len(excerpt) > 500 {
		excerpt = excerpt[:500]
	}
	return Observation{
		Method: method, Host: u.Host, Path: routePath, Classes: classes, Identities: identities, Excerpt: excerpt,
	}, true
}

func extractRequest(name string, obj map[string]any, targetSummary string) (rawURL, method, body string) {
	method = strings.ToUpper(stringField(obj, "method"))
	for _, k := range []string{"url", "uri", "target", "endpoint"} {
		if v := stringField(obj, k); strings.Contains(v, "://") || strings.HasPrefix(v, "/") {
			rawURL = v
			break
		}
	}
	body = strings.Join([]string{
		stringField(obj, "body"), stringField(obj, "data"), stringField(obj, "payload"),
		stringField(obj, "json"), stringField(obj, "form"),
	}, " ")
	if rawURL == "" {
		if cmd := stringField(obj, "command"); cmd != "" {
			rawURL, method, body = parseCurl(cmd, method, body)
		}
	}
	if rawURL == "" && strings.HasPrefix(name, "valari_http") {
		// target summary is "METHOD url" or "url" separated by commas; pick first URL.
		for _, part := range strings.Split(targetSummary, ",") {
			part = strings.TrimSpace(part)
			fields := strings.Fields(part)
			for _, f := range fields {
				if strings.Contains(f, "://") {
					rawURL = f
					break
				}
			}
			if rawURL != "" {
				break
			}
		}
	}
	if body != "" && method == "" {
		method = "POST"
	}
	if method == "" && (strings.Contains(name, "browser") || strings.Contains(name, "navigate")) {
		method = "GET"
	}
	return rawURL, method, body
}

func parseCurl(cmd, method, body string) (string, string, string) {
	fields := strings.Fields(cmd)
	for i := 0; i < len(fields); i++ {
		f := strings.Trim(fields[i], "'\"")
		switch {
		case f == "-X" || f == "--request":
			if i+1 < len(fields) {
				method = strings.ToUpper(strings.Trim(fields[i+1], "'\""))
				i++
			}
		case strings.HasPrefix(f, "-X") && len(f) > 2:
			method = strings.ToUpper(strings.Trim(f[2:], "'\""))
		case f == "-d" || f == "--data" || f == "--data-raw" || f == "--data-binary" || f == "-F" || f == "--form":
			if i+1 < len(fields) {
				body += " " + strings.Trim(fields[i+1], "'\"")
				i++
			}
		case strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://"):
			if !isCurlOutput(fields[i]) {
				return strings.Trim(fields[i], "'\""), method, body
			}
		}
	}
	return "", method, body
}

func isCurlOutput(token string) bool {
	return strings.Contains(token, "://") && (strings.HasPrefix(token, "http://") || strings.HasPrefix(token, "https://"))
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	raw := strings.Split(p, "/")
	parts := make([]string, 0, len(raw))
	for _, part := range raw {
		switch {
		case part == "" || part == ".":
			continue
		case part == "..":
			parts = append(parts, "{traversal}")
		case reUUID.MatchString(part), reNumber.MatchString(part), reHexID.MatchString(part):
			parts = append(parts, "{id}")
		case strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}"):
			parts = append(parts, "{id}")
		default:
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func stringField(obj map[string]any, key string) string {
	v, ok := obj[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		b, err := json.Marshal(x)
		if err == nil {
			return string(b)
		}
		return ""
	}
}

func hasField(obj map[string]any, key string) bool {
	v, ok := obj[key]
	if !ok || v == nil {
		return false
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s) != ""
	}
	return true
}

func hasKey(obj map[string]any, key string) bool { return hasField(obj, key) || hasNestedKey(obj, key) }

func hasNestedKey(obj map[string]any, key string) bool {
	for _, v := range obj {
		switch x := v.(type) {
		case map[string]any:
			if hasKey(x, key) {
				return true
			}
		case string:
			if strings.Contains(strings.ToLower(x), key) {
				return true
			}
		}
	}
	return false
}

func hasURLValue(obj map[string]any) bool {
	for k, v := range obj {
		if !strings.Contains(strings.ToLower(k), "url") && !strings.Contains(strings.ToLower(k), "uri") &&
			!strings.Contains(strings.ToLower(k), "target") {
			continue
		}
		if s, ok := v.(string); ok && (strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")) && k != "url" && k != "target" {
			return true
		}
	}
	for _, k := range []string{"body", "data", "payload", "form"} {
		if s := strings.ToLower(stringField(obj, k)); strings.Contains(s, "http://") || strings.Contains(s, "https://") {
			return true
		}
	}
	return false
}

func looksLikeSSRFParam(rawQuery, body string) bool {
	text := strings.ToLower(rawQuery + " " + body)
	for _, key := range []string{"url=", "uri=", "callback=", "webhook=", "next=", "image=", "feed=", "proxy=", "dest="} {
		if idx := strings.Index(text, key); idx >= 0 {
			rest := text[idx+len(key):]
			if strings.HasPrefix(rest, "http%3a") || strings.HasPrefix(rest, "https%3a") || strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
				return true
			}
		}
	}
	return false
}

func looksLikeOpenRedirect(rawQuery, body string) bool {
	text := strings.ToLower(rawQuery + " " + body)
	for _, key := range []string{"redirect=", "next=", "return=", "return_to=", "returnto=", "callback="} {
		if idx := strings.Index(text, key); idx >= 0 {
			rest := text[idx+len(key):]
			if strings.HasPrefix(rest, "http%3a") || strings.HasPrefix(rest, "https%3a") || strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
				return true
			}
		}
	}
	return false
}

func looksLikeAuthBypass(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "alg=none") || strings.Contains(low, "\"alg\":\"none\"") ||
		strings.Contains(low, "authorization: bearer") || strings.Contains(low, "x-forwarded-for") ||
		strings.Contains(low, "x-user-id") || strings.Contains(low, "admin=true")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Summarize computes routes, classes never tried, and the least-tested route
// list for planner guidance.
func Summarize(entries []model.CoverageLedgerEntry, classes []string) model.CoverageLedgerSummary {
	if len(classes) == 0 {
		classes = model.VulnerabilityClasses
	}
	type agg struct {
		classes    map[string]bool
		identities map[string]bool
	}
	routes := map[string]*agg{}
	keyOf := func(method, p string) string { return strings.ToUpper(method) + " " + p }
	for _, e := range entries {
		method := strings.ToUpper(strings.TrimSpace(e.Method))
		if method == "" {
			method = "GET"
		}
		if e.Path == "" {
			continue
		}
		k := keyOf(method, e.Path)
		a := routes[k]
		if a == nil {
			a = &agg{classes: map[string]bool{}, identities: map[string]bool{}}
			routes[k] = a
		}
		for _, c := range e.VulnerabilityClasses {
			if c = model.CanonicalVulnClass(c); c != "" {
				a.classes[c] = true
			}
		}
		for _, id := range e.Identities {
			if id != "" {
				a.identities[id] = true
			}
		}
	}
	triedAnywhere := map[string]bool{}
	gaps := make([]model.CoverageLedgerGap, 0, len(routes))
	noClass, oneIdentity := 0, 0
	for k, a := range routes {
		parts := strings.SplitN(k, " ", 2)
		method, p := parts[0], parts[1]
		cl := make([]string, 0, len(a.classes))
		for c := range a.classes {
			cl = append(cl, c)
			triedAnywhere[c] = true
		}
		sort.Strings(cl)
		ids := make([]string, 0, len(a.identities))
		for id := range a.identities {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(cl) == 0 {
			noClass++
		}
		if len(ids) <= 1 {
			oneIdentity++
		}
		gaps = append(gaps, model.CoverageLedgerGap{
			Method: method, Path: p, Classes: cl, Identities: ids, StateChange: mutationMethod[method],
		})
	}
	sort.SliceStable(gaps, func(i, j int) bool {
		if len(gaps[i].Classes) != len(gaps[j].Classes) {
			return len(gaps[i].Classes) < len(gaps[j].Classes)
		}
		if gaps[i].StateChange != gaps[j].StateChange {
			return gaps[i].StateChange
		}
		if len(gaps[i].Identities) != len(gaps[j].Identities) {
			return len(gaps[i].Identities) < len(gaps[j].Identities)
		}
		if gaps[i].Path != gaps[j].Path {
			return gaps[i].Path < gaps[j].Path
		}
		return gaps[i].Method < gaps[j].Method
	})
	never := []string{}
	for _, c := range classes {
		cc := model.CanonicalVulnClass(c)
		if cc == "" {
			cc = c
		}
		if !triedAnywhere[cc] {
			never = append(never, c)
		}
	}
	out := model.CoverageLedgerSummary{
		Entries: len(entries), Routes: len(routes), ClassesNeverTried: never,
		RoutesWithNoClass: noClass, RoutesOneIdentity: oneIdentity,
	}
	if len(gaps) > 30 {
		out.LeastTested = gaps[:30]
	} else {
		out.LeastTested = gaps
	}
	out.Text = SummaryText(out, gaps)
	return out
}

// SummaryText renders the gaps as a compact planner instruction block.
func SummaryText(s model.CoverageLedgerSummary, gaps []model.CoverageLedgerGap) string {
	if s.Routes == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Command-derived coverage so far: ")
	b.WriteString(itoa(s.Routes))
	b.WriteString(" routes from ")
	b.WriteString(itoa(s.Entries))
	b.WriteString(" observed commands. The least tested routes:\n")
	limit := 20
	if len(gaps) < limit {
		limit = len(gaps)
	}
	for _, g := range gaps[:limit] {
		b.WriteString("- ")
		b.WriteString(g.Method)
		b.WriteString(" ")
		b.WriteString(g.Path)
		b.WriteString(": tried ")
		if len(g.Classes) == 0 {
			b.WriteString("nothing")
		} else {
			b.WriteString(strings.Join(g.Classes, ", "))
		}
		b.WriteString("; sent as ")
		if len(g.Identities) == 0 {
			b.WriteString("unknown")
		} else {
			b.WriteString(strings.Join(g.Identities, ", "))
		}
		b.WriteString("\n")
	}
	if len(s.ClassesNeverTried) > 0 {
		b.WriteString("Attack classes not yet tried on any route: ")
		b.WriteString(strings.Join(s.ClassesNeverTried, ", "))
		b.WriteString(".\n")
	}
	b.WriteString("Work through these gaps: try the classes that fit each route's inputs and that you have not tried there, and repeat requests with no credentials and as a second identity. Do not spend time on routes/classes already covered.")
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
