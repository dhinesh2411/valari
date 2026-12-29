package toolcall

import (
	"net"
	"net/netip"
	"strings"
)

// DangerousExternalFlags returns argv flags that redirect egress (proxy /
// redirect / DNS override) or load opaque target/request/config lists. A
// registry tool invocation carrying any of these must not be auto-approved:
// its real destination cannot be verified statically.
func DangerousExternalFlags(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(flag string) {
		if flag != "" && !seen[flag] {
			seen[flag] = true
			out = append(out, flag)
		}
	}
	for _, raw := range args {
		tok := strings.TrimSpace(raw)
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		flag := tok
		if i := strings.IndexByte(flag, '='); i > 0 {
			flag = flag[:i]
		}
		lower := strings.ToLower(flag)
		if dangerousArgFlags[lower] {
			add(flag)
			continue
		}
		// Joined short flag forms such as -xhttp://... or -l/tmp/list.
		for _, short := range []string{"-x", "-l", "-r", "-f"} {
			if strings.HasPrefix(lower, short) && len(flag) > len(short) {
				add(short)
				break
			}
		}
	}
	return out
}

var dangerousArgFlags = map[string]bool{
	// Proxy / egress overrides.
	"-x": true, "--proxy": true, "-proxy": true, "--proxy-url": true,
	"--socks": true, "--socks4": true, "--socks4a": true, "--socks5": true,
	"--socks5-hostname": true, "--http-proxy": true, "--https-proxy": true,
	"--request-proxy": true, "--preflight-proxy": true, "--proxy-server": true,
	"--unix-socket": true, "--interface": true, "--resolve": true, "--connect-to": true,
	"--dns-server": true, "--resolver": true, "-resolver": true, "--custom-dns": true,
	// Redirect overrides.
	"-l": true, "--location": true, "--follow-redirects": true, "-follow-redirects": true,
	"--follow-redirect": true, "-follow-redirect": true, "--follow-location": true,
	"--redirect": true, "-redirect": true, "--redirects": true, "-redirects": true,
	"--max-redirects": true, "--max-redirs": true,
	"--follow-host-redirects": true, "--follow": true,
	// Opaque target / request / config list files.
	"-il": true, "--input-file": true, "--inputfile": true, "--targets-file": true,
	"--target-file": true, "--targets": true, "-targets": true, "--targets-list": true,
	"--list": true, "-list": true, "--list-file": true, "--url-file": true, "-uf": true,
	"--request-file": true, "--req-file": true, "-request-file": true, "--raw-request": true,
	"--request": true, "-r": true, "--config": true, "-config": true, "--config-file": true,
	"-configfile": true, "--header-file": true, "--cookie-file": true, "--auth-file": true,
	"--burp": true, "--burp-file": true, "--resume": true, "--resume-from": true,
	"-f": true, "--file": true, "--files": true,
}

// skipValueFlags are flags whose following argument is data/header/cookie or
// a file path that must not be scanned as a target. -d is handled separately
// because some registry tools (subfinder/amass/paramspider/urlfinder) use -d
// for a domain target.
var skipValueFlags = map[string]bool{
	"-h": true, "--header": true, "--headers": true, "-headers": true,
	"--data": true, "--data-raw": true, "--data-binary": true, "--data-ascii": true,
	"--data-urlencode": true, "-f": true, "--form": true, "--form-string": true,
	"-b": true, "--cookie": true, "--cookie-jar": true,
	"--body": true, "--json": true, "--payload": true,
	"-w": true, "--wordlist": true, "-o": true, "--output": true, "--output-file": true,
	"-out": true, "-of": true, "--out": true, "--config": true, "-config": true,
	"--config-file": true, "-configfile": true, "--header-file": true,
	"--cookie-file": true, "--auth-file": true,
}

func collectArgsFromValue(v any, depth int, out *[]string) {
	if depth > 6 || v == nil {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			lk := strings.ToLower(k)
			if lk == "args" || lk == "extra_args" || lk == "arguments" {
				switch a := child.(type) {
				case []any:
					for _, item := range a {
						if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
							*out = append(*out, s)
						}
					}
				case string:
					if strings.TrimSpace(a) != "" {
						*out = append(*out, Tokenize(a)...)
					}
				}
				continue
			}
			if skipKeys[lk] {
				continue
			}
			collectArgsFromValue(child, depth+1, out)
		}
	case []any:
		for _, child := range x {
			collectArgsFromValue(child, depth+1, out)
		}
	}
}

// extractArgsTargets scans registry argv conservatively: URLs and bare
// host/IP/host:port values are candidates; headers, payloads, wordlists and
// file paths are ignored, and flag values are interpreted according to the
// flag. The tool name lets -d mean a domain for domain-oriented tools while
// remaining a data flag for HTTP/fuzz tools.
func extractArgsTargets(toolName string, args []string) []string {
	if len(args) == 0 {
		return nil
	}
	tn := strings.ToLower(strings.TrimSpace(toolName))
	domainDashD := false
	for _, marker := range []string{"subfinder", "amass", "assetfinder", "paramspider", "urlfinder", "theharvester"} {
		if strings.Contains(tn, marker) {
			domainDashD = true
			break
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand != "" && !seen[cand] {
			seen[cand] = true
			out = append(out, cand)
		}
	}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			flag, val, hasEq := splitFlag(arg)
			lower := strings.ToLower(flag)
			if lower == "-h" || lower == "--help" || lower == "-help" {
				continue
			}
			if hasEq {
				if skipValueFlags[lower] || (lower == "-d" && !domainDashD) {
					continue
				}
				if cand := argCandidate(val); cand != "" {
					add(cand)
				}
				continue
			}
			if skipValueFlags[lower] {
				if i+1 < len(args) {
					i++
				}
				continue
			}
			if lower == "-d" && !domainDashD {
				if i+1 < len(args) {
					i++
				}
				continue
			}
			// Joined short URL/flag forms: -uhttps://..., -u=https://...
			for _, prefix := range []string{"-u", "-url", "-target", "-host", "-d"} {
				if strings.HasPrefix(strings.ToLower(arg), prefix) && len(arg) > len(prefix) {
					rest := strings.TrimPrefix(strings.TrimPrefix(arg, prefix), "=")
					if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
						add(rest)
					}
					break
				}
			}
			continue
		}
		// Positional candidate (URL / host / IP / host:port).
		if cand := argCandidate(arg); cand != "" {
			add(cand)
		}
	}
	return out
}

func splitFlag(arg string) (flag, val string, hasEq bool) {
	if i := strings.IndexByte(arg, '='); i > 0 {
		return arg[:i], arg[i+1:], true
	}
	return arg, "", false
}

func argCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`+"`"+`,;(){}<>`)
	if s == "" || strings.HasPrefix(s, "-") {
		return ""
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~") {
		return ""
	}
	if strings.Contains(s, "://") {
		return s
	}
	// Form/query-like values are data, not targets.
	if strings.ContainsAny(s, "=,&?") {
		return ""
	}
	// Bracketed IPv6 literal.
	trimmed := strings.Trim(s, "[]")
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return s
	}
	if strings.Contains(s, "/") {
		// CIDR only; other slash values are paths.
		slash := strings.LastIndexByte(s, '/')
		if slash > 0 && allDigits(s[slash+1:]) {
			if _, err := netip.ParsePrefix(s); err == nil {
				return s
			}
		}
		return ""
	}
	if strings.Contains(s, ":") {
		if host, port, err := net.SplitHostPort(s); err == nil && host != "" && allDigits(port) {
			return s
		}
		return ""
	}
	lower := strings.ToLower(s)
	if lower == "localhost" {
		return s
	}
	if strings.Contains(lower, "*") || strings.Contains(lower, "@") {
		return ""
	}
	hostForCheck := strings.TrimSuffix(lower, ".")
	if !strings.Contains(hostForCheck, ".") || hasFileExt(hostForCheck) {
		return ""
	}
	if domainRE.MatchString(hostForCheck) {
		return s
	}
	return ""
}
