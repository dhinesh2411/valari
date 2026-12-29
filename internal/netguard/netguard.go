// Package netguard provides the shared SSRF guard used by provider and MCP
// connection tests. It blocks metadata hostnames and link-local, multicast and
// unspecified addresses while still allowing loopback and RFC1918 relays.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked is returned when a host or resolved address is not allowed.
var ErrBlocked = errors.New("blocked network address")

var metadataHosts = map[string]bool{
	"metadata":                   true,
	"metadata.google.internal":   true,
	"metadata.azure.com":         true,
	"instance-data":              true,
	"instance-data.ec2.internal": true,
	"metadata.aws.internal":      true,
	"metadata.tencentyun.com":    true,
	"metadata.aliyun.com":        true,
}

// IsBlockedIP reports whether addr is a link-local, multicast, unspecified or
// known cloud-metadata address. Loopback and private relay ranges are allowed.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	// Known cloud metadata endpoints that sit outside link-local ranges.
	return addr == netip.MustParseAddr("100.100.100.200") || addr == netip.MustParseAddr("fd00:ec2::254")
}

func metadataHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return metadataHosts[h]
}

// IsBlockedHost reports whether a literal host or metadata hostname is blocked.
// It does not resolve DNS.
func IsBlockedHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return true
	}
	if metadataHost(h) {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return IsBlockedIP(addr)
	}
	return false
}

// ValidateURL parses and validates an HTTP(S) URL against the SSRF rules. It
// checks scheme, metadata hostnames and literal IPs; the returned HTTP client
// additionally resolves DNS and blocks disallowed resolved addresses at dial
// time (preventing DNS rebinding and redirect bypasses).
func ValidateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("URL must use http or https")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("URL has no host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL must not contain credentials")
	}
	if metadataHost(host) {
		return nil, fmt.Errorf("%w: metadata host %q", ErrBlocked, host)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && IsBlockedIP(addr) {
		return nil, fmt.Errorf("%w: address %s", ErrBlocked, addr)
	}
	return u, nil
}

// IsBlockedDialAddress checks a net.Dialer address of the form host:port.
func IsBlockedDialAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return true
	}
	return IsBlockedHost(host)
}

// DialContext resolves the hostname, rejects any blocked resolved address, and
// dials a checked IP with a net.Dialer.Control re-check (fail closed on DNS
// rebinding).
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address: %w", err)
	}
	host = strings.Trim(host, "[]")
	if metadataHost(host) {
		return nil, fmt.Errorf("%w: metadata host %q", ErrBlocked, host)
	}
	var ips []netip.Addr
	if addr, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{addr}
	} else {
		resolved, rerr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if rerr != nil {
			return nil, rerr
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("no addresses resolved for %q", host)
		}
		for _, r := range resolved {
			addr, ok := netip.AddrFromSlice(r.IP)
			if !ok {
				return nil, fmt.Errorf("%w: unparseable address", ErrBlocked)
			}
			ips = append(ips, addr)
		}
	}
	for _, addr := range ips {
		if IsBlockedIP(addr) {
			return nil, fmt.Errorf("%w: resolved address %s", ErrBlocked, addr)
		}
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if IsBlockedDialAddress(address) {
				return fmt.Errorf("%w: %s", ErrBlocked, address)
			}
			return nil
		},
	}
	var lastErr error
	for _, addr := range ips {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

// NewSafeClient returns an HTTP client with the SSRF-safe dialer and redirect
// validation. maxRedirects <= 0 defaults to 3.
func NewSafeClient(timeout time.Duration, maxRedirects int) *http.Client {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	if maxRedirects <= 0 {
		maxRedirects = 3
	}
	transport := &http.Transport{
		// Disable environment proxies: a proxy would resolve/dial the target
		// outside our dialer and bypass the address checks.
		Proxy:                 nil,
		DialContext:           DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			if _, err := ValidateURL(req.URL.String()); err != nil {
				return err
			}
			if len(via) > 0 {
				prev := via[len(via)-1].URL
				if prev.Scheme == "https" && req.URL.Scheme == "http" {
					return errors.New("refusing HTTPS to HTTP redirect")
				}
				if !strings.EqualFold(prev.Hostname(), req.URL.Hostname()) {
					for _, h := range []string{"Authorization", "Cookie", "X-Api-Key", "x-api-key"} {
						req.Header.Del(h)
					}
				}
			}
			return nil
		},
	}
}
