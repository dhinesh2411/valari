package egressproxy

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProxyAllowsScopedHostAddsMarkerAndBlocksOtherHosts(t *testing.T) {
	var gotMarker string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMarker = r.Header.Get(MarkerHeader)
		_, _ = io.WriteString(w, "hello from upstream")
	}))
	defer upstream.Close()
	up := strings.TrimPrefix(upstream.URL, "http://")
	host, portText, _ := net.SplitHostPort(up)
	portNum, _ := strconv.Atoi(portText)

	var logs bytes.Buffer
	p := New(Config{
		Scope: []string{up, "*.example.com"}, EngagementID: "11111111-2222-3333-4444-555555555555",
		AllowPrivate: true, MaxRPS: 1000, Logger: log.New(&logs, "", 0),
	})
	srv := httptest.NewServer(p)
	defer srv.Close()

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(srv.URL) }}}
	req, _ := http.NewRequest("GET", upstream.URL+"/hello", nil)
	req.Header.Set(MarkerHeader, "forged-by-agent")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from upstream" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if gotMarker != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("marker header = %q", gotMarker)
	}
	// Out-of-scope host blocked.
	req2, _ := http.NewRequest("GET", "http://example.com/outside", nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope status = %d", resp2.StatusCode)
	}
	if logs.Len() == 0 || !strings.Contains(logs.String(), "blocked=true") {
		t.Fatalf("expected blocked audit log: %s", logs.String())
	}
	// HostAllowed checks wildcard/ports and rejects bare wildcards.
	if !p.HostAllowed("api.example.com", 443) {
		t.Fatal("wildcard should allow subdomain")
	}
	if p.HostAllowed(host, portNum) == false {
		t.Fatal("exact host:port should match")
	}
}

func TestProxyBlocksInternalAddressesUnlessAllowed(t *testing.T) {
	p := New(Config{Scope: []string{"localhost:80", "127.0.0.1:80"}})
	req := httptest.NewRequest("GET", "http://127.0.0.1:80/", nil)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "internal") {
		t.Fatalf("internal target = %d %s", rec.Code, rec.Body.String())
	}
}

func TestProxyConnectBlocksOutOfScope(t *testing.T) {
	p := New(Config{Scope: []string{"allowed.example.com:443"}, EngagementID: "e", AllowPrivate: true})
	// GET http? Use raw CONNECT to httptest server.
	srv := httptest.NewServer(p)
	defer srv.Close()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(srv.URL, "http://"), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n")
	br := bufio.NewReader(conn)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "403") {
		t.Fatalf("CONNECT out-of-scope response = %q", line)
	}
}
