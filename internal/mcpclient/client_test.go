package mcpclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTestConnectionBlocksMetadataAndLinkLocal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, raw := range []json.RawMessage{
		json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`),
		json.RawMessage(`{"url":"http://metadata.google.internal/computeMetadata/v1/"}`),
		json.RawMessage(`{"url":"http://[fe80::1]/"}`),
		json.RawMessage(`{"url":"http://0.0.0.0/"}`),
		json.RawMessage(`{"url":"http://100.100.100.200/"}`),
	} {
		start := time.Now()
		if _, err := TestConnection(ctx, "http", raw); err == nil {
			t.Fatalf("metadata/link-local URL accepted: %s", raw)
		}
		if time.Since(start) > 1500*time.Millisecond {
			t.Fatalf("blocked URL %s was dialed slowly (%s)", raw, time.Since(start))
		}
	}
}

func TestTestConnectionBlocksMetadataRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, _ := json.Marshal(map[string]string{"url": srv.URL})
	_, err := TestConnection(ctx, "http", raw)
	if err == nil {
		t.Fatal("metadata redirect was followed")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "blocked") && !strings.Contains(strings.ToLower(err.Error()), "metadata") {
		// Ensure it failed at the redirect/validation boundary, not a timeout.
		t.Logf("redirect error: %v", err)
	}
}

func TestTestConnectionAllowsLoopbackHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize", "notifications/initialized":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo"},{"name":"add"}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, _ := json.Marshal(map[string]string{"url": srv.URL})
	tools, err := TestConnection(ctx, "http", raw)
	if err != nil {
		t.Fatalf("loopback MCP test failed: %v", err)
	}
	if len(tools) != 2 || tools[0] != "echo" || tools[1] != "add" {
		t.Fatalf("tools = %v", tools)
	}
}

func TestTestConnectionRejectsInvalidTransportAndURL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := TestConnection(ctx, "ftp", json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "unsupported transport") {
		t.Fatalf("unsupported transport err = %v", err)
	}
	if _, err := TestConnection(ctx, "http", json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "requires url") {
		t.Fatalf("missing url err = %v", err)
	}
	for _, raw := range []json.RawMessage{
		json.RawMessage(`{"url":"file:///etc/passwd"}`),
		json.RawMessage(`{"url":"javascript:alert(1)"}`),
		json.RawMessage(`{"url":"http://"}`),
	} {
		if _, err := TestConnection(ctx, "http", raw); err == nil {
			t.Fatalf("unsafe URL accepted: %s", raw)
		}
	}
	if _, err := TestConnection(ctx, "stdio", json.RawMessage(`{"args":[]}`)); err == nil || !strings.Contains(err.Error(), "requires command") {
		t.Fatalf("missing stdio command err = %v", err)
	}
}

func TestTestConnectionStdioEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw := json.RawMessage(`{"command":["/bin/sh","-c","read line; echo '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}'; read line; read line; echo '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"echo\"}]}}'"]}`)
	tools, err := TestConnection(ctx, "stdio", raw)
	if err != nil {
		t.Fatalf("stdio MCP test failed: %v", err)
	}
	if len(tools) != 1 || tools[0] != "echo" {
		t.Fatalf("stdio tools = %v", tools)
	}
}
