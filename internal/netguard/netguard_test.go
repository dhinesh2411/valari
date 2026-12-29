package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestValidateURLBlocksMetadataAndLinkLocal(t *testing.T) {
	blocked := []string{
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://metadata/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/",
		"http://0.0.0.0/",
		"http://[::]/",
		"http://[ff02::1]/",
		"http://100.100.100.200/",
		"http://[fd00:ec2::254]/",
		"ftp://example.com/",
		"http://user:pass@example.com/",
	}
	for _, raw := range blocked {
		if _, err := ValidateURL(raw); err == nil {
			t.Errorf("ValidateURL(%q) accepted, want blocked", raw)
		}
	}
	allowed := []string{
		"http://127.0.0.1:11434/v1",
		"http://localhost:8080/models",
		"http://10.20.30.40/v1",
		"http://192.168.1.10:1234/v1",
		"https://api.example.com/v1",
		"http://[::1]:8080/v1",
	}
	for _, raw := range allowed {
		if _, err := ValidateURL(raw); err != nil {
			t.Errorf("ValidateURL(%q) rejected: %v", raw, err)
		}
	}
}

func TestIsBlockedIP(t *testing.T) {
	for _, s := range []string{"169.254.1.2", "fe80::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "100.100.100.200", "fd00:ec2::254"} {
		if !IsBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("IsBlockedIP(%s)=false want true", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "8.8.8.8", "::1"} {
		if IsBlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("IsBlockedIP(%s)=true want false", s)
		}
	}
}

func TestSafeClientAllowsLoopbackAndBlocksMetadataRedirect(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer okSrv.Close()
	client := NewSafeClient(3*time.Second, 3)
	resp, err := client.Get(okSrv.URL)
	if err != nil {
		t.Fatalf("loopback GET failed: %v", err)
	}
	resp.Body.Close()

	// Redirect to the metadata IP must fail in CheckRedirect without dialing.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()
	_, err = client.Get(redir.URL + "/x")
	if err == nil {
		t.Fatal("redirect to metadata IP was followed")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "blocked") && !strings.Contains(strings.ToLower(err.Error()), "metadata") {
		t.Logf("redirect error: %v", err)
	}

	// Direct metadata URL is rejected before any dial.
	if _, err := client.Get("http://metadata.google.internal/"); err == nil {
		t.Fatal("metadata hostname request succeeded")
	}
}

func TestDialContextBlocksLiteralAndHostileResolution(t *testing.T) {
	if _, err := DialContext(context.Background(), "tcp", "169.254.169.254:80"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("metadata dial error = %v, want ErrBlocked", err)
	}
	if _, err := DialContext(context.Background(), "tcp", "metadata.google.internal:80"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("metadata host dial error = %v, want ErrBlocked", err)
	}
}
