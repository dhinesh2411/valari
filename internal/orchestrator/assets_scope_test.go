package orchestrator

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dhinesh2411/valari/internal/scope"
)

func TestDiscoveredAssetInScope(t *testing.T) {
	rules, _ := json.Marshal(map[string]any{
		"allowed_domains":       []string{"app.example.com", "*.sub.example.com"},
		"allowed_cidrs":         []string{"10.20.30.0/24"},
		"allowed_ports":         []int{443},
		"allowed_schemes":       []string{"https"},
		"denied_domains":        []string{"admin.sub.example.com"},
		"allowed_path_prefixes": []string{},
		"denied_path_prefixes":  []string{"/admin"},
	})
	engine, err := scope.Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		typ, value string
		want       bool
	}{
		{"domain", "app.example.com", true},
		{"subdomain", "a.sub.example.com", true},
		{"subdomain", "admin.sub.example.com", false},
		{"domain", "evil.example.net", false},
		{"ip", "10.20.30.40", true},
		{"ip", "192.168.1.10", false},
		{"service", "https://app.example.com", true},
		{"service", "https://evil.example.net", false},
		{"endpoint", "https://app.example.com/api/users", true},
		{"endpoint", "https://app.example.com/admin/panel", false},
		{"endpoint", "http://app.example.com/api/users", false}, // http not allowed
		{"endpoint", "https://app.example.com:8443/x", false},   // port not allowed
	}
	for _, tc := range cases {
		if got := discoveredAssetInScope(engine, tc.typ, tc.value); got != tc.want {
			t.Errorf("discoveredAssetInScope(%q,%q)=%v want %v", tc.typ, tc.value, got, tc.want)
		}
	}
	if discoveredAssetInScope(nil, "domain", "app.example.com") {
		t.Fatal("nil scope engine allowed an asset")
	}
}

func TestNormalizeNewAsset(t *testing.T) {
	cases := []struct {
		typ, value, want string
		ok               bool
	}{
		{"domain", " App.Example.COM. ", "app.example.com", true},
		{"subdomain", "a.sub.example.com", "a.sub.example.com", true},
		{"ip", "[2001:db8::1]", "2001:db8::1", true},
		{"ip", "not-an-ip", "", false},
		{"domain", "bad host", "", false},
		{"service", "https://app.example.com", "https://app.example.com", true},
		{"endpoint", "https://app.example.com/api/users", "https://app.example.com/api/users", true},
		{"unknown", "x", "", false},
		{"domain", "", "", false},
		{"domain", strings.Repeat("a", 2049), "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeNewAsset(tc.typ, tc.value)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeNewAsset(%q,%q)=(%q,%v) want (%q,%v)", tc.typ, tc.value, got, ok, tc.want, tc.ok)
		}
	}
}
