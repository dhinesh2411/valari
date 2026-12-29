package coverage

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dhinesh2411/valari/internal/model"
)

func TestObserveHTTPRequestInfersRouteAndClass(t *testing.T) {
	input, _ := json.Marshal(map[string]any{
		"method":              "POST",
		"url":                 "https://app.example.com/api/users/42?q=1",
		"body":                `{"name":"' OR 1=1--"}`,
		"vulnerability_class": "sqli",
	})
	obs, ok := Observe("valari_http_request", input, "")
	if !ok {
		t.Fatal("expected observation")
	}
	if obs.Method != "POST" || obs.Path != "/api/users/{id}" {
		t.Fatalf("route = %s %s", obs.Method, obs.Path)
	}
	if len(obs.Classes) == 0 || obs.Classes[0] != "SQLi" {
		t.Fatalf("classes = %v", obs.Classes)
	}
	if len(obs.Identities) != 1 || obs.Identities[0] != "anonymous" {
		t.Fatalf("identities = %v", obs.Identities)
	}
}

func TestObserveCommandAndPrincipal(t *testing.T) {
	input, _ := json.Marshal(map[string]any{
		"command":      "curl -s -X PUT 'https://app.example.com/files/../../etc/passwd' -H 'Cookie: x'",
		"principal_id": "11111111-1111-1111-1111-111111111111",
	})
	obs, ok := Observe("valari_run_command", input, "")
	if !ok {
		t.Fatal("expected observation")
	}
	if obs.Method != "PUT" || !strings.Contains(obs.Path, "{traversal}") {
		t.Fatalf("route = %s %s", obs.Method, obs.Path)
	}
	if len(obs.Classes) == 0 || obs.Classes[0] != "path_traversal" {
		t.Fatalf("classes = %v", obs.Classes)
	}
	if !strings.Contains(obs.Identities[0], "principal:") {
		t.Fatalf("identities = %v", obs.Identities)
	}
}

func TestSummarizeGaps(t *testing.T) {
	entries := []model.CoverageLedgerEntry{
		{Method: "GET", Path: "/a", VulnerabilityClasses: []string{"SQLi"}, Identities: []string{"anonymous"}},
		{Method: "POST", Path: "/b", VulnerabilityClasses: []string{}, Identities: []string{"anonymous"}},
	}
	s := Summarize(entries, []string{"SQLi", "XSS", "IDOR"})
	if s.Routes != 2 || s.RoutesWithNoClass != 1 || s.RoutesOneIdentity != 2 {
		t.Fatalf("summary = %+v", s)
	}
	if len(s.ClassesNeverTried) != 2 {
		t.Fatalf("never tried = %v", s.ClassesNeverTried)
	}
	if s.LeastTested[0].Path != "/b" || !s.LeastTested[0].StateChange {
		t.Fatalf("least tested order = %+v", s.LeastTested)
	}
	if !strings.Contains(s.Text, "Attack classes not yet tried") {
		t.Fatalf("text = %s", s.Text)
	}
}
