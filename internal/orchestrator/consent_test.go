package orchestrator

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/scope"
)

func TestEngagementConsentValid(t *testing.T) {
	rules := json.RawMessage(`{"allowed_domains":["app.example.com"],"allowed_schemes":["https"]}`)
	hash := scope.HashRules(rules)
	eng := &model.Engagement{ScopeRules: rules, AuthorizationConfirmed: true, AuthorizationScopeHash: hash}
	if !engagementConsentValid(eng) {
		t.Fatal("valid consent rejected")
	}
	if engagementConsentValid(nil) {
		t.Fatal("nil engagement accepted")
	}
	eng.AuthorizationConfirmed = false
	if engagementConsentValid(eng) {
		t.Fatal("unconfirmed engagement accepted")
	}
	eng.AuthorizationConfirmed = true
	eng.AuthorizationScopeHash = strings.Repeat("0", 64)
	if engagementConsentValid(eng) {
		t.Fatal("stale scope hash accepted")
	}
	eng.AuthorizationScopeHash = ""
	if engagementConsentValid(eng) {
		t.Fatal("empty scope hash accepted")
	}
}

func TestKnownIssueTargetAllowedFailsClosed(t *testing.T) {
	valid := &model.Engagement{ScopeRules: json.RawMessage(`{"allowed_domains":["app.example.com"],"allowed_schemes":["https"]}`)}
	if err := knownIssueTargetAllowed(valid, "https://app.example.com/search"); err != nil {
		t.Fatalf("valid target rejected: %v", err)
	}
	if err := knownIssueTargetAllowed(valid, "https://evil.example.net/search"); err == nil {
		t.Fatal("out-of-scope target accepted")
	}
	invalid := &model.Engagement{ScopeRules: json.RawMessage(`{"allowed_domains":`)}
	err := knownIssueTargetAllowed(invalid, "https://app.example.com/search")
	if err == nil || !strings.Contains(err.Error(), "scope is invalid") {
		t.Fatalf("invalid scope error = %v, want fail-closed scope error", err)
	}
	if err := knownIssueTargetAllowed(nil, "https://app.example.com/"); err == nil {
		t.Fatal("nil engagement accepted")
	}
}
