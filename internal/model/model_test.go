package model

import "testing"

func TestCanonicalVulnClass(t *testing.T) {
	cases := map[string]string{
		"IDOR":                               "IDOR",
		"idor":                               "IDOR",
		"object-level authorization":         "IDOR",
		"bola":                               "IDOR",
		"BFLA":                               "BFLA",
		"function-level authorization":       "BFLA",
		"SQLi":                               "SQLi",
		"sql injection":                      "SQLi",
		"XSS":                                "XSS",
		"reflected cross-site scripting":     "XSS",
		"SSRF":                               "SSRF",
		"server-side request forgery":        "SSRF",
		"business logic":                     "business_logic",
		"business_logic":                     "business_logic",
		"auth bypass":                        "auth_bypass",
		"JWT":                                "auth_bypass",
		"mass assignment":                    "auth_bypass",
		"CORS misconfiguration":              "auth_bypass",
		"subdomain takeover":                 "auth_bypass",
		"default credentials":                "auth_bypass",
		"weak password":                      "auth_bypass",
		"session management":                 "auth_bypass",
		"path-traversal":                     "path_traversal",
		"path traversal":                     "path_traversal",
		"LFI":                                "path_traversal",
		"arbitrary file write":               "arbitrary_file_write",
		"file_upload":                        "file_upload",
		"unrestricted upload":                "file_upload",
		"RCE":                                "command_injection",
		"os command injection":               "command_injection",
		"info disclosure":                    "information_disclosure",
		"sensitive data exposure":            "information_disclosure",
		"xml external entity":                "XXE",
		"XXE":                                "XXE",
		"CSRF":                               "CSRF",
		"open redirect":                      "open_redirect",
		"SSTI":                               "SSTI",
		"server-side template injection":     "SSTI",
		"nosql injection":                    "NoSQLi",
		"ldap injection":                     "LDAP_injection",
		"race condition":                     "race_condition",
		"HTTP smuggling":                     "injection_other",
		"cache poisoning":                    "injection_other",
		"prompt injection":                   "injection_other",
		"graphql":                            "injection_other",
		"misconfiguration":                   "information_disclosure",
		"injection_other":                    "injection_other",
		"not-a-real-classification-and-more": "",
		"":                                   "",
		"   ":                                "",
	}
	for raw, want := range cases {
		if got := CanonicalVulnClass(raw); got != want {
			t.Errorf("CanonicalVulnClass(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCoverageClassesAndContains(t *testing.T) {
	if !Contains(VulnerabilityClasses, "IDOR") || Contains(VulnerabilityClasses, "nope") {
		t.Fatal("Contains mismatch")
	}
	if len(CoverageClasses("quick")) != 6 {
		t.Fatalf("quick classes = %v", CoverageClasses("quick"))
	}
	if len(CoverageClasses("standard")) != 12 {
		t.Fatalf("standard classes = %v", CoverageClasses("standard"))
	}
	if len(CoverageClasses("deep")) != len(VulnerabilityClasses) {
		t.Fatalf("deep classes = %d want %d", len(CoverageClasses("deep")), len(VulnerabilityClasses))
	}
	if len(CoverageClasses("unknown-profile")) != len(CoverageClasses("standard")) {
		t.Fatal("unknown profile should fall back to standard")
	}
	// Mutating the returned slice must not corrupt the package-level class list.
	deep := CoverageClasses("deep")
	deep[0] = "MUTATED"
	if VulnerabilityClasses[0] == "MUTATED" {
		t.Fatal("CoverageClasses returned the package slice directly")
	}
}

func TestNormalizeApprovalMode(t *testing.T) {
	cases := map[string]string{
		"":                "semi",
		"semi":            "semi",
		"semi-human":      "semi",
		"semi automatic":  "semi",
		"manual":          "manual",
		"HUMAN":           "manual",
		"hitl":            "manual",
		"auto":            "auto",
		"full-auto":       "auto",
		"FULL_AUTO":       "auto",
		"autonomous":      "auto",
		"  no-approval  ": "auto",
		"not-a-real-mode": "",
	}
	for raw, want := range cases {
		got, ok := NormalizeApprovalMode(raw)
		if got != want || ok != (want != "") {
			t.Errorf("NormalizeApprovalMode(%q) = (%q,%v), want (%q,%v)", raw, got, ok, want, want != "")
		}
	}
}

func TestEnumTablesNonEmptyAndUnique(t *testing.T) {
	tables := map[string][]string{
		"asset_types": AssetTypes, "node_types": NodeTypes, "severities": Severities,
		"task_statuses": TaskStatuses, "agent_roles": AgentRoles, "user_roles": UserRoles,
		"approval_modes": ApprovalModes, "mcp_transports": MCPTransports,
		"vulnerability_classes": VulnerabilityClasses, "attack_families": AttackFamilies,
	}
	for name, vals := range tables {
		if len(vals) == 0 {
			t.Errorf("%s enum is empty", name)
		}
		seen := map[string]bool{}
		for _, v := range vals {
			if v == "" {
				t.Errorf("%s contains empty value", name)
			}
			if seen[v] {
				t.Errorf("%s contains duplicate %q", name, v)
			}
			seen[v] = true
		}
	}
}
