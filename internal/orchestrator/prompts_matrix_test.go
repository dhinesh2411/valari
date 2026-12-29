package orchestrator

import (
	"strings"
	"testing"

	"github.com/dhinesh2411/valari/internal/store"
)

func TestPlannerPromptIncludesMatrix(t *testing.T) {
	matrix := coverageMatrixBlock(store.CoverageMatrixSummary{
		Total: 4, Tested: 1, Untested: 3,
		TopUntested: []store.CoverageMatrixRow{{
			Host: "app.example.com", Method: "GET", Path: "/api/users",
			VulnerabilityClass: "IDOR", PrincipalName: "user-a",
		}},
	})
	prompt := plannerInstruction(1, "find IDOR", `{}`, "assets", "facts", "intents", 2, "steer", "coverage", matrix, "Prior engagement memory: IDOR on /api/users", "GET https://app.example.com/api/users", "commands coverage", "- injection: 1", "- [note] shared")
	for _, want := range []string{"Untested endpoint matrix", "Top untested", "GET app.example.com/api/users [IDOR] principal=user-a", "do not repeat", "Prior engagement memory", "Recon route inventory", "GET https://app.example.com/api/users", "Command-derived coverage gaps", "commands coverage", "Attack family mix", "- injection: 1", "Shared worker notes", "- [note] shared"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("planner prompt missing %q:\n%s", want, prompt)
		}
	}
}

func TestWorkerPromptIncludesFamilyNotesAndGaps(t *testing.T) {
	prompt := workerInstruction("goal", "test /api/users", "node-1", "access_control", "assets", "facts",
		"- [hint] shared discovery", "GET /api/users", "existing findings", "commands coverage gaps", 1000, 10)
	for _, want := range []string{"Attack family: access_control", "FAMILY PLAYBOOK", "IDOR/BOLA", "SHARED WORKER NOTES", "shared discovery", "RECON ROUTES", "EXISTING FINDINGS", "COMMAND-DERIVED COVERAGE GAPS", "valari_share_note"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("worker prompt missing %q:\n%s", want, prompt)
		}
	}
	for in, want := range map[string]string{
		"validate idor on /api/orders/7": "access_control",
		"test reflected xss in search":   "client_side",
		"ssrf through image url":         "ssrf_files",
		"jwt alg none auth bypass":       "auth_session",
		"coupon stacking business logic": "business_logic",
		"swagger config exposure":        "info_exposure",
		"sql injection in filter":        "injection",
		"":                               "other",
	} {
		if got := NormalizeAttackFamily("", in); got != want {
			t.Errorf("NormalizeAttackFamily(%q)=%q want %q", in, got, want)
		}
	}
}

func TestWorkerPromptHasNoRemovedTools(t *testing.T) {
	for _, bad := range []string{"valari_vuln_probe", "valari_default_creds", "valari_jwt"} {
		if strings.Contains(workerSystem, bad) {
			t.Errorf("workerSystem still references removed tool %q", bad)
		}
	}
	for _, want := range []string{"valari_http_request", "valari_share_note", "valari_verify_finding"} {
		if !strings.Contains(workerSystem, want) {
			t.Errorf("workerSystem missing expected tool %q", want)
		}
	}
}
