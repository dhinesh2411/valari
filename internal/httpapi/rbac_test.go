package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dhinesh2411/valari/internal/model"
)

func TestRoleRouteMatrix(t *testing.T) {
	const (
		taskID    = "a2f8dac5-09b3-4f6c-8c51-1bbb1105c7d7"
		findingID = "61461081-d500-4e96-a947-27e98f939c9a"
		engID     = "38457c0a-0000-0000-0000-000000000000"
	)
	cases := []struct {
		name   string
		role   string
		method string
		path   string
		want   bool
	}{
		// admin
		{"admin users", "admin", http.MethodGet, "/api/users", true},
		{"admin rules", "admin", http.MethodPost, "/api/approval-rules", true},

		// offense
		{"offense tasks", "offense", http.MethodGet, "/api/tasks", true},
		{"offense task write", "offense", http.MethodPost, "/api/tasks", true},
		{"offense findings", "offense", http.MethodPost, "/api/findings", true},
		{"offense engagements read", "offense", http.MethodGet, "/api/engagements", true},
		{"offense report", "offense", http.MethodGet, "/api/engagements/" + engID + "/report.md", true},
		{"offense replay", "offense", http.MethodPost, "/api/evidence/" + findingID + "/replay", true},
		{"offense users denied", "offense", http.MethodGet, "/api/users", false},
		{"offense rules denied", "offense", http.MethodPost, "/api/approval-rules", false},
		{"offense audit denied", "offense", http.MethodGet, "/api/audit", false},

		// dfir
		{"dfir tasks read", "dfir", http.MethodGet, "/api/tasks", true},
		{"dfir task notes", "dfir", http.MethodPatch, "/api/tasks/" + taskID, true},
		{"dfir task start denied", "dfir", http.MethodPost, "/api/tasks/" + taskID + "/start", false},
		{"dfir finding notes", "dfir", http.MethodPatch, "/api/findings/" + findingID, true},
		{"dfir finding create denied", "dfir", http.MethodPost, "/api/findings", false},
		{"dfir rules read", "dfir", http.MethodGet, "/api/approval-rules", true},
		{"dfir rules write denied", "dfir", http.MethodPost, "/api/approval-rules", false},
		{"dfir users read", "dfir", http.MethodGet, "/api/users", true},
		{"dfir users write denied", "dfir", http.MethodPatch, "/api/users/" + taskID, false},
		{"dfir audit", "dfir", http.MethodGet, "/api/audit", true},
		{"dfir report", "dfir", http.MethodGet, "/api/engagements/" + engID + "/report.md", true},

		// blue
		{"blue findings read", "blue", http.MethodGet, "/api/findings", true},
		{"blue finding detected", "blue", http.MethodPatch, "/api/findings/" + findingID, true},
		{"blue evidence read", "blue", http.MethodGet, "/api/evidence", true},
		{"blue coverage", "blue", http.MethodGet, "/api/engagements/" + engID + "/coverage-graph", true},
		{"blue tasks denied", "blue", http.MethodGet, "/api/tasks", false},
		{"blue llm denied", "blue", http.MethodGet, "/api/llm-profiles", false},
		{"blue approvals denied", "blue", http.MethodGet, "/api/approvals", false},
		{"blue campaigns denied", "blue", http.MethodGet, "/api/campaigns", false},
		{"blue report denied", "blue", http.MethodGet, "/api/engagements/" + engID + "/report.md", false},
		{"blue engagement html report denied", "blue", http.MethodGet, "/api/engagements/" + engID + "/report.html", false},
		{"blue finding poc denied", "blue", http.MethodGet, "/api/findings/" + findingID + "/poc", false},
		{"blue finding report html denied", "blue", http.MethodGet, "/api/findings/" + findingID + "/report.html", false},
		{"offense finding poc allowed", "offense", http.MethodGet, "/api/findings/" + findingID + "/poc", true},
		{"offense finding report html allowed", "offense", http.MethodGet, "/api/findings/" + findingID + "/report.html", true},

		// patch
		{"patch findings read", "patch", http.MethodGet, "/api/findings", true},
		{"patch finding status", "patch", http.MethodPatch, "/api/findings/" + findingID, true},
		{"patch retest", "patch", http.MethodPost, "/api/findings/" + findingID + "/retest", true},
		{"patch finding create denied", "patch", http.MethodPost, "/api/findings", false},
		{"patch evidence read", "patch", http.MethodGet, "/api/evidence", true},
		{"patch retests read", "patch", http.MethodGet, "/api/retests", true},
		{"patch tasks denied", "patch", http.MethodGet, "/api/tasks", false},
		{"patch approvals denied", "patch", http.MethodGet, "/api/approvals", false},
		{"patch llm denied", "patch", http.MethodGet, "/api/llm-profiles", false},
		{"patch campaigns denied", "patch", http.MethodGet, "/api/campaigns", false},
		{"patch users denied", "patch", http.MethodGet, "/api/users", false},
		{"patch audit denied", "patch", http.MethodGet, "/api/audit", false},

		// Phase A routes
		{"offense source scan create", "offense", http.MethodPost, "/api/source-scans", true},
		{"offense source scan read", "offense", http.MethodGet, "/api/source-scans", true},
		{"dfir source scan read", "dfir", http.MethodGet, "/api/source-scans", true},
		{"dfir source scan write denied", "dfir", http.MethodPost, "/api/source-scans", false},
		{"blue source scan denied", "blue", http.MethodGet, "/api/source-scans", false},
		{"offense council post", "offense", http.MethodPost, "/api/findings/" + findingID + "/councils", true},
		{"dfir council read", "dfir", http.MethodGet, "/api/councils/" + findingID, true},
		{"patch council post denied", "patch", http.MethodPost, "/api/findings/" + findingID + "/councils", false},
		{"offense review post", "offense", http.MethodPost, "/api/tasks/" + taskID + "/reviews", true},
		{"dfir review read", "dfir", http.MethodGet, "/api/tasks/" + taskID + "/reviews", true},
		{"offense poc run", "offense", http.MethodPost, "/api/findings/" + findingID + "/poc-runs", true},
		{"blue poc run read", "blue", http.MethodGet, "/api/poc-runs/" + findingID, true},

		// Phase B routes
		{"offense recon create", "offense", http.MethodPost, "/api/engagements/" + engID + "/recon-runs", true},
		{"dfir recon read", "dfir", http.MethodGet, "/api/engagements/" + engID + "/recon-runs", true},
		{"dfir recon write denied", "dfir", http.MethodPost, "/api/engagements/" + engID + "/recon-runs", false},
		{"blue recon denied", "blue", http.MethodGet, "/api/recon-runs/" + findingID, false},
		{"offense ledger read", "offense", http.MethodGet, "/api/engagements/" + engID + "/coverage-ledger", true},
		{"dfir notes read", "dfir", http.MethodGet, "/api/tasks/" + taskID + "/notes", true},
		{"offense notes write", "offense", http.MethodPost, "/api/tasks/" + taskID + "/notes", true},
		{"dfir notes write denied", "dfir", http.MethodPost, "/api/tasks/" + taskID + "/notes", false},
		{"offense chains start", "offense", http.MethodPost, "/api/tasks/" + taskID + "/chains", true},
		{"dfir chains start denied", "dfir", http.MethodPost, "/api/tasks/" + taskID + "/chains", false},
		{"blue chains read", "blue", http.MethodGet, "/api/chains/" + taskID, true},
		{"offense known issues write", "offense", http.MethodPost, "/api/engagements/" + engID + "/known-issues", true},
		{"dfir known issues write denied", "dfir", http.MethodPost, "/api/known-issues", false},
		{"blue known issues read", "blue", http.MethodGet, "/api/known-issue-runs/" + taskID, true},
		{"patch known issue retest denied", "patch", http.MethodPost, "/api/known-issues/" + taskID + "/retest", false},
		{"offense known issue retest", "offense", http.MethodPost, "/api/known-issues/" + taskID + "/retest", true},
		{"blue known issue match read", "blue", http.MethodGet, "/api/known-issue-matches/" + taskID, true},
		{"offense triage patch", "offense", http.MethodPatch, "/api/findings/" + findingID + "/triage", true},
		{"patch triage patch", "patch", http.MethodPatch, "/api/findings/" + findingID + "/triage", true},
		{"dfir triage patch denied", "dfir", http.MethodPatch, "/api/findings/" + findingID + "/triage", false},
		{"blue triage read", "blue", http.MethodGet, "/api/findings/" + findingID + "/triage", true},
		{"blue agent handoff denied", "blue", http.MethodGet, "/api/findings/" + findingID + "/agent.md", false},
		{"dfir agent handoff", "dfir", http.MethodGet, "/api/findings/" + findingID + "/agent.md", true},
		{"patch agent handoff", "patch", http.MethodGet, "/api/findings/" + findingID + "/agent.md", true},
		{"dfir pricing read", "dfir", http.MethodGet, "/api/model-pricing", true},
		{"dfir pricing write denied", "dfir", http.MethodPost, "/api/model-pricing", false},
		{"offense pricing write", "offense", http.MethodPost, "/api/model-pricing", true},
		{"dfir provider presets", "dfir", http.MethodGet, "/api/llm-providers/presets", true},
		{"blue provider presets denied", "blue", http.MethodGet, "/api/llm-providers/presets", false},

		// branding: read is public, writes are admin-only
		{"admin branding write", "admin", http.MethodPut, "/api/branding", true},
		{"offense branding read", "offense", http.MethodGet, "/api/branding", true},
		{"offense branding write denied", "offense", http.MethodPut, "/api/branding", false},
		{"offense branding upload denied", "offense", http.MethodPost, "/api/branding/logo", false},
		{"blue branding delete denied", "blue", http.MethodDelete, "/api/branding/logo", false},

		// public/static
		{"me", "blue", http.MethodGet, "/api/me", true},
		{"attack lookup", "patch", http.MethodGet, "/api/attack/techniques", true},
		{"offense tool defs", "offense", http.MethodGet, "/api/tool-definitions", true},
		{"dfir tool defs", "dfir", http.MethodGet, "/api/tool-definitions", true},
		{"patch tool defs denied", "patch", http.MethodGet, "/api/tool-definitions", false},
		{"offense toolset write", "offense", http.MethodPut, "/api/engagements/" + engID + "/tools", true},
		{"dfir toolset write denied", "dfir", http.MethodPut, "/api/engagements/" + engID + "/tools", false},
		{"dfir mcp read", "dfir", http.MethodGet, "/api/mcp-servers", true},
		{"offense mcp write denied", "offense", http.MethodPost, "/api/mcp-servers", false},
		{"admin mcp write", "admin", http.MethodPost, "/api/mcp-servers", true},
		{"blue mcp denied", "blue", http.MethodGet, "/api/mcp-servers", false},
		{"scope preview read", "patch", http.MethodGet, "/api/engagements/" + engID + "/scope-preview", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowedForRole(tc.role, tc.method, tc.path); got != tc.want {
				t.Fatalf("allowedForRole(%q,%s,%s)=%v want %v", tc.role, tc.method, tc.path, got, tc.want)
			}
		})
	}
}

func TestPatchTransitionAllowed(t *testing.T) {
	cases := []struct {
		from, to string
		want     bool
	}{
		{"unverified", "assigned", true},
		{"verified", "assigned", true},
		{"open", "assigned", true},
		{"assigned", "patched", true},
		{"patched", "patched", true},
		{"reopened", "assigned", false},
		{"patched", "verified_fixed", false},
		{"assigned", "reopened", false},
	}
	for _, tc := range cases {
		if got := patchTransitionAllowed(tc.from, tc.to); got != tc.want {
			t.Errorf("patchTransitionAllowed(%q,%q)=%v want %v", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestBlueSanitizationStripsRawFields(t *testing.T) {
	f := model.Finding{PoC: json.RawMessage(`{"curl":"curl -s https://target/x"}`)}
	sanitizeFinding(&f)
	if string(f.PoC) != "{}" {
		t.Fatalf("finding PoC not stripped: %s", f.PoC)
	}
	ev := model.Evidence{Request: json.RawMessage(`{"body":"secret"}`), Response: json.RawMessage(`{"body":"secret"}`)}
	sanitizeEvidence(&ev)
	if string(ev.Request) != "{}" || string(ev.Response) != "{}" {
		t.Fatalf("evidence not stripped: %s %s", ev.Request, ev.Response)
	}
}

func TestRoleFromFailsClosedWhenMissing(t *testing.T) {
	if got := roleFrom(context.Background()); got != "" {
		t.Fatalf("roleFrom(empty ctx) = %q, want empty", got)
	}
	if allowedForRole("", http.MethodGet, "/api/tasks") {
		t.Fatal("empty role was allowed on /api/tasks")
	}
	if !allowedForRole("", http.MethodGet, "/api/me") {
		t.Fatal("/api/me should remain reachable with empty role")
	}
}
