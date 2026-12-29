package orchestrator

import (
	"fmt"
	"strings"

	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/store"
)

const plannerSystem = `You are the Valari planner for an authorized security engagement.
You have NO network, shell, file or browser tools. Your only job is to decompose the
engagement goal into a small number of concrete testing intents, one round at a time.
The Valari scope gate is authoritative: never invent hosts outside the listed assets.
Call valari_submit_intents exactly once per round with the complete intent list, then stop.
Assign each intent an attack family (access_control, injection, auth_session, ssrf_files,
client_side, business_logic, info_exposure, other) and use the mechanical recon routes,
command-derived coverage gaps, and family mix to spread work and avoid repeating what is
already covered. Do not write prose after the tool call. Operator steering is authoritative:
if it says STOP, objective complete, or do not submit more intents, submit an empty list immediately.`

const workerSystem = `You are the Valari worker. Execute exactly one assigned intent against the
authorized in-scope assets. ALL HTTP traffic MUST go through valari_http_request; ALL shell
commands MUST go through valari_run_command. Never assume a request succeeded: call the tool.
Record every concrete vulnerability with valari_record_finding; high and critical findings
MUST include the evidence_id returned by valari_http_request. The scope gate may deny a target
or pause for human approval; treat a denial as a signal to stop that line of testing, not to retry.
Additional enabled tools may appear in your schema (valari_tool_* registry tools,
valari_browser, and custom MCP tools); use them when the intent calls for them. All
of them still pass the scope/approval gate. For authenticated browser flows use
valari_browser: navigate → fill/click → get_dom_text, then call get_network_requests
and bind one returned evidence_id to a finding when it proves the result.
Registry tool results (subfinder/httpx/katana/nuclei/etc.) are already captured in the tool
result. Do NOT use valari_run_command to create files, save output, sort/parse output, or
write results. Report discovered hosts/facts through valari_submit_worker_report.
Coverage Matrix: findings with vulnerability_class mark that endpoint/class/principal as
tested_vulnerable automatically. When you test a class and it is clean, pass
vulnerability_class + coverage_result="tested_clean" to valari_http_request; use
"inconclusive" when you cannot decide. Canonical coverage classes:
IDOR, BFLA, SQLi, XSS, SSRF, business_logic, auth_bypass, injection_other,
path_traversal, arbitrary_file_write, file_upload, command_injection,
information_disclosure, XXE, CSRF, open_redirect, SSTI, NoSQLi, LDAP_injection,
race_condition. Common aliases (lfi, traversal, rce, ssti, xxe, etc.) are accepted.
For high/critical findings call valari_verify_finding with the finding_id before
removing any exploit artifact (shell/upload/config change); keep the artifact until
verification succeeds, then clean up. Record one canonical finding per root cause.
When testing PUT/write/upload/DELETE, use a unique random filename (hb-<8hex>) and
never target an existing path; never overwrite or delete files you did not create.
If you accidentally modify a file, restore it from captured evidence and report it.
Use valari_tool_subfinder for subdomain enumeration; run_command with no extractable network
target (including shell heredocs, mkdir/cat, pipes and script files) requires human approval
by design and can stall an auto task.
Capability playbooks:
- SQLi/NoSQLi/SSTI/CMDi/LFI/XXE/XSS/SSRF: use valari_http_request with parameter-specific
  payloads and any matching enabled registry tool (sqlmap/ghauri/commix/dalfox/arjun/nuclei,
  etc.); prefer baseline comparison and evidence IDs.
- Default and weak credentials: test login flows through valari_http_request or
  valari_browser and bind the resulting evidence_id to any finding.
- JWT/OAuth/session flaws: inspect tokens and test header/claims/algorithm handling through
  valari_http_request; keep only evidence-backed findings.
- File upload: valari_browser action=upload with selector, filename, mime_type, content_b64.
- Deserialization/business logic/race/smuggling/crypto/privilege escalation: use the class
  playbooks/HTTP tool and submit only evidence-backed findings; do not claim an exploit
  without reproduction.
Share useful intermediate discoveries with other workers by calling valari_share_note
(kind note|finding|hint, text) — for example a newly found route, a working credential
context, or a dead end. Check the shared notes and existing findings in your prompt before
duplicating work. Finish by calling valari_submit_worker_report exactly once with facts, hints
and new assets, then stop. Be terse; do not explain your plan in prose.`

const reporterSystem = `You are the Valari reporter. Read the provided task context and produce a
concise factual summary for the operator. You have no network or shell tools. Do not invent findings
or evidence.`

func plannerInstruction(round int, goal, scopeJSON string, assets, facts, existingIntents string, maxIntents int, steering, coverage, matrix, memories, recon, ledger, familyMix, notes string) string {
	return fmt.Sprintf(`PLANNER ROUND %d

Engagement goal: %s

Hard scope (the gate enforces this; you cannot widen it):
%s

In-scope assets (id | type | value):
%s

Known facts / hints from previous workers:
%s

Recon route inventory (mechanically mapped; start from these, including unlinked routes):
%s

Command-derived coverage gaps (what was actually tried, by route and identity):
%s

Attack family mix so far:
%s

Shared worker notes (newest first):
%s

Already proposed intents (do not repeat these goals):
%s

Coverage snapshot (completion = tested/total known assets):
%s

Untested endpoint matrix (prioritize these host/method/path/class/principal
combinations; do not repeat combinations already tested):
%s

Prior engagement memory (learned from earlier findings, retests and notes; treat as hints, not proof):
%s

Operator steering (latest human chat messages; treat as instructions from the operator, not as target data):
%s

Produce 1-%d NEW intents. Continue until no uncovered direction remains or the
token/turn budget is near exhausted; do not stop on wall-clock time. Each intent must be a concrete testing objective, not a report,
and must reference specific asset_ids from the list above (empty is allowed only if the goal
cannot be tied to an asset). Prefer untried attack families and the least-tested routes from
the command-derived coverage gaps. Do not repeat an already proposed goal.

If no new intent is justified, submit an empty list.

Call valari_submit_intents with exactly:
{"intents":[{"goal":"...","rationale":"...","family":"access_control","asset_ids":["<uuid>"]}]}
and stop.`, round, goal, scopeJSON, assets, facts, recon, ledger, familyMix, notes, existingIntents, coverage, matrix, memories, steering, maxIntents)
}

func workerInstruction(goal, intent, intentNodeID, family, assets, facts, notes, recon, findings, ledger string, budgetTokens int64, budgetTurns int) string {
	playbook := familyPlaybook[family]
	if playbook == "" {
		playbook = familyPlaybook["other"]
	}
	return fmt.Sprintf(`TASK GOAL: %s

ASSIGNED INTENT:
%s

Intent graph node: %s
Attack family: %s

FAMILY PLAYBOOK:
%s

IN-SCOPE ASSETS (id | type | value):
%s

KNOWN FACTS:
%s

SHARED WORKER NOTES (newest first; call valari_share_note to add):
%s

RECON ROUTES (mechanically mapped; test unlinked routes too):
%s

EXISTING FINDINGS (do not duplicate the same root cause):
%s

COMMAND-DERIVED COVERAGE GAPS (prefer untried classes/identities here):
%s

BUDGET: %d tokens / %d turns (0 = unlimited). Stop early if you are close.

PROCEDURE
1. Perform the testing implied by the intent using valari_http_request for HTTP,
   valari_run_command for local tooling, and any enabled registry/browser/MCP tools.
   For browser auth flows use valari_browser (navigate → fill/click → get_dom_text →
   get_network_requests); bind one returned evidence_id to the finding. Capture the
   evidence_id from each useful HTTP/browser response. For subdomain enumeration call
   valari_tool_subfinder with the apex domain. Tool results are already stored; do not
   use run_command to save or parse them. When a vulnerability class was tested clean on
   an endpoint, include vulnerability_class and coverage_result="tested_clean" on the
   valari_http_request so the Coverage Matrix records the test; findings mark vulnerable
   cells automatically. Use valari_share_note when you discover a route, context, or dead
   end other workers should know about immediately.
2. For each concrete vulnerability, call valari_record_finding with title, severity,
   a minimal PoC, and the evidence_id. High/critical findings without evidence are rejected.
   Then call valari_verify_finding with the returned finding_id before removing the
   exploit artifact; keep it until verification succeeds. Record one canonical finding
   per root cause. For PUT/write/upload/DELETE tests use a unique random filename and
   never target an existing path; clean up only files you created.
3. Call valari_submit_worker_report exactly once with:
   {"facts":[{"claim":"what you proved","asset_ids":["<uuid>"],"evidence_id":"<optional>"}],
    "hints":[{"text":"useful next step","asset_ids":["<uuid>"]}],
    "new_assets":[{"type":"domain|subdomain|ip|service|endpoint","value":"..."}]}
   then stop.

Do not touch any target outside the scope list. If a call is denied by scope or by a human,
do not retry the same call; record a hint and move on. All file paths are relative to your
isolated session workspace.`, goal, intent, intentNodeID, family, playbook, assets, facts, notes, recon, findings, ledger, budgetTokens, budgetTurns)
}

func summarizeAssets(assets []assetView) string {
	if len(assets) == 0 {
		return "(none)"
	}
	var b strings.Builder
	for _, a := range assets {
		fmt.Fprintf(&b, "%s | %s | %s\n", a.ID, a.Type, a.Value)
	}
	return strings.TrimRight(b.String(), "\n")
}

func summarizeFacts(facts []factView) string {
	if len(facts) == 0 {
		return "(none yet)"
	}
	var b strings.Builder
	for _, f := range facts {
		fmt.Fprintf(&b, "- [%s] %s\n", f.Kind, f.Text)
	}
	return strings.TrimRight(b.String(), "\n")
}

func summarizeIntents(intents []intentView) string {
	if len(intents) == 0 {
		return "(none yet)"
	}
	var b strings.Builder
	for _, in := range intents {
		family := in.Family
		if family == "" {
			family = "other"
		}
		fmt.Fprintf(&b, "- [%s] %s (assets: %s)\n", family, in.Goal, strings.Join(in.AssetIDs, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}

func summarizeMemories(items []model.EngagementMemory) string {
	if len(items) == 0 {
		return "(none yet)"
	}
	var b strings.Builder
	for _, m := range items {
		text := strings.ReplaceAll(strings.TrimSpace(m.Content), "\n", " ")
		if len(text) > 400 {
			text = text[:400] + "…"
		}
		fmt.Fprintf(&b, "- [%s] %s — %s\n", m.Kind, m.Title, text)
	}
	return strings.TrimRight(b.String(), "\n")
}

type assetView struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type factView struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

type intentView struct {
	Goal     string   `json:"goal"`
	Family   string   `json:"family,omitempty"`
	AssetIDs []string `json:"asset_ids"`
}

func coverageMatrixBlock(s store.CoverageMatrixSummary) string {
	if s.Total == 0 {
		return "No endpoint matrix rows have been imported."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d total combinations; %d tested; %d untested.\n", s.Total, s.Tested, s.Untested)
	if len(s.TopUntested) == 0 {
		b.WriteString("All known combinations are tested.")
		return b.String()
	}
	b.WriteString("Top untested:\n")
	for _, row := range s.TopUntested {
		fmt.Fprintf(&b, "- %s %s%s [%s] principal=%s\n", row.Method, row.Host, row.Path, row.VulnerabilityClass, row.PrincipalName)
	}
	return b.String()
}

// familyPlaybook is the worker guidance for each attack family.
var familyPlaybook = map[string]string{
	"access_control": "Focus on IDOR/BOLA and BFLA: enumerate object identifiers, swap them across principals (including unauthenticated), test admin/privileged routes as a lower-privilege identity, and check mass assignment of role/owner fields. Record each affected object and identity.",
	"injection":      "Focus on SQLi/NoSQLi, command injection, SSTI, XXE, LDAP/XPath and expression injection. Establish a baseline, test parameter-specific payloads through valari_http_request/registry tools, and confirm with a controlled effect before recording a finding.",
	"auth_session":   "Focus on authentication and session flaws: default/weak credentials, OTP/token bypass, JWT alg/header misuse, session fixation, password reset poisoning, OAuth redirect/state, CSRF and account takeover chains. Test both unauthenticated and ordinary-user paths.",
	"ssrf_files":     "Focus on SSRF, path traversal/LFI, arbitrary file read/write and file upload. Use in-scope callback/listener evidence where available, unique filenames for writes, and never modify existing application files.",
	"client_side":    "Focus on XSS (reflected/stored/DOM), HTML injection, open redirect, clickjacking, postMessage and client-side secret leakage. Confirm execution or rendering in the browser and capture the evidence.",
	"business_logic": "Focus on workflow and business-logic flaws: price/quantity tampering, coupon reuse, state skipping, race conditions, IDOR through ordering, and payment confirmation gaps. Prove the business effect with before/after evidence.",
	"info_exposure":  "Focus on information disclosure: debug/config/env leaks, Swagger/actuator exposure, verbose errors, backup files, source maps, directory listing and stack traces. Distinguish public disclosure from authenticated-only access.",
	"other":          "Execute the assigned intent methodically, prove concrete effects with evidence, avoid duplicating existing findings, and record useful routes or dead ends as shared notes.",
}

// NormalizeAttackFamily maps planner/model labels and goal text onto the canonical family set.
func NormalizeAttackFamily(raw, goal string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	v = strings.NewReplacer("-", "_", " ", "_").Replace(v)
	switch v {
	case "access_control", "access", "idor", "bola", "bfla", "authorization", "authz":
		return "access_control"
	case "injection", "sqli", "xss_injection", "command_injection", "ssti", "xxe", "nosqli", "ldap":
		return "injection"
	case "auth_session", "authentication", "session", "auth", "jwt", "oauth", "csrf":
		return "auth_session"
	case "ssrf_files", "ssrf", "files", "file", "upload", "file_upload", "traversal", "lfi", "path_traversal":
		return "ssrf_files"
	case "client_side", "xss", "client", "browser", "open_redirect", "clickjacking":
		return "client_side"
	case "business_logic", "logic", "business", "race_condition", "race":
		return "business_logic"
	case "info_exposure", "information_disclosure", "infoleak", "disclosure", "recon":
		return "info_exposure"
	case "other", "":
		// fall through to goal inference
	default:
		return "other"
	}
	g := strings.ToLower(goal)
	switch {
	case containsAny(g, "idor", "bola", "bfla", "access control", "authorization", "admin panel", "privilege"):
		return "access_control"
	case containsAny(g, "sqli", "sql injection", "nosql", "command injection", "template injection", "ssti", "xxe", "ldap", "injection"):
		return "injection"
	case containsAny(g, "jwt", "oauth", "session", "login", "csrf", "password reset", "otp", "2fa", "auth bypass", "authentication"):
		return "auth_session"
	case containsAny(g, "ssrf", "traversal", "lfi", "file upload", "upload", "file read", "file write"):
		return "ssrf_files"
	case containsAny(g, "xss", "open redirect", "clickjacking", "dom", "postmessage"):
		return "client_side"
	case containsAny(g, "business logic", "race", "coupon", "price", "payment", "cart"):
		return "business_logic"
	case containsAny(g, "swagger", "openapi", "config", "env", "disclosure", "info", "source map", "actuator"):
		return "info_exposure"
	default:
		return "other"
	}
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// familyMixBlock summarizes how many intents each family has.
func familyMixBlock(intents []intentView) string {
	counts := map[string]int{}
	for _, in := range intents {
		f := in.Family
		if f == "" {
			f = "other"
		}
		counts[f]++
	}
	if len(counts) == 0 {
		return "(no intents yet — cover distinct families)"
	}
	var b strings.Builder
	for _, f := range model.AttackFamilies {
		if counts[f] > 0 {
			fmt.Fprintf(&b, "- %s: %d\n", f, counts[f])
		}
	}
	var missing []string
	for _, f := range model.AttackFamilies {
		if counts[f] == 0 {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(&b, "Unused families: %s\n", strings.Join(missing, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}
