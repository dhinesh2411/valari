# opencode agent configs — planner / worker / reporter

**Status:** implemented in phase 2. **No default model or provider is seeded.**
A task must reference an enabled `llm_profiles` row; otherwise `POST /api/tasks/{id}/start`
fails with `task has no llm_profile for role …`. This is deliberate: DeepSeek
v4.1-flash (or any OpenAI-compatible endpoint) is not wired in as a default.

Confirm these configs before pointing production workers at a paid provider.

## How model/provider is resolved

```
task_profiles(task, role)  ──▶  llm_profiles row  ──▶  opencode agent config
        │ fallback
        └── tasks.llm_profile_id
```

| `llm_profiles.format` | What is rendered | Auth |
|---|---|---|
| `native` | no provider block; the agent model is `profile.model` (must be `provider/model`, e.g. `google/gemini-2.5-flash-lite` or `opencode-go/deepseek-v4.1-flash`) | opencode's own configured provider (real `$HOME` data/keyring) |
| `anthropic` | provider `hb_<slug>_<id8>` with `npm: @ai-sdk/anthropic` | decrypted `api_key_encrypted` in the 0600 config, or opencode auth if empty |
| `openai` | provider `hb_…` with `npm: @ai-sdk/openai` | same |
| `openai-compatible` | provider `hb_…` with `npm: @ai-sdk/openai-compatible`, `options.baseURL`, `options.apiKey` | same; local relays may have no key |

`native` was added in migration 0005 so a deployment can use opencode's own
provider auth without copying provider credentials into Valari. `base_url` must be
empty for native profiles.

## Role boundaries (enforced by opencode permissions)

Every agent starts from **default deny** and gets exact plugin/tool allows from
the session's `AgentSpec.AllowedTools`:

| Role | Allowed tools | Steps | Network |
|---|---|---|---|
| `planner` | `valari_submit_intents` | 20 | none |
| `worker` | core gated tools (`valari_http_request`, `valari_run_command`, `valari_record_finding`, `valari_list_findings`, `valari_share_note`, `valari_h1_search`, `valari_redteam_arsenal`, `valari_redteam_playbook`, `valari_oob`, `valari_verify_finding`, `valari_endpoint_import`, `valari_login`, `valari_as`, `valari_submit_worker_report`), plus enabled registry tools (`valari_tool_<slug>`) and `valari_browser` when provisioned | 40 | only through the gate |
| `reporter` | none (not run by the phase-2 loop; config/preview only; Phase 3+ retester runs a reporter-labelled session with the worker toolset) | 10 | none |

`agentPermissionsForSpec` renders `"*": "deny"` plus explicit denies for
`bash`, `webfetch`, `websearch`, `edit`, `read`, `glob`, `grep`, `list`, `task`,
`external_directory`, `todowrite`, `question`, `lsp`, `execute` and `skill`
(unless skills are attached). Exact `AllowedTools` names are then allowed;
worker core tools are added for worker sessions.

- **Dynamic MCP tools:** only when the session actually has MCP servers does
  `AllowExternal` flip `"*"` to `"allow"` (MCP tool names cannot be enumerated
  at config-render time). Even then every built-in above stays denied, non-worker
  roles get explicit denies for every worker-only plugin tool, and the plugin's
  `execute.before` hook still gates every MCP/tool call.
- **Browser-only sessions:** `DisableHTTPShell=true` (browser-only task toolset
  with no custom MCP) explicitly denies `valari_http_request` and
  `valari_run_command` in the opencode permission map, and `BuildEnv` removes
  them from the plugin's registered toolset. `valari_record_finding`,
  `valari_share_note`, browser and report tools remain available. A custom MCP
  server disables this suppression.
- **Skill loader:** `skill` stays denied unless the session has attached skills
  (`AllowSkills`), in which case `skill` is allowed while all shell/network
  tools remain denied or gated.
- Unknown/other agents keep `"*": "deny"` with no implicit allows. Go sorts map
  keys so the wildcard precedes explicit allows; opencode's last-match-wins
  lookup keeps the explicit entries.

## Example rendered worker config (redacted)

The API exposes the exact config for review:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "localhost:8080/api/tasks/$TASK/opencode-config?role=worker" | jq .
```

Shape (API keys are always `***` in previews):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "agent": {
    "worker": {
      "mode": "all",
      "model": "opencode-go/deepseek-v4.1-flash",
      "steps": 40,
      "prompt": "You are the Valari worker. …",
      "permission": {
        "*": "deny",
        "bash": "deny", "webfetch": "deny", "websearch": "deny", "execute": "deny",
        "read": "deny", "edit": "deny", "task": "deny", "skill": "deny",
        "valari_http_request": "allow",
        "valari_run_command": "allow",
        "valari_record_finding": "allow",
        "valari_list_findings": "allow",
        "valari_share_note": "allow",
        "valari_h1_search": "allow",
        "valari_redteam_arsenal": "allow",
        "valari_redteam_playbook": "allow",
        "valari_oob": "allow",
        "valari_verify_finding": "allow",
        "valari_endpoint_import": "allow",
        "valari_login": "allow",
        "valari_as": "allow",
        "valari_submit_worker_report": "allow",
        "valari_tool_httpx": "allow"
      }
    }
  }
  // provider: { "hb_<slug>_<id8>": { "npm": "...", "options": { "apiKey": "***" }, "models": {…} } }
}
```

The planner config has only `valari_submit_intents`. The reporter role has no
tools for the planning loop. Phase 3 retests run a **reporter-labelled session
with the worker toolset** (see below) so they can replay the stored proof; they
cannot submit intents and do not change the finding status themselves.

## workerSystem prompt tool list

The orchestrator `workerSystem` prompt names only tools that exist in the
current registry/plugin: core gated HTTP/shell, `valari_record_finding`,
`valari_share_note`, `valari_verify_finding`, `valari_list_findings`,
`valari_oob`, `valari_h1_search`, `valari_redteam_arsenal`,
`valari_redteam_playbook`, `valari_endpoint_import`, `valari_login` /
`valari_as`, `valari_browser`, registry `valari_tool_*` tools and
`valari_submit_worker_report`. Removed tools
(`valari_vuln_probe`, `valari_default_creds`, `valari_jwt`) are no longer
referenced; static tests assert the prompt contains no removed names.

## Gating plugin

`internal/opencode/plugin/valari.js` (embedded and written into each session
workspace) runs in the opencode server and registers native tools
(`options.codemode:false`) plus `execute.before/after` hooks. Every tool action
calls `POST /api/tasks/{id}/tool-calls` **before** touching the network or a
shell:

- scope gate first; out-of-scope calls are denied by `system`, never offered to a human;
- registry `args[]` targets are extracted into the scope gate; opaque
  `valari_run_command` calls and dangerous registry flags (proxy/list/request
  file/redirect/DNS override) require human approval even in full-auto;
- matching rules auto-approve/deny; otherwise the tool call blocks while the
  plugin polls the approval until a human decides;
- `valari_http_request` stores the literal request/response as `evidence` and
  returns `evidence_id`; `valari_record_finding` requires evidence for
  high/critical (configurable by `VALARI_FINDING_EVIDENCE_THRESHOLD`).

The plugin's shell execution gets a sanitized env (no JWT/provider keys, `HOME`
= session workspace), a timeout, and a process-group kill. The opencode process
itself uses the real `HOME` for native provider auth but an isolated
`XDG_CONFIG_HOME` so the user's global agents/MCPs/instructions are not loaded.

## Confirmation checklist

- [ ] Planner model/provider: `________________` (currently from `task_profiles.planner` / task default).
- [ ] Worker model/provider: `________________` (currently from `task_profiles.worker` / task default).
- [ ] Reporter model/provider: `________________` (config preview only).
- [ ] Native profile or explicit OpenAI-compatible provider (base URL + key)?
- [ ] Role tool boundaries above are acceptable (planner cannot execute, worker cannot submit intents, reporter has no tools).
- [ ] `VALARI_FINDING_EVIDENCE_THRESHOLD` value (`high` by default).
- [ ] No default model is desired (current behaviour) vs seeding a default profile.

## Phase-2 acceptance run

A real lab task was run with an **explicitly created native test profile**
(`opencode-go/deepseek-v4.1-flash`); nothing was added to the repository defaults.
Results are in [ACCEPTANCE_PHASE2.md](ACCEPTANCE_PHASE2.md).


## Phase 3: multi-LLM assignment, retest and replay

- **Task LLM assignment** (`GET/PUT /api/tasks/{id}/llm`): planner/worker/reporter
  role rows (`task_profiles`) plus an ordered `task_llm_profiles` worker list and
  `tasks.worker_rotation_enabled`. A fixed `task_profiles.worker` overrides the
  list. Rotation on = A,B,A,B by intent index; off = ordered failover (primary,
  then next on session failure). The orchestrator reads the assignment before
  each planner round, so a PUT edits future dispatches without interrupting an
  in-flight call. The UI exposes this on Tasks → Detail → LLM config; Agents
  shows the resolved roles and can set the fixed worker/rotation.
- **Retester:** `POST /api/findings/{id}/retest` creates a session row with
  `agent_role=reporter` but runs `--agent worker` (the proven gated toolset),
  using the task's worker/default profile. Prompt: replay the stored request via
  `valari_http_request`, compare, then call `valari_submit_worker_report` once
  with a fact `retest_verdict: still_reproducible|fixed|cannot_confirm` and the
  new `evidence_id`. The manager records `finding_retests`; the finding status
  is untouched. The UI only offers "Mark fixed" after a `fixed` verdict and a
  human confirm.
- **Replay:** server-side executor for stored traffic; it creates a normal
  `valari_http_request` tool call (scope + rules + human approval as usual) and
  only then sends the HTTP request, storing fresh evidence. Do not add a bypass.
- **UI/graphs:** React Flow + dagre; reports Markdown-only. SSE uses
  `access_token` and reconnects client-side.

Phase-3 acceptance results and screenshots are in
[ACCEPTANCE_PHASE3.md](ACCEPTANCE_PHASE3.md).


## Phase 4: bounded sessions, failover, heartbeat

- **Timeout:** `VALARI_SESSION_TIMEOUT`/`VALARI_PLANNER_TIMEOUT` are applied by
  the driver as a context deadline. On deadline the process group is SIGKILLed
  and the session ends failed with `opencode session timed out after …`. A
  planner/worker profile that times out is tried next if the chain has another
  profile; all profiles exhausted ⇒ task `stalled` + reason.
- **Chain order:** planner/reporter = explicit role → task default → ordered
  worker list; worker = fixed role (one) → ordered list → default. Rotation
  selects the start index per intent, but a failed worker still fails over
  through the rest of the list. The task's `error` is human-readable and shown
  in the UI/Health.
- **Heartbeat:** the orchestrator publishes `session.heartbeat` every 10 s for
  each active session, independent of tool calls. The task detail shows the age;
  the target can be slow without the UI looking frozen.
- **Retest/replay:** replay is gate-first; retest is a reporter-labelled
  worker-toolset session. Phase 5 permits the retester completion to change a
  finding only when it is `retest_requested` (`fixed → verified_fixed`,
  `still_reproducible → reopened`); patch cannot self-certify and other retests
  leave status unchanged. Profile failover applies to the task's planner/worker
  chain, not to replay.
- **Runbook:** see `docs/RUNBOOK.md` for LLM profile selection, chain setup,
  approval patterns, kill/pause and outage recovery.

## Phase 6 — registry tools, browser and MCP

- The worker plugin receives `VALARI_AGENT_ROLE=worker`,
  `VALARI_TOOLS_JSON` (enabled task snapshot) and the browser bridge env. It
  registers one dynamic `valari_tool_<slug>` per local registry definition and
  `valari_browser` when the Playwright row is enabled and the bridge URL is set.
  Every dynamic/browser execute calls the normal gate before acting.
- Local tool input is `{target,args}`; the invocation template is rendered with
  `{{target}}`. Missing binaries are execution errors; no installer.
- Browser input is
  `{action,url,selector,value,text,full_page,timeout_ms,filename,mime_type,content_b64}`
  with actions navigate/screenshot/get_dom_text/click/fill/upload/wait_for/
  list_frames/get_console_logs/get_network_requests/get_har. The JSON schema
  action enum is kept in sync with the runtime allowed set (static test covers
  `list_frames` and all other actions). `navigate` gates the new URL;
  click/fill/upload/read gate the current page URL. Browser-only toolsets
  suppress core HTTP/shell tools in both plugin env and config permissions.
- The browser bridge requires `VALARI_BROWSER_TOKEN` at startup (missing token
  exits non-zero; `VALARI_BROWSER_INSECURE=1` is a loopback-only local dev
  escape). It exposes `POST /close` for session teardown, reaps idle browser
  contexts after `VALARI_BROWSER_IDLE_MS`, closes both context and browser on
  replacement/close and SIGTERM/SIGINT, and treats subresource scope blocks as
  reported `blocked` entries without failing an otherwise successful action;
  document/main-frame or post-action URL blocks fail closed.
- MCP servers are merged into `opencode.json` `mcp` only for the session role
  listed in `allowed_agent_roles`. When at least one server is present the
  session uses `"*": "allow"` plus built-in denies (and explicit worker-tool
  denies for non-worker roles); when no dynamic MCP server exists the
  permission map keeps `"*": "deny"` and exact named tool allows. The plugin
  `execute.before` hook gates every MCP tool. Default MCP risk is
  needs_approval; MCP config writes/tests are admin-only and HTTP/SSE URLs pass
  `internal/netguard`.
- No default model/provider; keep the plugin the only tool path. Do not add a
  direct browser/MCP execution path that skips the gate or evidence capture.

## Phase 8c

Tasks linked to a red-team activity receive the activity objective, ROE and
phase/ATT&CK/tool plan in their session prompt; findings and nodes should be
tagged with the technique being executed. Workers can search the bundled
red-team arsenal with `valari_redteam_arsenal` and fetch an authorized runbook
with `valari_redteam_playbook`; both are read-only internal tools. In Human and Semi-human modes a task
cannot start until its activity is active. In Full auto mode a linked
draft/approved/paused activity is promoted to active automatically (with a
system authorization reference and a default phase plan if missing); scope is
still enforced by the gate (including opaque-command/dangerous-flag human
approval rules). A task role can also carry a saved custom agent (`task_agents`): its prompt is
appended, its tool IDs are intersected with the task tool snapshot, and its
skills are added at session start. The task approval mode and scope gate still
control every call. Workers additionally receive gated `valari_endpoint_import`, `valari_verify_finding`, the read-only `valari_list_findings` (task finding UUIDs/statuses for verification), `valari_share_note` (shared task notes), `valari_oob` (HTTP callbacks), `valari_h1_search` (disclosed-report duplicate pre-check), `valari_login`/`valari_as` (principal sessions), `valari_browser` when enabled and registry tools from the task snapshot. Every call uses `gate()`/`finish()`; planners/reporters do not receive write/verify tools. `valari_record_finding` includes endpoint/method/path/param/vulnerability_class and always sends tool_call/session IDs. Registry httpx/katana/nuclei JSONL output is imported after successful runs without failing the tool on ingest errors. Worker-reported `new_assets` are normalized and validated against the compiled engagement scope before insertion (out-of-scope values are skipped and reported as a system hint).

## Phase B / 2.5.x worker and permission hardening

- `AgentSpec` carries `AllowedTools`, `DisableHTTPShell` and `AllowSkills`.
  `agentPermissionsForSpec` keeps `"*": "deny"` for normal sessions and allows
  only exact `valari_*` tool names from the task snapshot (plus worker core
  tools); browser-only sessions deny `valari_http_request` and
  `valari_run_command` at config render time as well as in the plugin env.
- Dynamic MCP sessions are the only case with `"*": "allow"`; built-ins stay
  denied and non-worker roles explicitly deny every worker-only plugin tool.
- `valari_browser` schema enum now includes `list_frames` alongside every
  runtime-allowed action; a static Go test parses the plugin source to verify
  the schema enum and runtime allowlist match.
- `isDNSReconTool` in the HTTP gate covers every registry recon/scanner tool
  (tier 1/2 and bounty tool lists), so `allow_scanners=false` blocks them
  consistently; a static test asserts registry alignment.
- The worker prompt no longer references removed tools and describes the
  current evidence/notes/verification workflow.
