# Phase A — Commercial SaaS security orchestration upgrade (v2.4.0)

Phase A implements five security-product capabilities clean-room in Go/Next.js
(no AGPL code copied from OpenHack):

## 1. Source scans (white-box, read-only)

- `internal/source`: `Inventory` snapshots a project path into memory and disk
  (`<workdir>/source-scans/<scan-id>/snapshot`), honouring `.gitignore` and
  `.valariignore`, skipping symlinks, secrets, lockfiles, minified assets,
  dependency/build directories and binary/non-UTF-8 files, with explicit file,
  byte, depth and omission accounting. `root_path` is restricted to the
  comma-separated host-directory allowlist in `VALARI_SOURCE_SCAN_ROOTS`
  (unset/empty disables source scans); the path is resolved with
  `filepath.EvalSymlinks` and must remain inside an allowed root. Creation,
  start and the background worker all re-validate the allowlist.
- `BuildGraph` extracts local JS/TS import edges and callers plus route
  handlers (Express/Fastify-style, Flask/FastAPI, Go `HandleFunc`, Next.js
  route handlers). `Plan` orders files by priority and covers every character
  in bounded segments (16k chars) and batches (32k chars / 6 segments).
- `internal/orchestrator/phasea.go`:
  - reads bounded batches with the configured LLM profile (no tools, isolated
    workspace);
  - validates candidate JSON, canonicalizes exact evidence quotes, relocates
    only a unique contiguous match, rejects unverifiable evidence;
  - validates each candidate with an independent advocate / skeptic / judge
    council. A finding is `validated` only when all three validate with the
    same severity; disagreement is `uncertain`; judge `rejected` is rejected;
  - runs a consolidation review (duplicates merged only when same file and
    same CWE or overlapping lines; drop unsupported; mark hardening);
  - optionally writes a static PoC for validated candidates (never executed in
    this stage);
  - promotes validated candidates to normal findings under a hidden completed
    task so existing findings/report/branding/evidence surfaces see them;
  - marks scans `partial` when `max_batches` truncates analysis or any batch
    errors.
- WSTG checklist: built-in skill `wstg-web-checklist` plus embedded
  `internal/source/assets/wstg_checklist.md` included in review prompts.

## 2. Validation council + review consolidation

- `POST /api/findings/{id}/councils` creates a council row and asynchronously
  runs advocate, skeptic and judge tool-less sessions over the finding (title,
  endpoint, PoC, evidence summary, notes). The finding itself is never mutated.
- `POST /api/tasks/{id}/reviews` runs an advisory consolidation review over a
  task's findings. Decisions are stored in `finding_reviews.summary`; the review
  does not rewrite evidence or statuses.

## 3. PoC attack/control execution proof

- `POST /api/findings/{id}/poc-runs` creates a run. If no script is supplied, the
  model writes one (JSON schema `{possible,reason,language,prerequisites,script,expected}`)
  grounded in the finding and evidence. The script is checked by the
  destructive guardrail before execution.
- The sandbox runs the script twice:
  1. attack run (no args): must exit 0 and print `VALARI-POC-CONFIRMED`;
  2. `control` run: must exit non-zero and not print the marker.
- `proven` only when both pass; otherwise `unproven` with a reason. Attack and
  control outputs are stored (truncated to 8 KB each) and shown in the finding
  detail UI.

## 4. Docker sandbox + egress proxy + engagement marker

- `internal/egressproxy` + `cmd/valari-proxy`: HTTP proxy enforcing the full
  engagement scope via `internal/scope` (allowed/denied domains and CIDRs, ports,
  schemes, URL path prefixes), internal/private destination refusal unless
  `AllowPrivate` for local labs, token-bucket rate pacing, audit logs, and
  marker header override on plain HTTP. The sandbox passes the full rules as
  `VALARI_PROXY_SCOPE_RULES`. The proxy pins dials to validated IP literals
  (no re-resolution TOCTOU), enforces the internal-IP policy in
  `net.Dialer.Control`, revalidates redirects, and routes CONNECT through the
  same pinned safe dialer.
- `internal/sandbox`: Docker manager creates an internal network, a read-only
  proxy container (`cap-drop ALL`, `no-new-privileges`, memory/pids limits) and
  a read-only agent container (user 10001, tmpfs `/tmp`, `/work`,
  `/home/agent`, no-new-privileges, cap-drop ALL, no host mounts) with proxy env
  and `VALARI_MARKER_*`. A local manager exists only for explicit
  `VALARI_SANDBOX_MODE=local` development use.
- `opencode.EnvOptions`/orchestrator injects `VALARI_MARKER_HEADER` +
  `VALARI_MARKER_VALUE`; the plugin injects/overrides
  `X-Valari-Engagement` on all `valari_http_request` calls and forwards the
  marker to the browser bridge, whose context route adds it to every
  scoped browser request.

Build sandbox images (`deploy/sandbox/*.Dockerfile`) and set the image names via
`VALARI_SANDBOX_AGENT_IMAGE` / `VALARI_SANDBOX_PROXY_IMAGE`.

## 5. Destructive-command guardrails

- `internal/guardrail.CheckCommand` blocks destructive SQL, host destructive
  commands and fork bombs, application config/code writes, and
  download-and-execute pipelines.
- Integrated in `gateToolCall` **before** approval rules and scope denial
  decisions. Blocked calls create a `denied` tool call + system approval row
  and return `403 destructive_command_blocked`. Engagements opt in with
  `allow_destructive: true`.

## Environment variables

See `.env.example`:
`VALARI_SOURCE_SCAN_ROOTS`, `VALARI_SANDBOX_MODE`,
`VALARI_SANDBOX_AGENT_IMAGE`, `VALARI_SANDBOX_PROXY_IMAGE`,
`VALARI_SANDBOX_PROXY_PORT`, `VALARI_SANDBOX_ALLOW_PRIVATE`,
`VALARI_SANDBOX_WORKDIR`.

## Verification

- `internal/source`, `internal/guardrail`, `internal/egressproxy`,
  `internal/sandbox` unit tests.
- `internal/httpapi/phasea_test.go` integration test: source scan with fake
  model runner → validated candidate → finding; validation council; finding
  review; PoC proven/unproven runs (local sandbox); destructive guardrail gate
  block/opt-in.
- Full `go test ./...`, `go vet ./...`, web `tsc`/build, UI smoke.
