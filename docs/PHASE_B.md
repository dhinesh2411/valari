# Phase B — Consent, budgets, recon/ledger, known issues and triage (v2.5.0)

Phase B implements the P1 slice of the OpenHack-inspired roadmap clean-room in
Go/Next.js (no AGPL code copied).

## 1. Authorization consent, rules and budgets

- Engagements store `authorized_by`, `authorization_reference`,
  `authorization_confirmed` (+ timestamp) and `authorization_scope_hash`
  (SHA-256 of canonical scope JSON). Creation requires explicit consent and
  rejects bare wildcards. Any scope edit invalidates consent unless the same
  request re-confirms it, and task create/start enforce a current confirmed
  scope (`409 consent_required`).
- Rules: `allow_scanners`, `accept_invalid_tls`, `max_requests_per_second`
  (0.1-100), `rules_notes`, default `budget_minutes`/`budget_usd`,
  `recon_enabled`. `allow_scanners=false` denies scanner/fuzzer tools at the
  gate (`403 scanners_disabled`) and disables recon wordlists; `rules_notes`
  are appended to planner and worker prompts as authoritative constraints;
  recon and the sandbox egress proxy pace requests using the engagement RPS.
- Tasks: token/turn budgets plus `budget_usd`, `budget_seconds`, `cost_usd`,
  `auto_resume` (max 3 with backoff), `resume_count`, `auto_resume_count`, new
  `partial` status. Usage stores input/output tokens and cost; cost comes from
  provider-reported cost or profile price overrides / `model_pricing` patterns.
  `withinSessionBudget` stops a session mid-stream on token/turn/USD/time
  exhaustion; USD/time exhaustion finishes the task `partial` (resumable).
- Provider failover remains the existing ordered profile chain; auto-resume
  retries stalled tasks on transient provider errors (429/quota/timeouts/
  overloaded) up to 3 times.
- Pricing API/UI: `GET/POST /api/model-pricing`, `DELETE
  /api/model-pricing/{id}`; profile `provider`, `reasoning_effort` (rendered as
  agent option) and price overrides.

## 2. Mechanical recon + coverage ledger + swarm + chaining

- `internal/recon` deterministic, scope-safe prober: links, scripts,
  robots/sitemap/OpenAPI, built-in wordlist under discovered directories,
  soft-404 calibration, rate pacing, marker header, TLS option, request/route
  caps. Mirrors routes into `recon_routes` and `endpoints`.
- `internal/coverage` command-derived ledger: each completed tool call records
  method + templated path + host + attack-class set + identity set. Classes
  come from explicit `vulnerability_class` metadata and payload/command
  signatures. `Summarize` computes classes never tried, routes with no class,
  routes with ≤1 identity, least-tested routes, and planner prompt text.
- `POST /api/engagements/{id}/recon-runs` and `GET .../recon-routes`,
  `GET .../coverage-ledger`; UI `/recon`. Engagements can opt into quick recon
  at task start.
- Planner intents carry `family` (access_control, injection, auth_session,
  ssrf_files, client_side, business_logic, info_exposure, other); planner
  prompts include recon routes, command-derived gaps, family mix and shared
  notes; worker prompts include family playbook, shared notes, recon routes,
  existing findings and coverage gaps.
- Shared notes: `GET/POST /api/tasks/{id}/notes` plus gated worker tool
  `valari_share_note` (internal auto-approve rule).
- Chaining: `POST/GET /api/tasks/{id}/chains`, `GET /api/chains/{id}`; final
  advisory pass auto-runs at task completion when ≥2 findings exist. Stored
  chains reference only validated finding IDs.

## 3. Known-issue retest corpus

- `known_issues` per engagement/finding; a proven Phase A PoC upserts one.
- `POST /api/known-issues/{id}/retest` or
  `POST /api/engagements/{id}/known-issues/retest` runs scripts in the sandbox
  with `BASE_URL`/`TARGET_URL` and marker env; attack must exit 0 + print
  `VALARI-POC-CONFIRMED`, control must fail without the marker. Results:
  `reproduced | not_reproduced | inconclusive | failed`, with outputs stored.
- Advisory model matching (`POST /api/engagements/{id}/known-issues/match`)
  links findings to known issues (`findings.known_issue_id` + reason) and never
  drops or rewrites findings.
- UI `/known-issues` with corpus creation, retest all/one, runs, match passes.

## 4. Triage and daily-driver UX

- Finding triage `open|resolved|dismissed` + note + actor + history
  (`PATCH/GET /api/findings/{id}/triage`); same-engagement duplicate detection
  carries triage by fingerprint; findings list supports `triage_state` and
  `hide_dismissed=1`, URL-synced filters, dismissed toggle and client paging.
- `GET /api/findings/{id}/agent.md` Copy for Agent Markdown (credentials
  redacted; denied for blue role).
- Command palette (Ctrl/Cmd+K or `/`), error boundary around pages, stale
  server-version reload notice, and new nav pages Recon & Ledger / Known Issues.

## 5. Provider/model/cost breadth

- `GET /api/llm-providers/presets` and profile UI preset picker: OpenAI,
  Anthropic, Gemini, OpenRouter, DeepSeek, Groq, Mistral, xAI, Cerebras,
  Together, Fireworks, Perplexity, OpenCode Go, Ollama, LM Studio, custom and
  native.
- `reasoning_effort` stored on profiles and rendered in the opencode agent
  `options`; input/output price overrides; model pricing CRUD UI.

## Verification

- Unit tests: `internal/pricing`, `internal/coverage`, `internal/recon`,
  `internal/opencode` (worker permission + share_note), orchestrator prompt
  blocks/family normalization.
- Integration tests (`internal/httpapi/phaseb_test.go`): consent/rules/budget
  defaults and scope re-confirmation; recon run → routes → endpoints; coverage
  ledger from completed tool call; notes; chaining pass; known-issue
  retest/matching; provider presets/pricing/triage/Copy for Agent/
  carry-forward; USD/time partial budgets and auto-resume.
- UI: `npx tsc --noEmit`, `npm run build`, Playwright UI smoke (incl. `/recon`,
  `/known-issues`).
