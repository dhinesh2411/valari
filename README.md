<div align="center">

<img src="docs/assets/valari-logo.svg" width="96" alt="Valari logo">

# Valari

**Scope-gated, self-hosted AI security orchestration for authorized engagements.**

Valari plans, gates, executes, verifies, records and reports security testing work
while keeping authorization outside the model. The AI can propose; deterministic
policy decides what is allowed.

[![CI](https://github.com/dhinesh2411/valari/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dhinesh2411/valari/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-5eead4.svg)](LICENSE)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Next.js 15](https://img.shields.io/badge/Next.js-15-black?logo=nextdotjs)](web)
[![Platforms: Linux | macOS | Windows | Android](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Android-5eead4)](docs/PLATFORMS.md)
[![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)](deploy/docker-compose.yml)

[Features](#-features) · [Why Valari](#-why-valari) · [Benchmarks](#-benchmarks) · [Quick start](#-quick-start) · [Platforms](#-platforms) · [Docs](#-documentation)

</div>

> **Authorized testing only.** Valari is built for security assessments, labs
> and engagements where you have explicit permission to test the target. See
> [SECURITY.md](SECURITY.md).

---

![Valari task overview — light theme](docs/screenshots/03-task-overview.png)

<sub>All console screenshots use Valari's light theme; dark mode is built in too.</sub>

## ✨ Features

### Deterministic security gate (outside the model)
- **Fail-closed scope engine** — deny-wins domains/CIDRs, ports, schemes, URL
  path prefixes and host normalization against userinfo/IP tricks.
- **Consent bound to scope** — every engagement stores `authorized_by`,
  `authorization_reference` and a SHA-256 hash of the exact scope. Editing scope
  clears consent until re-confirmed. Background runners re-check consent.
- **Deterministic `args[]` extraction** — registry tool arguments are scanned
  for URLs, hosts, IPs, CIDRs and `host:port`; payloads, wordlists and headers
  are ignored. Out-of-scope targets are denied before review.
- **Opaque action escalation** — opaque `valari_run_command` calls and risky
  registry flags (proxy, target list, request file, redirects, DNS override)
  require a human even in full-auto.
- **Destructive guardrail** — destructive SQL/shell, host wipe/shutdown,
  app-config writes and download-and-execute pipelines are blocked before rules.
- **Three approval modes** — Human, Semi-human and Full-auto with editable
  rules, rule tester, expiry, audit trail and SSE live queue.

### Multi-agent orchestration via opencode
- Planner / worker / reporter sessions delegated to
  [opencode](https://opencode.ai) — **no default model or provider is seeded**.
- Bring your own provider: OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek,
  Groq, xAI, Cerebras, Together, Fireworks, Perplexity, OpenCode Go, Ollama,
  LM Studio, custom OpenAI-compatible and native opencode profiles.
- Parallel workers, model rotation/failover, token/turn/USD/wall-clock budgets,
  cost tracking, auto-resume and pause/stop controls.
- Default-deny opencode permissions: only exact `valari_*` tools are allowed;
  bash/webfetch/read/edit/execute stay denied.

### Evidence you can defend
- Immutable, **SHA-256-hashed evidence** for every captured HTTP request/response
  with replay through the same gate.
- **2-of-2 verification** with normalized/exact/status matchers, TLS/mTLS replay
  and per-attempt audit.
- **Validation council** — independent advocate / skeptic / judge review with
  evidence-verbatim source quotes.
- **PoC attack + control proof runs** — attack must show the observed effect
  marker, control must not; results are stored with outputs.
- **Known-issue regression corpus** — proven PoCs become retestable issues with
  reproduced / not-reproduced / inconclusive results.
- **Mechanical recon + command-derived coverage ledger** — scope-safe route
  discovery, endpoint × class × principal coverage matrix, and gap prompts that
  keep workers focused on untested surface.
- **Report engine** — branded HTML/PDF (screenshot + annotation aware),
  Markdown, SARIF, incident timelines, triage and Copy for Agent handoff.

### Team-ready controls
- Server-side RBAC: `offense`, `dfir`, `blue`, `patch`, `admin`.
- Blue sanitization (raw PoC/report routes denied, sanitized payloads and
  evidence); DFIR notes/timelines; patch workflow and retest automation.
- Per-engagement MCP server configs (admin-only writes/tests, SSRF-guarded).
- Out-of-band HTTP callback collector, webhook notifications, Prometheus
  metrics and audit log.

### Sandboxed execution and local-first deployment
- **Docker sandbox** — read-only agent container on an internal network plus a
  scope-enforcing egress proxy with pinned DNS/dial IPs, `net.Dialer.Control`
  internal-IP checks, rate pacing and engagement marker header.
- **Shared SSRF guard (`internal/netguard`)** for provider, MCP and recon HTTP
  clients; source scans restricted by a symlink-safe `VALARI_SOURCE_SCAN_ROOTS`
  allowlist.
- **Cross-platform deployment** — native `valari` builds for **Linux
  (amd64/arm64), macOS (Intel/Apple Silicon), Windows (x64/ARM64)** and Docker
  Compose, plus an **Android companion** with bundled Termux backend binaries
  for on-device local operation without root.

## 📸 Product tour

| Scope-gated task overview | Exploration graph |
|---|---|
| ![Task overview](docs/screenshots/03-task-overview.png) | ![Exploration graph](docs/screenshots/05-task-graph.png) |

| Findings and evidence | Coverage matrix |
|---|---|
| ![Findings](docs/screenshots/06-findings.png) | ![Coverage matrix](docs/screenshots/08-coverage-matrix.png) |

| Recon and coverage ledger | Login / console shell |
|---|---|
| ![Recon and ledger](docs/screenshots/09-recon-ledger.png) | ![Login](docs/screenshots/01-login.png) |

More screenshots: [engagements consent](docs/screenshots/02-engagements-consent.png),
[sessions & live events](docs/screenshots/04-task-sessions.png),
[finding detail](docs/screenshots/07-finding-detail.png),
[evidence traffic](docs/screenshots/10-evidence-traffic.png).

## 🧭 Why Valari

Valari is not a scanner wrapper with a chat box. It is the **control plane
around autonomous testing**:

| | Valari | Typical AI pentest agent | Scanner suite (Burp/ZAP/Nessus) |
|---|---|---|---|
| Hard scope + consent gate ahead of every action | ✅ deterministic | ◐ prompt-driven | ◐ per-tool config |
| Human / semi / full-auto with auditable rules | ✅ | ◐ | ◐ |
| Immutable evidence + verification + attack/control proof | ✅ | ◐ | ◐ raw findings |
| Coverage ledger + endpoint × class × identity matrix | ✅ | — | ◐ |
| Model-agnostic, self-hosted, no default model | ✅ | ◐ | — |
| Cross-platform: Linux, macOS, Windows, Android + Termux local backend | ✅ | — | — |
| Open source (MIT) with reproducible benchmarks | ✅ | — | ◐ |

**The short version:** Valari makes the model a replaceable worker inside a
deterministic, auditable safety system — not the authority. See
[docs/COMPARISON.md](docs/COMPARISON.md) for the full capability matrix with
Burp Suite, OWASP ZAP, Nessus/OpenVAS, Caido, XBOW and LLM copilots, and what
each category is actually good at.

## 📊 Benchmarks

Reproducible local measurements (WSL2, i7-11800H, Go 1.26.4, 2026-12-29).
Full methodology and raw output: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Guardrail hot path | Result | Memory | Allocs |
|---|---:|---:|---:|
| Scope evaluation — allowed URL | **843 ns/op** | 224 B | 8 |
| Parse + evaluate denied admin URL | **1.43 µs/op** | 424 B | 10 |
| Approval rules (deny / allow / internal) | **4.48 µs/op** | 909 B | 4 |
| `valari_http_request` parse + targets | **8.56 µs/op** | 2.8 KB | 45 |
| Shell curl parse + targets | **8.51 µs/op** | 2.8 KB | 44 |
| Registry `args[]` parse + dangerous flags | **11.21 µs/op** | 3.1 KB | 55 |

| Release gate scorecard | Result |
|---|---|
| Go unit + embedded-Postgres integration tests | **PASS** — 445 tests, 29 packages ok, 0 failures |
| Race detector (`httpapi`, `orchestrator`) | **PASS** — 0 races |
| `go vet` + `gofmt` | **PASS** — clean |
| End-to-end smoke suite | **PASS** — 32/32 checks |
| Node plugin/bridge tests + syntax | **PASS** — 18/18 tests |
| Web typecheck + build | **PASS** |
| Android unit tests / lint / APK builds | **PASS** — 5/5 tests, 0 lint errors |

- Local API health latency (300 requests, localhost): **p50 1.99 ms · p95 2.23 ms · ≈501 req/s**
- **Test-site benchmark:** synthetic loopback vulnerable site with **16 planted
  endpoints and 4 planted vulnerability patterns** → **16/16 routes discovered
  (100%)** in 19 requests / **14.1 ms**, **13/13 gate policy probes passed
  (100%)**, **≈1.07M scope evaluations/s** on the test-site URL.
- Artifacts: `bin/valari` ≈24 MB (console embedded), `valari-proxy` ≈6.4 MB,
  platform archives (Linux/macOS/Windows, amd64+arm64) ~11–12 MB each, Android
  release APK ≈17 MB with arm64 + x86_64 Termux backend binaries.
- Core pure-package coverage: guardrail **86.7%**, toolcall **83.3%**,
  approval **80.2%**, egressproxy **79.7%**, scope **71.7%**.

> No third-party accuracy benchmark is claimed: scanner recall and model output
> depend on target, tools and provider. These numbers measure Valari's own
> guardrail overhead and release verification. Run `./scripts/bench.sh` to
> reproduce the microbenchmarks.

## 🚀 Quick start

### Requirements
- Go **1.26+**, Node.js **22+**, PostgreSQL **16** (or Docker)
- Optional: [`opencode`](https://opencode.ai) CLI + a configured provider for
  AI task sessions (manual features, recon, evidence, verification, reports and
  the demo work without one)
- Optional: Android SDK 37.1 + JDK 17 for the Android app

### Run with Docker Compose

```bash
git clone https://github.com/dhinesh2411/valari.git
cd valari
./scripts/gen-env.sh        # writes .env with random secrets (0600)
# edit .env if needed (model/opencode paths, ports, CORS, etc.)
./scripts/compose.sh up -d --build
# open http://127.0.0.1:8080
```

### Run natively

```bash
cp .env.example .env
./scripts/gen-env.sh --force     # or edit .env and set the required secrets
set -a; . ./.env; set +a
make build                       # builds web/out + bin/valari + bin/valari-proxy
./bin/valari                     # applies migrations, serves http://127.0.0.1:8080
```

### Demo data

```bash
set -a; . ./.env; set +a
./scripts/seed_demo.sh
# login and select "DEMO - Northwind Portal"
```

The demo seeds a synthetic engagement with assets, endpoints, evidence,
findings, a completed task, sessions, graph nodes, approvals, recon routes,
coverage matrix cells, task notes and an attack chain. Everything is prefixed
`DEMO -` so it is never confused with live evidence.

## 🖥 Platforms

Valari ships for **Linux, macOS, Windows and Android** — not just mobile.
Full platform notes and per-OS instructions: [docs/PLATFORMS.md](docs/PLATFORMS.md).

| Platform | Server (`valari`) | Docker sandbox + proxy | Browser bridge | Android companion |
|---|---|---|---|---|
| **Linux** amd64 / arm64 | ✅ native `.tar.gz` | ✅ | ✅ | connects remotely |
| **macOS** Intel / Apple Silicon | ✅ native `.tar.gz` | ✅ Docker Desktop | ✅ | connects remotely |
| **Windows** 10/11 x64 / ARM64 | ✅ `valari.exe` `.zip` | ✅ Docker Desktop / WSL2 | ✅ | connects remotely |
| **Android** 8+ arm64 / x86_64 | ✅ in Termux | — | — | ✅ APK + Termux local backend |

### Build / download all platforms

```bash
./scripts/build-platforms.sh dist/platforms   # or: make platforms
# valari-2.6.0-linux-amd64.tar.gz    valari-2.6.0-linux-arm64.tar.gz
# valari-2.6.0-darwin-amd64.tar.gz   valari-2.6.0-darwin-arm64.tar.gz
# valari-2.6.0-windows-amd64.zip     valari-2.6.0-windows-arm64.zip
```

Each archive bundles `valari`, `valari-proxy`, README, SECURITY and LICENSE.
The same server and embedded console run natively on Linux, macOS and Windows;
`internal/procutil` handles process-group kill on Unix and `taskkill /T /F`
process-tree cleanup on Windows.

### Linux / macOS / Windows quick commands

```bash
# Linux or macOS (native)
tar -xzf valari-2.6.0-linux-amd64.tar.gz   # or darwin-arm64 / darwin-amd64
cd valari-2.6.0-linux-amd64 && ./valari -version

# Windows (PowerShell)
Expand-Archive .\valari-2.6.0-windows-amd64.zip -DestinationPath C:\valari
C:\valari\valari-2.6.0-windows-amd64\valari.exe -version

# Any OS with Docker Desktop / Docker Engine (recommended full lab)
./scripts/gen-env.sh && ./scripts/compose.sh up -d --build
```

On Windows, use WSL2 or Git Bash for `scripts/*.sh` and shell-based worker
tools, or run the server natively with PostgreSQL 16 and PowerShell/Git Bash
CLIs. See [docs/PLATFORMS.md](docs/PLATFORMS.md) for environment setup on each
OS.

### Android + Termux

The Android companion lives in [`android/`](android/README.md):

- Connects to a remote Valari server (Linux/macOS/Windows/Docker/Android) with
  same-origin enforcement, file uploads, self-signed TLS opt-in, authenticated
  blob report downloads and clear-site-data.
- **Local backend (Termux)**: bundles cross-compiled static backend binaries
  (`arm64-v8a`, `x86_64`) in the APK, exports them to shared storage with
  SHA-256, and drives Termux's `RUN_COMMAND` intent to initialize PostgreSQL on a
  private Unix socket, create the database, migrate and start Valari on
  `http://127.0.0.1:8080` — no root required.

```bash
cd android
./gradlew :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease :app:lintDebug
# app/build/outputs/apk/release/app-release.apk
```

Manual Termux setup, architecture and security notes:
[deploy/termux/README.md](deploy/termux/README.md).

## 🏗 Architecture

```mermaid
flowchart LR
  subgraph Client["Operator surfaces"]
    UI["Next.js console<br/>browser · Linux · macOS · Windows"]
    AND["Android client"]
    API_CLIENT["REST / SSE / CLI"]
  end

  subgraph Server["Valari Go server"]
    HTTP["HTTP API + RBAC"]
    GATE["Scope + consent + guardrail + approval gate"]
    ORCH["Orchestrator<br/>planner / workers / budgets"]
    EV["Evidence store<br/>SHA-256 immutable"]
    VERIFY["Verifier + validation council<br/>+ PoC attack/control proof"]
    RECON["Recon + coverage ledger"]
    REPORT["HTML / Markdown / SARIF reports"]
  end

  PG[("PostgreSQL 16")]
  OC["opencode sessions<br/>bring-your-own model"]
  SBX["Docker sandbox + egress proxy<br/>or local/Termux sandbox"]
  TARGET["Authorized target"]

  UI --> HTTP
  AND --> HTTP
  API_CLIENT --> HTTP
  HTTP --> GATE
  GATE --> ORCH
  ORCH --> OC
  OC --> GATE
  ORCH --> SBX
  SBX --> TARGET
  SBX --> EV
  HTTP --> EV
  HTTP --> VERIFY
  HTTP --> RECON
  HTTP --> REPORT
  HTTP --> PG
  ORCH --> PG
```

**Core invariants:** scope before rules · plugin is the only tool path · no
default model · DB-backed usage/budgets · no SQL outside `internal/store` ·
forward-only migrations · secrets never leave the server · evidence immutable
and hashed · approvals terminal once decided · SSE is a notification channel,
REST is the source of truth.

Deeper reading: [ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[API.md](docs/API.md) · [SCHEMA.md](docs/SCHEMA.md) ·
[OPENCODE_AGENTS.md](docs/OPENCODE_AGENTS.md) ·
[FAILURE_MODES.md](docs/FAILURE_MODES.md).

## 📚 Documentation

| Document | What it covers |
|---|---|
| [docs/API.md](docs/API.md) | REST/SSE endpoints, roles, gate behavior, reports, security notes |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data model, invariants, hardening, phase history |
| [docs/SCHEMA.md](docs/SCHEMA.md) | Tables, enums, migrations and verification matrices |
| [docs/OPENCODE_AGENTS.md](docs/OPENCODE_AGENTS.md) | Role configs, permissions, plugin tools, browser/MCP behavior |
| [docs/OPENCODE_INTEGRATION.md](docs/OPENCODE_INTEGRATION.md) | opencode driver, provider config, workspace isolation |
| [docs/PHASE_A.md](docs/PHASE_A.md) | Source scans, validation council, PoC proof, sandbox/egress proxy, guardrails |
| [docs/PHASE_B.md](docs/PHASE_B.md) | Consent, budgets/cost, recon + ledger, notes/chains, known issues, triage |
| [docs/COVERAGE_SPEED.md](docs/COVERAGE_SPEED.md) | Coverage profiles and sizing for short events |
| [docs/REPORTING.md](docs/REPORTING.md) | HTML/PDF/Markdown/SARIF reporting and branding |
| [docs/VERIFIER.md](docs/VERIFIER.md) | Evidence verification semantics and matching modes |
| [docs/RED_TEAM_TOOLING.md](docs/RED_TEAM_TOOLING.md) | Red-team planning and skill-aware playbooks |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Operations, deployment, recovery and troubleshooting |
| [docs/FAILURE_MODES.md](docs/FAILURE_MODES.md) | Failure behavior and probes |
| [docs/COMPARISON.md](docs/COMPARISON.md) | How Valari compares with other tool categories |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Reproducible micro + test-site measurements and methodology |
| [docs/PLATFORMS.md](docs/PLATFORMS.md) | Linux, macOS, Windows and Android support, builds and run notes |
| [deploy/termux/README.md](deploy/termux/README.md) | Local on-device backend in Termux |
| [android/README.md](android/README.md) | Android APK build, features, local backend flow |
| [SECURITY.md](SECURITY.md) | Authorized-use policy and vulnerability reporting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, tests and invariants |

## 🧪 Verification

```bash
gofmt -l .
go vet ./...
go test ./... -count=1 -timeout 600s
go test -race ./internal/httpapi ./internal/orchestrator -count=1 -timeout 300s
./scripts/bench.sh

# UI + plugin + bridge
cd web && npm ci --no-audit --no-fund && npx tsc --noEmit && npm run build && cd ..
node --check internal/opencode/plugin/valari.js
node --check browser-bridge/server.js
node --test internal/opencode/plugin/session_helpers.test.mjs \
  browser-bridge/session_key.test.mjs browser-bridge/websocket_scope.test.mjs
```

Integration tests use an embedded PostgreSQL instance (first run downloads
binaries into `.cache/embedded-pg`) or `VALARI_TEST_DATABASE_URL`. Set
`VALARI_SKIP_DB_TESTS=1` to skip database-backed tests.

## 🗂 Repository layout

```text
cmd/valari              server binary (embeds web/out)
cmd/valari-proxy        scope-enforcing sandbox egress proxy
cmd/mcp-echo            tiny test MCP server
cmd/seed-demo           demo data loader
internal/               Go packages (gate, orchestrator, store, reports, ...)
web/                    Next.js 15 console (static export)
android/                Android companion app (Java, AGP 9)
browser-bridge/         Playwright browser bridge + screenshots
deploy/                 Docker, sandbox images, Termux backend
benchmarks/testsite/    loopback vulnerable test-site benchmark fixture
db/migrations/          forward-only PostgreSQL migrations
docs/                   architecture, API, reports, benchmarks, screenshots
scripts/                build, env, smoke, benchmark and helper scripts
```

## ⚖️ License

MIT © 2026 Dhinesh — see [LICENSE](LICENSE).
