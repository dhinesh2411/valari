# How Valari compares

Valari sits in a different layer from a scanner or a single-purpose AI agent.
It is a **self-hosted control plane for authorized AI-assisted security work**:
it plans, gates, executes, verifies, records and reports, while keeping the
hard authorization boundary deterministic and outside the model.

This page is a qualitative comparison of common product categories as of
December 2026. It is not a benchmark of scanning accuracy, exploit coverage or
model quality, and third-party products change frequently — verify current
capabilities with each vendor. The reproducible Valari measurements are in
[BENCHMARKS.md](BENCHMARKS.md).

## Capability matrix

Legend: ✅ native/central to the product · ◐ partial, add-on or deployment-dependent
· — not a core function of the category.

| Capability | Valari | Burp Suite Pro | OWASP ZAP | Nessus / OpenVAS | Autonomous AI pentest agents (e.g. XBOW) | LLM pentest copilots (e.g. PentestGPT) | Caido |
|---|---|---|---|---|---|---|---|
| Deterministic, deny-wins scope gate before every action | ✅ | ◐ | ◐ | ◐ | ◐ | — | ◐ |
| Consent bound to exact scope hash (re-confirm on scope edit) | ✅ | — | — | — | — | — | — |
| Human / semi-human / full-auto modes with auditable rules | ✅ | ◐ | ◐ | ◐ | ◐ | ◐ | ◐ |
| Opaque-command and dangerous-flag human escalation | ✅ | ◐ | ◐ | ◐ | — | — | — |
| Immutable, SHA-256-hashed evidence attached to findings | ✅ | ◐ | ◐ | ◐ | ◐ | — | ◐ |
| Validation council + 2-of-2 verification + attack/control PoC proof | ✅ | — | — | — | ◐ | — | — |
| Command-derived coverage ledger + endpoint × class × principal matrix | ✅ | ◐ | ◐ | ◐ | — | — | ◐ |
| Deterministic recon and known-issue regression corpus | ✅ | ◐ | ◐ | ✅ | ◐ | — | ◐ |
| Bring-your-own model via opencode; no default model or vendor lock-in | ✅ | — | — | — | — | ◐ | — |
| Self-hosted control plane with server-enforced RBAC and audit log | ✅ | ◐ | ✅ | ✅ | ◐ | ◐ | ✅ |
| Scope-enforcing sandbox egress proxy with pinned DNS | ✅ | — | — | — | ◐ | — | — |
| Linux, macOS, Windows + Android companion with on-device Termux backend | ✅ | — | — | — | — | — | — |
| Open source (MIT) and reproducible local benchmarks | ✅ | — | ✅ | ✅ | — | ◐ | — |
| Native HTTP interception / manual pentest workbench | ◐ via replay + browser tool + CLI tools | ✅ | ✅ | — | — | — | ✅ |

## Where Valari is genuinely different

### 1. Authorization is deterministic and sits ahead of the model

Most AI security tools let a language model decide what to try next and then
hope the prompt keeps it in scope. Valari treats the model as an untrusted
planner and puts a deterministic gate in front of every call:

- scope is compiled with deny-wins matching, port/scheme/path-prefix rules and
  CIDR containment;
- authorization consent is bound to a SHA-256 hash of the exact scope, and a
  scope edit clears consent until re-confirmed;
- registry `args[]` are scanned for URLs, hosts, IPs and CIDRs; dangerous
  egress/file flags and opaque shell commands require a human even in full-auto;
- destructive-command guardrails block destructive SQL/shell patterns before
  approval rules are evaluated;
- every decision is persisted and visible to the operator.

That boundary is the product, not a prompt instruction.

### 2. Findings have to survive proof

Valari separates “the model said so” from “the evidence proves it”:

- every capture is immutable evidence with a SHA-256 over request + response;
- high/critical findings require evidence and can be replayed through the same
  gate;
- a verifier replays findings across principals and expects configurable
  signals (normalized/exact/status match) without following redirects;
- an advocate/skeptic/judge validation council reviews source-backed findings;
- PoC proof runs execute an attack script and a control script — the attack must
  print a marker observed from the live effect, the control must fail;
- proven PoCs become a known-issue regression corpus that can be retested later.

### 3. Coverage is an accountable ledger, not a feeling

Valari records what was actually tried. Completed tool calls feed a
route × vulnerability-class × identity ledger; endpoints are keyed by
engagement, host, method and path; and the UI shows clean/vulnerable/untested
cells per identity. Recon is deterministic and scope-safe, and the resulting
routes plus coverage gaps are injected into planner and worker prompts so the
next round works on the least-tested surface.

### 4. Model-agnostic and self-hosted by design

Valari does not ship a default model or forward data to a hosted backend. It
orchestrates [opencode](https://opencode.ai) sessions using the provider you
configure (OpenAI-compatible, Anthropic, Gemini, native opencode providers,
local relays, and more). API keys are encrypted at rest and never returned by
the API. Token, turn, USD and wall-clock budgets are tracked server-side.

### 5. One surface for offense, DFIR, blue and patch teams

RBAC roles (`offense`, `dfir`, `blue`, `patch`, `admin`) share the same
engagement while seeing only what they should: blue gets sanitized
evidence/findings and PoC payloads stripped; DFIR owns notes and timelines;
patch owns remediation status and retests; only admins control MCP servers and
destructive options. Triage, Copy for Agent handoff, SARIF/Markdown/HTML
reports and audit logs are built in.

### 6. Local-first deployment from laptop to phone

Two deployment paths are first-class:

- **Server / lab:** Go binary with embedded Next.js console, PostgreSQL, optional
  Docker sandbox with an egress proxy that enforces the full scope ruleset,
  pins validated dial IPs and blocks metadata/link-local SSRF.
- **Android:** a companion APK that can connect to a remote server or download
  its bundled cross-compiled backend into Termux and run PostgreSQL (Unix-socket
  only) plus the Valari server entirely on-device, with no root.

## Where Valari is not the right tool

- It is **not a proxy/scanner replacement**. Use Burp, Caido, ZAP, httpx,
  nuclei, sqlmap and friends as tools; Valari orchestrates and gates them.
- It is **not a compliance-only scanner** like Nessus/OpenVAS; it focuses on
  application/security assessment workflows, evidence and verification.
- It is **not magic**: model quality, installed CLI tools and `opencode`
  provider access determine how much autonomous work it can do. Manual
  features, recon, evidence, verification and reports work without a model.
- Autonomous agents are probabilistic; Valari reduces the blast radius with
  hard gates and proof, but a human remains responsible for authorization and
  scope.
