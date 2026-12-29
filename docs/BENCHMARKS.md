# Benchmarks and release scorecard

Valari publishes reproducible, local measurements for its **deterministic
security gates** and release verification. We do not claim third-party
scanning-accuracy superiority: the numbers below measure guardrail overhead
and project verification, not how many vulnerabilities an LLM or scanner finds.

- **Date:** 2026-12-29
- **Host:** WSL2 on 11th Gen Intel Core i7-11800H, 8 logical CPUs visible,
  Linux amd64, Go 1.26.4, Node 22, JDK 17 / Android SDK 37.1
- **Data:** seeded `DEMO - Northwind Portal` local server with embedded
  PostgreSQL; no external network or model calls
- **Reproduce:** `./scripts/bench.sh` and the commands in each section

## 1. Guardrail hot-path microbenchmarks

`go test -run='^$' -bench=. -benchmem -benchtime=1s -count=3` over the pure
packages that run before any tool can execute. Values are the mean of three
runs (± <2%).

| Benchmark | Time / op | Memory / op | Allocs / op | What it measures |
|---|---:|---:|---:|---|
| `BenchmarkEvaluateURLAllow` | **843 ns** | 224 B | 8 | Full scope rule evaluation of an allowed HTTPS URL (host, port, scheme, denied paths) |
| `BenchmarkEvaluateParseDeny` | **1.43 µs** | 424 B | 10 | Parse + evaluate a denied admin URL (fail-closed path) |
| `BenchmarkParseHTTP` | **8.56 µs** | 2,834 B | 45 | Parse + target extraction for `valari_http_request` |
| `BenchmarkParseShellCurl` | **8.51 µs** | 2,754 B | 44 | Shell command tokenization + target extraction |
| `BenchmarkParseRegistryArgs` | **11.21 µs** | 3,114 B | 55 | Registry `args[]` target extraction + dangerous-flag scan |
| `BenchmarkEvaluateRules` | **4.48 µs** | 909 B | 4 | Approval-rule matching across deny/allow/internal rules |

A typical gated request therefore spends **~10–25 µs of deterministic CPU**
in target parsing, scope evaluation and rule matching before the actual tool or
network call — negligible next to a model turn or a real HTTP request, and it
cannot be skipped by the agent.

## 2. Deliberately vulnerable test-site benchmark

`benchmarks/testsite` starts a **loopback synthetic vulnerable test site** with
16 planted endpoints and four planted vulnerability patterns (unauthenticated
`/debug/config` metadata, permissive CORS credentials on `/api/login`, exposed
`/admin`, and unauthenticated `/api/users` + `/api/orders` data). It then runs
Valari's real deterministic layers against that fixture: scope-compiled recon,
gate policy probes with explicit allow/deny ground truth, an approval-rule check
and a scope-evaluation throughput loop. The command exits non-zero on any
regression.

```bash
go run ./benchmarks/testsite        # also run by ./scripts/bench.sh
```

| Metric | Result |
|---|---:|
| Planted endpoints discovered | **16 / 16 (100%)** |
| Recon HTTP requests | **19** |
| Recon wall time | **14.1 ms** |
| Route sources | link 9 · candidate 4 · base 1 · robots 1 · script 1 |
| Gate policy probes (allow + deny ground truth) | **13 / 13 (100%)** |
| Approval rule (GET read auto-approve) | **pass** |
| Scope evaluation on test-site URL | **≈ 1.07M evals/s** (932 ns/op, 20k iterations) |

This measures deterministic recon coverage and policy accuracy on a known
fixture — it is **not** an LLM discovery score and does not compare scanning
accuracy to third-party tools.

## 3. Local API latency

300 sequential `GET /api/healthz` requests against the demo server on
localhost (Python `urllib`, includes client overhead):

| Metric | Result |
|---|---:|
| p50 latency | **1.99 ms** |
| p95 latency | **2.23 ms** |
| Mean latency | **2.00 ms** |
| Throughput | **≈ 501 req/s** |

This is a sanity check of the embedded Go server + PostgreSQL path, not a
capacity benchmark for production hardware.

## 4. Core package test coverage

`go test -cover` on the security-critical pure packages (Android/HTTP
integration tests cover the broader workflow):

| Package | Statement coverage |
|---|---:|
| `internal/guardrail` | **86.7%** |
| `internal/toolcall` | **83.3%** |
| `internal/approval` | **80.2%** |
| `internal/egressproxy` | **79.7%** |
| `internal/scope` | **71.7%** |
| `internal/source` | **63.3%** |
| `internal/opencode` | **63.5%** |
| `internal/netguard` | **62.8%** |

`internal/orchestrator` is exercised primarily end-to-end by the
`internal/httpapi` integration suite (embedded PostgreSQL + scripted opencode
runner), so its package-local coverage is intentionally low (4.9%).

## 5. Release verification scorecard

| Gate | Result |
|---|---|
| Go test suite (`go test ./...`) | **PASS** — 445 tests (incl. subtests), 29 testable packages ok, 0 failures (unit + embedded-Postgres integration; HTTP UI, gate, RBAC, verifier, budgets, recon, source scans, known issues) |
| Go race detector (`go test -race ./internal/httpapi ./internal/orchestrator`) | **PASS** — 0 races |
| Go vet + gofmt | **PASS** — clean |
| End-to-end smoke (`scripts/smoke.sh`) | **PASS** — 32/32 checks |
| Node tests (plugin helpers + browser bridge) | **PASS** — 18/18 (`session_helpers` 11, bridge 7) |
| Node syntax (`node --check`) | **PASS** — plugin + browser bridge |
| Web typecheck + build (`tsc --noEmit`, `npm run build`) | **PASS** |
| Android unit tests (`testDebugUnitTest`) | **PASS** — 5/5 |
| Android lint (`lintDebug`) | **PASS** — 0 errors |
| Android debug + release builds | **PASS** — 19 MB / 17 MB APKs with embedded arm64 + x86_64 Termux backend binaries |
| Cross-platform builds (Linux, macOS, Windows; amd64 + arm64) | **PASS** — `scripts/build-platforms.sh` produces 6 server+proxy archives |
| Platform CI matrix (Ubuntu, macOS, Windows) | **PASS** — pure gate tests + cross-build job |
| Test-site benchmark (`benchmarks/testsite`) | **PASS** — 16/16 routes, 13/13 gate probes, ≈1.07M scope evals/s |
| Secrets / config hygiene | **PASS** — no default model, API keys encrypted at rest, evidence SHA-256 hashed |

### Build footprint

| Artifact | Size |
|---|---:|
| `bin/valari` (Go server + embedded console) | ~24 MB |
| `bin/valari-proxy` (sandbox egress proxy) | ~6.4 MB |
| Static web console (`web/out`) | ~2.2 MB |
| Valari Android release APK (with Termux backend binaries) | ~17 MB |

## 6. What these numbers do not claim

- **No third-party accuracy benchmark.** Scanner precision/recall depends on
  target, configuration and model; we do not fabricate comparative scores.
- **No model inference timing.** LLM latency/cost depends on the provider and
  model you configure in `llm_profiles`; Valari tracks it per session in the
  database.
- **Microbenchmarks are not end-to-end SLA.** The localhost health timing
  includes a Python client and embedded PostgreSQL; use your own load test for
  production sizing.
- **Android/Termux was verified on the build host:** the helper created a
  PostgreSQL cluster and database, applied migrations, started the server,
  answered `/api/healthz`, accepted admin login, stopped cleanly, and rejected
  a checksum-mismatched backend binary. A physical device run depends on the
  installed Termux build and Android background policy.
