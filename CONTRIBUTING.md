# Contributing to Valari

Thanks for helping improve Valari. It is a security tool, so please keep the
hard invariants intact and add tests for every behavior change.

## Development setup

**Requirements:** Go 1.26+, Node.js 22+, PostgreSQL 16 (or Docker), optional
Android SDK 37.1 + JDK 17 for the Android companion.

```bash
# 1. Configure environment (generates random dev secrets)
cp .env.example .env
./scripts/gen-env.sh --force       # refuses to overwrite unless --force

# 2. Build the embedded web console + Go binaries
make build                          # -> bin/valari, bin/valari-proxy

# 3. Run against Postgres
set -a; . ./.env; set +a
./bin/valari                        # migrates on boot, serves http://127.0.0.1:8080
```

Or with Docker Compose:

```bash
./scripts/compose.sh up -d --build
```

Run the full verification before opening a PR:

```bash
gofmt -l .
go vet ./...
go test ./... -count=1 -timeout 600s
go test -race ./internal/httpapi ./internal/orchestrator -count=1 -timeout 300s

cd web && npm ci --no-audit --no-fund && npx tsc --noEmit && npm run build && cd ..
node --check internal/opencode/plugin/valari.js
node --check browser-bridge/server.js
node --test internal/opencode/plugin/session_helpers.test.mjs \
  browser-bridge/session_key.test.mjs browser-bridge/websocket_scope.test.mjs
```

Android (optional):

```bash
export JAVA_HOME=/path/to/jdk-17 ANDROID_HOME=/path/to/android-sdk
cd android
./gradlew :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease :app:lintDebug
```

## Non-negotiable invariants

1. **Scope before rules.** No approval rule may auto-approve an out-of-scope
   target. Malformed scope fails closed.
2. **Plugin-only tool path.** opencode agents default-deny built-ins and get
   exact `valari_*` tools; every call goes through the gate before touching the
   network or shell.
3. **No default model/provider.** Operators configure `llm_profiles`; never
   seed provider keys or a default model.
4. **Consent is bound to scope.** Changing scope must require re-confirmation;
   background jobs re-check consent and scope.
5. **Evidence is immutable and hashed.** New capture paths go through
   `store.CreateEvidence`.
6. **No SQL outside `internal/store`.** Handlers call typed store methods.
7. **Enums live in `internal/model` and DB CHECK constraints.** Update both.
8. **Migrations are forward-only.** Never edit an applied migration; add a new
   numbered file.
9. **Secrets stay server-side.** Never return encrypted keys or log request
   bodies/credentials.
10. **SSRF/egress protections are shared.** Use `internal/netguard` and the
    scope engine rather than bypassing them.
11. **Android/Termux helper:** do not expose a TCP PostgreSQL listener or
    persist credentials in the app; keep binary verification and secrets in
    mind.

## Pull request checklist

- [ ] Behavior change has unit tests and, for gate/API changes, an integration
      assertion.
- [ ] `gofmt`, `go vet`, `go test ./...`, race tests pass.
- [ ] UI changes pass `tsc --noEmit` and `npm run build`.
- [ ] Plugin changes pass `node --check`; browser bridge changes pass
      `node --test` and policy tests.
- [ ] Docs updated (`docs/API.md`, `docs/SCHEMA.md`, `docs/ARCHITECTURE.md`,
      README/benchmarks if relevant).
- [ ] No secrets, personal paths, real target data or fetched malware samples
      are committed.

## Code layout

| Path | Responsibility |
|---|---|
| `cmd/valari` | HTTP server binary (embeds `web/out`) |
| `cmd/valari-proxy` | Sandbox egress proxy enforcing compiled scope |
| `internal/httpapi` | HTTP handlers, RBAC, gate, reports, SSE |
| `internal/orchestrator` | planner/worker loops, budgets, verification, recon |
| `internal/scope`, `internal/toolcall`, `internal/approval`, `internal/guardrail` | pure deterministic security gate primitives |
| `internal/netguard`, `internal/egressproxy` | SSRF-safe clients and pinned egress proxy |
| `internal/opencode` | opencode config renderer, driver, embedded plugin |
| `internal/store` + `db/migrations` | PostgreSQL access and forward-only schema |
| `web/` | Next.js static console |
| `android/`, `deploy/termux/` | Android companion, Termux local backend |

## License

By contributing you agree that your contributions are licensed under the MIT
License (see [LICENSE](LICENSE)).
