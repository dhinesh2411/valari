# Platforms and deployment

Valari runs as a single Go server binary with the console embedded, so the same
API, gate, evidence, reporting and UI work on **Linux, macOS, Windows and
Android (Termux)**. The Docker sandbox/egress proxy and the browser bridge are
optional add-ons; the server itself has no OS-specific runtime dependency beyond
Go and PostgreSQL.

## Support matrix

| Platform | Native `valari` server | Docker sandbox + egress proxy | Browser bridge (Playwright) | Android companion | On-device Termux backend |
|---|---|---|---|---|---|
| **Linux** amd64 / arm64 | ✅ | ✅ (native Docker) | ✅ | connects remotely | — (Termux is Android) |
| **macOS** Intel / Apple Silicon | ✅ | ✅ (Docker Desktop) | ✅ | connects remotely | — |
| **Windows** 10/11 x64 / ARM64 | ✅ `valari.exe` | ✅ (Docker Desktop / WSL2) | ✅ | connects remotely | — |
| **Android** 8+ arm64 / x86_64 | — | — | — | ✅ APK | ✅ Termux (no root) |
| **Browser** | any modern browser against the embedded console | — | — | — | — |

> The Android app is a client for a Valari server; it can connect to a server
> running on Linux, macOS, Windows, Docker or Android/Termux.

## Builds for every platform

`scripts/build-platforms.sh` cross-compiles both `valari` and `valari-proxy`
with `CGO_ENABLED=0` for:

- Linux: `amd64`, `arm64` (`.tar.gz`)
- macOS: `amd64` (Intel), `arm64` (Apple Silicon) (`.tar.gz`)
- Windows: `amd64`, `arm64` (`.zip`)

```bash
./scripts/build-platforms.sh dist/platforms
# or: make platforms
```

Each archive contains `valari`, `valari-proxy`, `README.md`, `SECURITY.md` and
`LICENSE`; `dist/platforms/SHA256SUMS` verifies all files. The `platforms` CI
job runs this build and pure gate tests on Ubuntu, macOS and Windows.

## Linux

**Docker Compose (recommended):**

```bash
git clone https://github.com/dhinesh2411/valari.git
cd valari
./scripts/gen-env.sh
./scripts/compose.sh up -d --build
```

**Native binary:**

```bash
tar -xzf valari-2.6.0-linux-amd64.tar.gz
cd valari-2.6.0-linux-amd64
# Provide PostgreSQL 16 and VALARI_* settings (see .env.example in repo)
set -a; . /path/to/valari/.env; set +a
./valari -version
./valari            # applies migrations and serves http://127.0.0.1:8080
./valari-proxy      # optional: sandbox egress proxy (configured via VALARI_PROXY_*)
```

Runs on x86_64 servers, ARM64 cloud instances, Raspberry Pi-class Linux hosts
and WSL2. `valari-proxy` binds only inside the sandbox Docker network when used
by Valari's Docker manager.

## macOS (Intel + Apple Silicon)

**Docker Desktop:**

```bash
./scripts/gen-env.sh
./scripts/compose.sh up -d --build
```

**Native binary:**

```bash
tar -xzf valari-2.6.0-darwin-arm64.tar.gz   # or darwin-amd64 on Intel
cd valari-2.6.0-darwin-arm64
# Homebrew PostgreSQL or Docker Postgres:
#   brew install postgresql@16 && brew services start postgresql@16
export VALARI_DATABASE_URL='postgres://valari@127.0.0.1:5432/valari?sslmode=disable'
export VALARI_AUTH_PASSWORD='replace-me'
export VALARI_JWT_SECRET="$(openssl rand -base64 48)"
export VALARI_ENCRYPTION_KEY="$(openssl rand -base64 32)"
./valari
```

Notes:
- Binaries are built locally by CI/`build-platforms.sh` and are not Apple
  notarized; a downloaded archive may need `xattr -d com.apple.quarantine ...`
  or right-click → Open.
- Local shell tools used by agents (curl, python3, node, security CLIs) should
  be installed with Homebrew; Docker sandbox works with Docker Desktop.
- Playwright browser bridge works with Chromium via `CHROME_PATH` (for example
  `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`).

## Windows 10/11 (x64 + ARM64)

**Option A — Docker Desktop / WSL2 (recommended for the full lab):**

```powershell
wsl
cd /path/to/valari
./scripts/gen-env.sh
./scripts/compose.sh up -d --build
```

**Option B — native `valari.exe`:**

```powershell
Expand-Archive .\valari-2.6.0-windows-amd64.zip -DestinationPath C:\valari
cd C:\valari\valari-2.6.0-windows-amd64

# Configure PostgreSQL 16 (native installer or Docker Desktop), then:
$env:VALARI_DATABASE_URL = "postgres://valari:password@127.0.0.1:5432/valari?sslmode=disable"
$env:VALARI_AUTH_USERNAME = "admin"
$env:VALARI_AUTH_PASSWORD = "replace-me"
$env:VALARI_JWT_SECRET = "at-least-32-characters-long-random-secret"
$env:VALARI_ENCRYPTION_KEY = [Convert]::ToBase64String((1..32 | ForEach-Object { Get-Random -Maximum 256 }))
.\valari.exe -version
.\valari.exe
```

Notes:
- Windows process-tree cancellation uses `taskkill /T /F` (see
  `internal/procutil`); Unix builds use process groups.
- Local CLI tools and shell commands invoked by workers need PowerShell, Git
  Bash or WSL (`bash`, `curl`, etc.). For the Docker sandbox and
  `scripts/*.sh`, use WSL2 or Git Bash.
- The browser bridge runs with Node.js/Playwright on Windows; set `CHROME_PATH`
  to a Chromium/Chrome executable path.
- Mount paths in `deploy/docker-compose.yml` accept `VALARI_HOST_UNC` for
  Docker Desktop WSL2 hosts; Linux users can use `docker-compose.linux.yml`
  with `VALARI_HOST_HOME`.

## Android (companion + Termux local backend)

```bash
cd android
./gradlew :app:testDebugUnitTest :app:assembleDebug :app:assembleRelease :app:lintDebug
# app/build/outputs/apk/release/app-release.apk
```

- Remote mode: point the app at any Valari server (Linux/macOS/Windows/Docker),
  with same-origin enforcement, upload picker, authenticated report downloads
  and self-signed TLS opt-in.
- **Local mode (Android + Termux only):** the APK bundles cross-compiled
  `linux/arm64` + `linux/amd64` backend binaries and drives Termux's
  `RUN_COMMAND` intent to run a private Unix-socket PostgreSQL cluster and
  Valari on `127.0.0.1:8080`. No root is required. See
  [deploy/termux/README.md](../deploy/termux/README.md) and
  [android/README.md](../android/README.md).

## Platform-specific limitations

- Docker sandbox container images are Linux images; on macOS/Windows they run
  through Docker Desktop's Linux VM. `valari-proxy` is built for all platforms
  for development, but the supported sandbox deployment is the Linux proxy
  container.
- Termux local backend is Android-specific; Linux/macOS/Windows run the native
  server directly.
- Model-backed planner/worker sessions need the `opencode` CLI on the host
  running Valari (Linux/macOS/Windows/Android Termux). Manual features, recon,
  evidence, verification, reports and the demo work without a model.
