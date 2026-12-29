# Valari local backend in Termux

Valari can run entirely on an Android device inside
[Termux](https://f-droid.org/en/packages/com.termux/): the static Go backend
(`linux/arm64` or `linux/amd64`), a local PostgreSQL cluster, and the embedded
Next.js console served on `http://127.0.0.1:8080`.

The Android app (`com.dhinesh2411.valari`) drives this automatically from
**Local backend (Termux)**: it exports the matching backend binary to
`Downloads/Valari/valari-backend` and sends `start`/`stop`/`status` actions
through Termux's documented `RUN_COMMAND` intent. The helper script below is
embedded in the APK and can also be used manually.

## Requirements

- **Termux** (`com.termux`) from F-Droid or GitHub (not the obsolete Play Store
  build). 64-bit device (`arm64-v8a` phone/tablet or `x86_64` emulator).
- Termux storage access (`termux-setup-storage`) so Termux can read
  `/sdcard/Download/Valari/valari-backend`.
- PostgreSQL in Termux: the helper runs `pkg install -y postgresql` automatically
  when `initdb`/`pg_ctl` are missing, or install it manually:
  `pkg install -y postgresql`.
- Optional: the `opencode` CLI on Termux `PATH` for AI planner/worker sessions.
  Without it the server, console, recon, source scans, evidence, reports and
  manual features still run; task sessions fail until `opencode` is installed.
- Docker sandbox, egress-proxy container and the Playwright browser bridge are
  **not** available on Termux; the local backend configures
  `VALARI_SANDBOX_MODE=local` (PoC/known-issue scripts run under the Termux
  user with paths inside `~/.valari/workspaces`).

## Manual setup in Termux

```bash
# 1. One-time Termux setup
#    (the app's "Copy setup command" button copies the same line)
mkdir -p ~/.termux
grep -q '^allow-external-apps *= *true' ~/.termux/termux.properties 2>/dev/null \
  || printf '\nallow-external-apps=true\n' >> ~/.termux/termux.properties
termux-reload-settings
termux-setup-storage          # accept the storage permission dialog

# 2. Install the backend binary + helper
#    From the APK: open Local backend (Termux) → Install & start, or copy the
#    files manually:
mkdir -p ~/.valari/bin
cp /sdcard/Download/Valari/valari-backend ~/.valari/bin/valari
chmod 700 ~/.valari/bin/valari
cp /sdcard/Download/Valari/valari-termux.sh ~/.valari/termux-helper.sh
chmod 700 ~/.valari/termux-helper.sh

# 3. Start / inspect / stop
bash ~/.valari/termux-helper.sh start
bash ~/.valari/termux-helper.sh status
bash ~/.valari/termux-helper.sh stop
```

`start` prints one `HP_JSON:{...}` line containing the URL, generated admin
username/password, PostgreSQL state, backend version and whether `opencode` was
found. Open `http://127.0.0.1:8080` in the Android app (Local backend → Open
console, or Server URL `http://127.0.0.1:8080`) and sign in.

## What the helper does

- Stores everything under `~/.valari` (override with
  `VALARI_TERMUX_HOME`):
  - `bin/valari` — static backend binary (copied from shared storage, SHA-256
    checked when `valari-backend.sha256` is present).
  - `pgdata/` — PostgreSQL cluster initialized with
    `initdb -D pgdata -U valari -A trust --no-locale -E UTF8`; PostgreSQL
    listens only on the private Unix socket in `run/` (`listen_addresses = ''`,
    no TCP port).
  - `run/` — PostgreSQL Unix socket and `valari.pid`.
  - `logs/` — `valari.log`, `postgres.log`, `initdb.log`, `pkg-install.log`,
    `termux.log`.
  - `.env` (mode 0600) — generated once with random `VALARI_AUTH_PASSWORD`,
    `VALARI_JWT_SECRET` (base64 48 bytes) and `VALARI_ENCRYPTION_KEY`
    (base64 32 bytes).
- Starts PostgreSQL with a private Unix socket (no TCP listener; override the
  socket port label with `VALARI_PG_PORT`) and creates the `valari`
  database automatically via `VALARI_DATABASE_AUTO_CREATE=true` (no
  `psql`/`createdb` required). The backend DSN uses the Termux-private socket
  path, which other Android apps cannot reach.
- Starts `valari` on `127.0.0.1:8080` (override `VALARI_API_PORT`), applying
  migrations on boot.
- `VALARI_OPENCODE_BIN` defaults to `opencode`; set it before first `start`
  (or edit `.env`) to point at a custom Termux path.
- `VALARI_SOURCE_SCAN_ROOTS` defaults to the Termux `$HOME`; source scans are
  still restricted to canonicalized paths under that allowlist.
- Runs only on loopback; nothing is exposed on the LAN. The internal secret
  tokens live only in the mode-0600 `.env`; the Android app reads the generated
  admin password from the helper's `HP_JSON` status line and does not persist it.

## Backend build

Backend binaries are built by `scripts/build-android-backend.sh` (also invoked
by the Android Gradle build to populate APK assets):

```bash
scripts/build-android-backend.sh android/app/build/generated/backend-assets/backend
# -> arm64-v8a/valari, x86_64/valari
```

`VALARI_DATABASE_AUTO_CREATE=true` is implemented in
`internal/database.EnsureDatabase` and wired in `cmd/valari` for this local
flow; production deployments keep it off by default.

## Android app setup notes

- The app's **Local backend (Termux)** dialog checks Termux and the
  `com.termux.permission.RUN_COMMAND` permission, exports
  `valari-backend`, `valari-backend.sha256` and `valari-termux.sh` to
  `Downloads/Valari`, then runs `start`/`stop`/`status` via `RUN_COMMAND`.
- If Termux reports `allow-external-apps` errors, run the **Copy setup command**
  line in Termux and restart Termux.
- Android may stop Termux in the background; disable battery optimization for
  Termux (and keep its notification) if the local backend should stay up.

## Verification

The helper was exercised on the build host against the same embedded
PostgreSQL binaries used by the test suite: `start` initialized a cluster,
created the `valari` database, applied all migrations, started the server,
`/api/healthz` returned `{"status":"ok"}`, `/api/auth/login` worked with the
generated admin password, and `stop` shut down the server and PostgreSQL.
