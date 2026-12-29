# Valari Android companion

Native Android client for a self-hosted Valari 2.5 server. Valari is a Go
server + PostgreSQL + Next.js console + opencode/Docker workspaces, so it is not
embedded in the APK; this app is a hardened WebView shell around the console
already served by your server.

- **Package:** `com.dhinesh2411.valari`
- **Version:** 2.6.0 (versionCode 2)
- **Min SDK:** 26 (Android 8.0) · **Target SDK:** 34
- **Built with:** AGP 9.4.1, JDK 17, Go 1.26+ (Gradle cross-compiles the Termux
  backend binaries automatically), Android SDK platform 37.1 (Java only, no
  AndroidX/Compose dependencies)

## Local backend (Termux)

The app can run the full Valari backend locally on the device through
Termux (F-Droid/GitHub build required):

- **APK assets include cross-compiled backend binaries** for `arm64-v8a`
  (real phones) and `x86_64` (emulators) built from the Go sources by the
  Gradle build (`scripts/build-android-backend.sh`).
- **Local backend (Termux)** dialog: copy the one-time Termux setup command
  (`allow-external-apps=true`, `termux-reload-settings`, `termux-setup-storage`),
  grant the `com.termux.permission.RUN_COMMAND` permission, then **Install &
  start**. The app exports `valari-backend`, its SHA-256 and the helper script
  to `Downloads/Valari`, sends `start`/`stop`/`status` through Termux's
  documented `RUN_COMMAND` intent, and displays the generated admin credentials.
- The helper initializes a private PostgreSQL cluster in
  `~/.valari/pgdata`, creates the database automatically
  (`VALARI_DATABASE_AUTO_CREATE=true`), applies migrations and starts Valari
  on `http://127.0.0.1:8080` with PostgreSQL bound to a private Unix socket
  (`~/.valari/run/.s.PGSQL.54329`, no TCP listener).
- Sandbox mode is `local` (Docker/proxy/browser bridge are not available in
  Termux). `pkg install -y postgresql` is run automatically when missing;
  `opencode` CLI is optional for manual features and required for AI task
  sessions. See [`../deploy/termux/README.md`](../deploy/termux/README.md).

## Features

- First-run server setup with URL validation (root `http(s)://host[:port]` only;
  credentials, paths, queries and fragments are rejected and saved in
  `SharedPreferences`).
- Login and all console features run against the Valari server; the JWT stays
  in the WebView's `sessionStorage` (not in native prefs or bundled). The server
  remains the source of truth for consent, scope, approvals, RBAC, evidence and
  reports.
- Same-origin navigation stays in the WebView; external `http(s)`, `mailto:` and
  `tel:` links open the system browser/dialer. `file:`, `content:`, `intent:`,
  `javascript:` and other schemes are blocked.
- DOM storage / localStorage / sessionStorage / SSE / fetch / WebSocket support.
- File uploads through the Android document picker (`<input type=file>`).
- Authenticated blob downloads (Markdown reports, incident timelines, runbooks)
  are intercepted by a small injected script and saved to
  `Downloads/Valari/` on Android 10+ (or app-specific external Downloads on
  Android 8/9). Max 25 MiB per download.
- Dark Valari-themed UI, action-bar menu: Reload, Server settings, Open in
  browser, Clear site data, About.
- Native error panel with Retry / Server settings for unreachable servers, HTTP
  errors and TLS failures.
- Cleartext HTTP is permitted for self-hosted/LAN servers; HTTPS is recommended
  on untrusted networks. Self-signed TLS certificates are rejected by default
  and only accepted when the operator explicitly enables
  **Allow self-signed TLS certificates** in Server settings.

## Build

```bash
export JAVA_HOME=/path/to/jdk-17
export ANDROID_HOME=/path/to/android-sdk   # platform 37.1 + build-tools 37.0.0

cd android
./gradlew :app:testDebugUnitTest
./gradlew :app:assembleDebug
./gradlew :app:assembleRelease
```

Artifacts:

- `app/build/outputs/apk/debug/app-debug.apk`
- `app/build/outputs/apk/release/app-release.apk`

The release variant is minified/shrunk and, like the debug variant, is signed
with the local Android debug keystore so it is installable for sideloading.
Replace `signingConfig` in `app/build.gradle.kts` with your own release keystore
before distributing it.

Install over ADB:

```bash
adb install -r app/build/outputs/apk/release/app-release.apk
```

If the Gradle cache is already populated (for example after building
`opencode-mobile`), add `--offline` to the Gradle commands.

## First-run / emulator connection

1. Launch **Valari**.
2. Enter the server root URL, e.g. `https://valari.example.com` or
   `http://192.168.1.20:8080`.
3. Android emulator reaching a server on the host: `http://10.0.2.2:8080`.
4. Sign in with the normal Valari account.

To connect over HTTPS with a private CA, install the CA as a user certificate
(the network security config trusts `system` and `user` CAs). For a self-signed
certificate, enable the opt-in in Server settings only for a server you control.

## Security notes

- The app bundles no credentials, API keys, tokens or server defaults.
- `ValariAndroid` is a narrow `@JavascriptInterface` exposing only
  `saveBase64(filename, mime, base64)` (size-capped, filename sanitized,
  written via MediaStore/app-external Downloads) and `toast(message)`.
- **Clear site data** removes WebView cookies, WebStorage, cache and form data
  while keeping the saved server URL, forcing a fresh login.
- Release shrinking keeps `@JavascriptInterface` methods via
  `app/proguard-rules.pro`.
- The WebView denies geolocation and runtime permission requests (camera/mic);
  `allowFileAccess` is off and mixed content is never allowed.
- TLS verification is bypassed only when the user turns on the explicit
  self-signed-certificate opt-in.

## Limitations

- Requires network reachability to a running Valari server; the server
  itself (PostgreSQL, opencode, Docker sandbox/browser bridge) is not packaged
  in the APK.
- The Play Store/System WebView component should be updated for the modern
  Chromium engine required by the Next.js console.
- `targetSdk` is 34 intentionally (sideloaded companion; avoids Android 15
  forced edge-to-edge over the WebView). Bump and handle insets if targeting 35+.
