#!/usr/bin/env bash
# Valari Termux local backend helper.
#
# Installed/invoked by the Valari Android app through Termux's documented
# RUN_COMMAND intent (com.termux.RUN_COMMAND -> com.termux.app.RunCommandService).
# It can also be run manually inside Termux:
#
#   bash valari-termux.sh start|stop|restart|status
#
# Everything lives under $HOME/.valari (override with VALARI_TERMUX_HOME):
#   bin/valari       backend binary (linux/arm64 or linux/amd64; static Go)
#   pgdata/           local PostgreSQL cluster initialized with initdb
#   run/              PID + PostgreSQL Unix socket directory
#   logs/             valari.log, postgres.log, initdb.log, pkg-install.log
#   .env              generated mode-0600 configuration (JWT/DB/encryption keys)
#   workspaces/       opencode workspaces
#
# The backend binary can be supplied by the Android app in shared storage
# (/sdcard/Download/Valari/valari-backend) or via VALARI_BACKEND_BIN.
# `start` auto-runs `pkg install -y postgresql` if initdb/pg_ctl are missing.
# Machine-readable actions print one line: HP_JSON:{...}

set -u

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
HOME_DIR="${HOME:-/data/data/com.termux/files/home}"
HP_HOME="${VALARI_TERMUX_HOME:-$HOME_DIR/.valari}"
HP_BIN="$HP_HOME/bin/valari"
HP_PGDATA="$HP_HOME/pgdata"
HP_RUN="$HP_HOME/run"
HP_LOGS="$HP_HOME/logs"
HP_ENV="$HP_HOME/.env"
HP_PID="$HP_RUN/valari.pid"
PG_BIN="${VALARI_PG_BIN:-$PREFIX/bin}"
PG_PORT="${VALARI_PG_PORT:-54329}"
PG_DB="${VALARI_PG_DATABASE:-valari}"
API_PORT="${VALARI_API_PORT:-8080}"
API_URL="${VALARI_API_URL:-http://127.0.0.1:$API_PORT}"
HELPER_VERSION="2"

S_STATUS="error"
S_URL="$API_URL"
S_ADMIN_USER="admin"
S_ADMIN_PASSWORD=""
S_DB="unknown"
S_PID=""
S_VERSION=""
S_OPENCODE="false"
S_DETAIL=""
S_BINARY=""

mkdir -p "$HP_HOME" "$HP_RUN" "$HP_LOGS" 2>/dev/null || true
chmod 700 "$HP_HOME" "$HP_RUN" 2>/dev/null || true

log() {
  printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || echo now)" "$*" >>"$HP_LOGS/termux.log" 2>/dev/null
}

json_escape() {
  local s="${1:-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/ }"
  s="${s//$'\r'/ }"
  s="${s//$'\t'/ }"
  printf '%s' "$s"
}

emit_json() {
  printf 'HP_JSON:{"status":"%s","url":"%s","adminUser":"%s","adminPassword":"%s","db":"%s","pid":"%s","version":"%s","opencode":%s,"detail":"%s","binary":"%s","helper":%s}\n' \
    "$(json_escape "$S_STATUS")" \
    "$(json_escape "$S_URL")" \
    "$(json_escape "$S_ADMIN_USER")" \
    "$(json_escape "$S_ADMIN_PASSWORD")" \
    "$(json_escape "$S_DB")" \
    "$(json_escape "$S_PID")" \
    "$(json_escape "$S_VERSION")" \
    "${S_OPENCODE:-false}" \
    "$(json_escape "$S_DETAIL")" \
    "$(json_escape "$S_BINARY")" \
    "${HELPER_VERSION}"
}

env_value() { # key
  [ -f "$HP_ENV" ] || return 0
  sed -n "s/^$1=//p" "$HP_ENV" | tail -n 1 | tr -d '\r'
}

read_env_state() {
  local pw url op
  pw="$(env_value VALARI_AUTH_PASSWORD)"
  [ -n "$pw" ] && S_ADMIN_PASSWORD="$pw"
  url="$(env_value VALARI_API_URL)"
  [ -n "$url" ] && S_URL="$url"
  op="$(env_value VALARI_OPENCODE_BIN)"
  [ -n "$op" ] || op="${VALARI_OPENCODE_BIN:-opencode}"
  if command -v "$op" >/dev/null 2>&1 || [ -x "$op" ]; then
    S_OPENCODE="true"
  else
    S_OPENCODE="false"
  fi
}

find_shared_file() { # filename
  local name="$1" dir f
  for dir in "${VALARI_SHARED_DIR:-}" "$HOME_DIR/storage/downloads/Valari" "/sdcard/Download/Valari" "/storage/emulated/0/Download/Valari"; do
    [ -n "$dir" ] || continue
    f="$dir/$name"
    if [ -r "$f" ]; then
      printf '%s' "$f"
      return 0
    fi
  done
  return 1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
  fi
}

ensure_binary() {
  local src hashfile want got
  src="${VALARI_BACKEND_BIN:-}"
  if [ -z "$src" ]; then
    src="$(find_shared_file valari-backend || true)"
  fi
  if [ -n "$src" ] && [ -r "$src" ]; then
    hashfile="$(dirname "$src")/valari-backend.sha256"
    if [ -r "$hashfile" ] && { command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1; }; then
      want="$(awk '{print $1}' "$hashfile" 2>/dev/null | head -n 1)"
      got="$(sha256_of "$src")"
      if [ -n "$want" ] && [ -n "$got" ] && [ "$want" != "$got" ]; then
        S_DETAIL="Backend binary checksum mismatch (expected $want, got $got). Re-export from the app."
        return 1
      fi
    fi
    mkdir -p "$HP_HOME/bin"
    if cp "$src" "$HP_BIN.tmp" 2>>"$HP_LOGS/termux.log" && chmod 700 "$HP_BIN.tmp" && mv "$HP_BIN.tmp" "$HP_BIN"; then
      S_BINARY="$HP_BIN"
      return 0
    fi
    rm -f "$HP_BIN.tmp" 2>/dev/null || true
    S_DETAIL="Could not install backend binary from $src"
    return 1
  fi
  if [ -x "$HP_BIN" ]; then
    S_BINARY="$HP_BIN"
    return 0
  fi
  S_DETAIL="Backend binary not found. In the app tap Install & start (exports valari-backend to Downloads/Valari), or copy valari-backend to /sdcard/Download/Valari and grant Termux storage access."
  return 1
}

ensure_pg_tools() {
  if [ -x "$PG_BIN/initdb" ] && [ -x "$PG_BIN/pg_ctl" ]; then
    return 0
  fi
  if [ "${VALARI_NO_PKG_INSTALL:-0}" != "1" ] && command -v pkg >/dev/null 2>&1; then
    log "installing postgresql via pkg"
    {
      echo "=== $(date '+%Y-%m-%dT%H:%M:%S') pkg install -y postgresql"
      pkg install -y postgresql
    } >>"$HP_LOGS/pkg-install.log" 2>&1 || true
  fi
  if [ ! -x "$PG_BIN/initdb" ] || [ ! -x "$PG_BIN/pg_ctl" ]; then
    S_DETAIL="PostgreSQL tools not found in $PG_BIN. In Termux run: pkg install -y postgresql (then retry). See $HP_LOGS/pkg-install.log"
    return 1
  fi
  return 0
}

pg_running() {
  [ -s "$HP_PGDATA/PG_VERSION" ] || return 1
  [ -x "$PG_BIN/pg_ctl" ] || return 1
  "$PG_BIN/pg_ctl" -D "$HP_PGDATA" status >/dev/null 2>&1
}

pg_start() {
  ensure_pg_tools || return 1
  mkdir -p "$HP_PGDATA" "$HP_RUN" "$HP_LOGS"
  if [ ! -s "$HP_PGDATA/PG_VERSION" ]; then
    log "initdb $HP_PGDATA"
    if ! "$PG_BIN/initdb" -D "$HP_PGDATA" -U valari -A trust --no-locale -E UTF8 >"$HP_LOGS/initdb.log" 2>&1; then
      S_DETAIL="PostgreSQL initdb failed: $(tail -n 4 "$HP_LOGS/initdb.log" 2>/dev/null | tr '\n' ' ')"
      return 1
    fi
  fi
  if pg_running; then
    S_DB="running"
    return 0
  fi
  # Bind PostgreSQL to a private Unix socket only (no TCP listener): other
  # apps on the device cannot reach it, and the Termux home directory is
  # inaccessible to other app sandboxes.
  if [ -f "$HP_PGDATA/postgresql.conf" ]; then
    if grep -q "^listen_addresses" "$HP_PGDATA/postgresql.conf"; then
      sed -i "s/^listen_addresses.*/listen_addresses = ''/" "$HP_PGDATA/postgresql.conf" 2>/dev/null || true
    else
      echo "listen_addresses = ''" >>"$HP_PGDATA/postgresql.conf"
    fi
  fi
  chmod 700 "$HP_RUN" 2>/dev/null || true
  log "starting postgres on unix socket $HP_RUN/.s.PGSQL.$PG_PORT"
  if ! "$PG_BIN/pg_ctl" -D "$HP_PGDATA" -l "$HP_LOGS/postgres.log" \
      -o "-p $PG_PORT -k $HP_RUN" -w -t 30 start >/dev/null 2>&1; then
    S_DETAIL="PostgreSQL failed to start: $(tail -n 5 "$HP_LOGS/postgres.log" 2>/dev/null | tr '\n' ' ')"
    return 1
  fi
  if pg_running; then
    S_DB="running"
    return 0
  fi
  S_DETAIL="PostgreSQL did not become ready (see $HP_LOGS/postgres.log)"
  return 1
}

gen_b64() { # bytes
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$1" | tr -d '\n'
  else
    head -c "$1" /dev/urandom | base64 | tr -d '\n'
  fi
}

gen_hex() { # bytes
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

ensure_env() {
  local pw jwt enc op
  if [ -s "$HP_ENV" ]; then
    read_env_state
    return 0
  fi
  log "generating $HP_ENV"
  pw="$(gen_hex 16)"
  jwt="$(gen_b64 48)"
  enc="$(gen_b64 32)"
  op="${VALARI_OPENCODE_BIN:-opencode}"
  mkdir -p "$HP_HOME" "$HP_HOME/workspaces"
  (
    umask 077
    cat >"$HP_ENV" <<EOF
VALARI_DATABASE_URL='host=$HP_RUN port=$PG_PORT user=valari dbname=$PG_DB sslmode=disable'
VALARI_DATABASE_AUTO_CREATE=true
VALARI_MIGRATE=true
VALARI_ADDR=127.0.0.1:$API_PORT
VALARI_API_URL=$API_URL
VALARI_AUTH_USERNAME=admin
VALARI_AUTH_PASSWORD=$pw
VALARI_JWT_SECRET=$jwt
VALARI_ENCRYPTION_KEY=$enc
VALARI_OPENCODE_BIN=$op
VALARI_WORKDIR=$HP_HOME/workspaces
VALARI_SESSION_TIMEOUT=2h
VALARI_PLANNER_TIMEOUT=1h
VALARI_CORS_ORIGINS=$API_URL
VALARI_SANDBOX_MODE=local
VALARI_SANDBOX_ALLOW_PRIVATE=1
VALARI_SOURCE_SCAN_ROOTS=$HOME_DIR
EOF
  ) || {
    S_DETAIL="Could not write $HP_ENV"
    return 1
  }
  chmod 600 "$HP_ENV" 2>/dev/null || true
  read_env_state
  return 0
}

pid_from_file() {
  [ -r "$HP_PID" ] || return 0
  head -n 1 "$HP_PID" 2>/dev/null | tr -cd '0-9'
}

pid_alive() { # pid
  local pid="$1"
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  if [ -r "/proc/$pid/cmdline" ]; then
    tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -q "valari" || return 1
  fi
  return 0
}

port_open() { # port
  (exec 3<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1
}

detect_version() {
  if [ -x "$HP_BIN" ]; then
    "$HP_BIN" -version 2>/dev/null | head -n 1 | tr -d '\r'
  fi
}

cmd_status() {
  local pid
  read_env_state
  S_VERSION="$(detect_version)"
  pid="$(pid_from_file)"
  if pid_alive "$pid"; then
    S_PID="$pid"
  else
    S_PID=""
  fi
  if pg_running; then
    S_DB="running"
  else
    S_DB="stopped"
  fi
  if [ -x "$HP_BIN" ]; then
    S_BINARY="$HP_BIN"
  fi
  if [ -n "$S_PID" ]; then
    if [ "$S_DB" = "running" ]; then
      S_STATUS="running"
    else
      S_STATUS="error"
      S_DETAIL="valari process is running but PostgreSQL is stopped"
    fi
  elif [ ! -x "$HP_BIN" ]; then
    if [ -n "$S_DETAIL" ]; then
      S_STATUS="error"
    else
      S_STATUS="missing_binary"
      S_DETAIL="Local backend is not installed yet. Tap Install & start."
    fi
  elif [ -n "$S_DETAIL" ]; then
    S_STATUS="error"
  else
    S_STATUS="stopped"
    if [ "$S_OPENCODE" = "false" ]; then
      S_DETAIL="Local backend is stopped. OpenCode CLI was not found in Termux (optional for manual features; install it for AI tasks)."
    else
      S_DETAIL="Local backend is stopped."
    fi
  fi
  emit_json
  return 0
}

cmd_start() {
  local pid new_pid i
  S_DETAIL=""
  read_env_state
  pid="$(pid_from_file)"
  if pid_alive "$pid"; then
    if pg_running; then
      cmd_status
      return 0
    fi
    pg_start || {
      cmd_status
      return 1
    }
    cmd_status
    return 0
  fi
  ensure_binary || {
    cmd_status
    return 1
  }
  pg_start || {
    cmd_status
    return 1
  }
  ensure_env || {
    cmd_status
    return 1
  }
  mkdir -p "$HP_HOME/workspaces"
  log "starting valari: $HP_BIN"
  (
    set -a
    # shellcheck disable=SC1090
    . "$HP_ENV"
    set +a
    cd "$HP_HOME" || exit 1
    if command -v setsid >/dev/null 2>&1; then
      setsid "$HP_BIN" >>"$HP_LOGS/valari.log" 2>&1 </dev/null &
    else
      nohup "$HP_BIN" >>"$HP_LOGS/valari.log" 2>&1 </dev/null &
    fi
    echo $! >"$HP_PID"
  )
  new_pid="$(pid_from_file)"
  for i in $(seq 1 40); do
    if ! pid_alive "$new_pid"; then
      break
    fi
    if port_open "$API_PORT"; then
      break
    fi
    sleep 0.5
  done
  if [ -n "$new_pid" ] && pid_alive "$new_pid" && port_open "$API_PORT"; then
    log "valari started pid=$new_pid"
    cmd_status
    return 0
  fi
  S_DETAIL="valari failed to start on $API_URL: $(tail -n 6 "$HP_LOGS/valari.log" 2>/dev/null | tr '\n' ' ')"
  log "$S_DETAIL"
  cmd_status
  return 1
}

cmd_stop() {
  local pid i
  pid="$(pid_from_file)"
  if pid_alive "$pid"; then
    log "stopping valari pid=$pid"
    kill "$pid" 2>/dev/null || true
    for i in $(seq 1 20); do
      pid_alive "$pid" || break
      sleep 0.25
    done
    if pid_alive "$pid"; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$HP_PID" 2>/dev/null || true
  if pg_running; then
    log "stopping postgres"
    "$PG_BIN/pg_ctl" -D "$HP_PGDATA" -m fast -w -t 20 stop >/dev/null 2>&1 || true
  fi
  read_env_state
  S_VERSION="$(detect_version)"
  cmd_status
  return 0
}

action="${1:-status}"
case "$action" in
  status) cmd_status ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart)
    cmd_stop >/dev/null 2>&1 || true
    cmd_start
    ;;
  logs)
    tail -n "${2:-120}" "$HP_LOGS/valari.log" 2>/dev/null || true
    ;;
  *)
    S_DETAIL="unknown action: $action (use start|stop|restart|status|logs)"
    emit_json
    exit 2
    ;;
esac
