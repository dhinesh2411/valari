#!/usr/bin/env bash
# Cross-compile the Valari backend for Termux (64-bit ARM phones and x86_64
# emulators/devices). Output layout matches Android assets:
#   <out>/arm64-v8a/valari
#   <out>/x86_64/valari
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?usage: build-android-backend.sh <out-dir>}"
mkdir -p "$out/arm64-v8a" "$out/x86_64"
cd "$root"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o "$out/arm64-v8a/valari" ./cmd/valari
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "$out/x86_64/valari" ./cmd/valari
