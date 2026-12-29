#!/usr/bin/env bash
# Cross-compile Valari server + sandbox proxy for Linux, macOS and Windows.
# Usage: scripts/build-platforms.sh [out-dir]
# Produces versioned archives + SHA256SUMS for:
#   linux/amd64, linux/arm64, darwin/amd64, darwin/arm64,
#   windows/amd64, windows/arm64
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/dist/platforms}"
version="${VALARI_VERSION:-2.6.0}"
rm -rf "$out"
mkdir -p "$out"
cd "$root"

targets=(
  "linux amd64"
  "linux arm64"
  "darwin amd64"
  "darwin arm64"
  "windows amd64"
  "windows arm64"
)

for target in "${targets[@]}"; do
  read -r goos goarch <<<"$target"
  stage="$out/stage/valari-${version}-${goos}-${goarch}"
  mkdir -p "$stage"
  ext=""
  if [ "$goos" = "windows" ]; then ext=".exe"; fi
  echo "==> ${goos}/${goarch}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w" \
    -o "$stage/valari${ext}" ./cmd/valari
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w" \
    -o "$stage/valari-proxy${ext}" ./cmd/valari-proxy
  cp README.md SECURITY.md LICENSE "$stage/" 2>/dev/null || true
  if [ "$goos" = "windows" ]; then
    python3 - "$stage" "$out/valari-${version}-${goos}-${goarch}.zip" <<'PY'
import os, sys, zipfile
stage, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name in sorted(os.listdir(stage)):
        full = os.path.join(stage, name)
        if os.path.isfile(full):
            z.write(full, os.path.join(os.path.basename(stage), name))
PY
  else
    tar -C "$out/stage" -czf "$out/valari-${version}-${goos}-${goarch}.tar.gz" "valari-${version}-${goos}-${goarch}"
  fi
  rm -rf "$stage"
done
rmdir "$out/stage" 2>/dev/null || true
( cd "$out" && sha256sum valari-"$version"-* > SHA256SUMS )
echo "Built platform archives in $out:"
ls -lh "$out" | sed -n '1,20p'
