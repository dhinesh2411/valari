#!/usr/bin/env bash
# Reproducible micro-benchmarks for Valari's pure guardrail hot paths.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== Go micro-benchmarks (scope, toolcall, approval) =="
go test -run='^$' -bench=. -benchmem -benchtime=1s -count=3 ./internal/scope ./internal/toolcall ./internal/approval
echo
echo "== Loopback vulnerable test-site benchmark =="
go run ./benchmarks/testsite "$@"
