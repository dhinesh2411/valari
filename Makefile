SHELL := /bin/bash
BIN   := bin/valari
PKGS  := ./...

.PHONY: build run web test test-unit vet fmt tidy migrate smoke seed clean bridge bridge-stop ui-smoke backup tools platforms bench

# Build the Next.js static export and embed it into the Go binary.
web:
	cd web && (test -d node_modules || npm ci) && npm run build

build: web
	go build -trimpath -ldflags "-s -w" -o $(BIN) ./cmd/valari
	go build -trimpath -ldflags "-s -w" -o bin/valari-proxy ./cmd/valari-proxy

run:
	go run ./cmd/valari

test:
	@test -f web/out/index.html || $(MAKE) web
	go test $(PKGS)

test-unit:
	@test -f web/out/index.html || $(MAKE) web
	go test -short $(PKGS)

vet:
	go vet $(PKGS)

fmt:
	gofmt -l -w .

tidy:
	go mod tidy

platforms:
	./scripts/build-platforms.sh dist/platforms

bench:
	./scripts/bench.sh

# Apply migrations against VALARI_DATABASE_URL (server also does this at boot).
migrate: build
	./$(BIN) -migrate-only

# End-to-end smoke against a running server. Needs VALARI_BASE_URL + creds.
smoke:
	./scripts/smoke.sh

bridge:
	./scripts/browser-bridge.sh start

bridge-stop:
	./scripts/browser-bridge.sh stop

ui-smoke:
	cd browser-bridge && node ui_smoke.mjs

backup:
	./scripts/backup.sh

tools:
	./scripts/install-go-tools.sh

# Seed the labelled DEMO - engagement (requires VALARI_DATABASE_URL + migrations).
seed:
	./scripts/seed_demo.sh

clean:
	rm -rf bin dist .cache/tmp
