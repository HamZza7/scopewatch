SHELL := /bin/bash
GO ?= go
GOPROXY ?= off
BIN := bin
PG_DSN ?= postgres://postgres:asm_test@127.0.0.1:55432/asm?sslmode=disable
REDIS_ADDR ?= 127.0.0.1:56379

.PHONY: all build test test-go test-python test-boundary integration e2e compose-check vet fmt demo clean

all: test build

build:
	@mkdir -p $(BIN)
	GOPROXY=$(GOPROXY) $(GO) build -o $(BIN)/asm-core ./cmd/asm-core
	GOPROXY=$(GOPROXY) $(GO) build -o $(BIN)/asm-scopectl ./cmd/asm-scopectl
	GOPROXY=$(GOPROXY) $(GO) build -o $(BIN)/asm-ledger-verify ./cmd/asm-ledger-verify

# Unit tests (Go + Python) and static/kernel boundary checks. Integration
# tests requiring PostgreSQL/AGE and Redis skip unless their env vars are set.
test: test-go test-python test-boundary

test-go:
	# -p 1: several packages run integration tests against the same live
	# Postgres/Redis, including ones that scan/drain the shared outbox
	# table rather than a tenant-scoped slice of it; running packages in
	# parallel (go test's default) can let one package's writes race into
	# another package's assertions against that shared state.
	GOPROXY=$(GOPROXY) $(GO) test -p 1 ./... -count=1

test-python:
	cd services/ast-analyzer && python3 -m unittest discover -s tests
	cd services/llm-annotator && python3 -m unittest discover -s tests

test-boundary:
	GOPROXY=$(GOPROXY) $(GO) test ./test/boundary -count=1
	python3 test/boundary/check_python_imports.py services

# Live PostgreSQL/AGE + Redis integration tests. Tests apply/verify embedded
# migrations 0003..0008 (the test database may already be migrated; existing
# migrations are never edited). The core test uses fake AF_UNIX agents; for
# real binaries and real Python services use `make e2e`. Packages run in
# parallel; relay-using tests in outbox/core serialize on a PostgreSQL
# advisory lock and drain stray unpublished rows, so the run is deterministic.
integration:
	ASM_TEST_PG_DSN='$(PG_DSN)' ASM_TEST_REDIS_ADDR='$(REDIS_ADDR)' \
		GOPROXY=$(GOPROXY) $(GO) test ./internal/pgstore ./internal/outbox ./internal/core -count=1

# Full live end-to-end test: real asm-core + asm-scopectl + asm-ledger-verify
# binaries, real Python AST/annotator services, local non-loopback HTTP target,
# restart/history-replay phase and offline ledger verification.
e2e:
	ASM_E2E_PG_DSN='$(PG_DSN)' ASM_E2E_REDIS_ADDR='$(REDIS_ADDR)' bash scripts/e2e.sh

# Validate the Compose model using the placeholder env file; no images pulled.
compose-check:
	cd deploy/docker && docker compose --env-file .env.example config >/dev/null
	@echo "compose config OK"

vet:
	GOPROXY=$(GOPROXY) $(GO) vet ./...

fmt:
	gofmt -w .

demo: build
	bash scripts/demo.sh

clean:
	rm -rf $(BIN)
