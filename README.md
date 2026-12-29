# ScopeWatch — Attack Surface Management & Continuous Recon Framework (`scopewatch`)

Attack Surface Management / reconnaissance framework built as a **Go core**
(`asm-core`) with **kernel-isolated Python services**, **PostgreSQL + Apache
AGE** persistence, and **Redis Streams** messaging.

The unified `asm-core` service (v0.8.0) exposes the authenticated HTTP API,
runs the durable scan workers and Scope Gate, persists snapshots/findings and
the transactional outbox in one transaction, writes the hash-chained audit
ledger, relays outbox events to Redis Streams, consumes them idempotently into
`public.alerts`, and calls the Python AST analyzer and evidence-gated LLM
annotator over AF_UNIX.

Implemented and tested:

1. Kernel-enforced network isolation + collector boundary
2. Scope-gated collectors/probers + deterministic 429/403 circuit breaker
3. Audit ledger where every Scope Gate decision is linked by `decision_id`
4. PostgreSQL/AGE store: snapshots, dedup, retention, graph budgets
5. Diff engine + transactional outbox / Redis Streams / idempotent consumers / DLQ
6. Python AST/SourceMap analyzer + evidence-gated LLM annotator (AF_UNIX only)
7. Observability: Prometheus metrics, OpenTelemetry tracing, JSON logs with redaction, 14 alert rules
8. Unified `asm-core` HTTP API, durable scan queue, restart-safe diff history replay and alert projection
9. Deployment packaging: hardened Compose stack with Prometheus, systemd unit

## Status

| Area | Status | Key controls |
|---|---|---|
| Unified core (`asm-core`) | Implemented | Env/flag config validation, automatic migrations, graceful SIGINT/SIGTERM shutdown, `/healthz`, `/readyz`, `/metrics`, bearer-protected `/v1/*` |
| Scan queue & pipeline | Implemented | `FOR UPDATE SKIP LOCKED` claims, stale-scan recovery, rate-limit retries, deterministic volatile-header-filtered snapshots, per-asset locks, replay of persisted observation history after restart |
| Ed25519 signed scope manifests | Implemented | RFC 8785 canonical JSON, envelope verification, expiry/not-before/sequence checks, hard ceilings on limits, hot reload keeping the old set on failure |
| Scope Gate | Implemented | Fresh authorization for every connection/redirect/retry; sealed `ConnectGrant`; IDNA/Punycode canonical hostname; hard-denied private/loopback/link-local/metadata/multicast/documentation/6to4/mapped IPv6 ranges |
| DNS pinning | Implemented | `ConnectGrant` pins every A/AAAA answer; `PinnedDialer` never resolves DNS; every returned record and CNAME hop must be in scope (fail-closed) |
| Rate + concurrency limits | Implemented | Smooth per-host + global GCRA limiter keyed by `(manifest_id, canonical_hostname)` (port excluded); non-blocking concurrency limiter |
| Audit ledger | Implemented | Single-writer `flock`, SHA-256 hash chain, fsynced JSONL, atomic checkpoints, torn-tail recovery; allow fails closed if audit fails |
| Kernel isolation | Implemented | systemd `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`, zero caps, seccomp, non-root, 512M; Compose `network_mode: none`, `read_only`, `cap_drop: ALL` for Python services; nftables egress policies; static Python import ban |
| Collectors / probers | Implemented | Pinned HTTP(S) GET/HEAD prober, response size/time caps, manual redirect following with Gate re-authorization per hop, HTTPS downgrade rejection; 429/403 circuit breaker |
| PostgreSQL / AGE store | Implemented | Embedded migrations `0003`–`0008` (advisory lock, checksum verification, idempotent), canonical assets, dedup snapshots, observation log, findings, alerts, retention, graph budgets |
| Diff engine | Implemented | RFC 6901 leaf flattening, canonical values, per-asset baselines, 2-observation confirmation, flakes (`reverted`/`superseded`), sliding-window volatility suppression |
| Outbox / Streams / DLQ | Implemented | Transactional outbox (`FOR UPDATE SKIP LOCKED`), Redis Streams relay, consumer groups + `XAutoClaim`, idempotent transactional handlers, inline retries, DLQ, dead-letter markers |
| Python agents | Implemented | AST analyzer (12 tests) and evidence-gated annotator (16 tests), stdlib `asyncio` NDJSON over AF_UNIX, syntax/size errors, clean socket shutdown |
| Observability | Implemented | Prometheus metrics incl. scan jobs, OTel spans, redacted JSON `slog`, 14 Prometheus alert rules |

## Quick start

Requirements: Go 1.26+ (builds run with `GOPROXY=off`), Python 3.10+ (tested
on 3.14), `curl`, and Docker/Compose for the container stack.

```bash
make test            # Go unit tests + Python service tests + static/kernel boundary checks
make build           # bin/asm-core, bin/asm-scopectl, bin/asm-ledger-verify
make demo            # keygen -> sign -> verify -> authorize -> deny -> ledger verify
make e2e             # full live E2E: real binaries + real Python services + PG/Redis
make compose-check   # validate deploy/docker/docker-compose.yml without pulling images
make integration     # live PostgreSQL/AGE + Redis tests (pgstore, outbox, core E2E test)
make vet
```

`make e2e` requires the test PostgreSQL/AGE and Redis containers below and a
bindable non-loopback IPv4 address (auto-detected, override with
`ASM_E2E_BIND_IP=...`). It builds real binaries in a temporary directory,
signs a manifest, starts a local HTTP target, the two real Python services and
`asm-core`, then verifies baseline → dedup → pending → confirmed finding →
annotation → alert, graceful restart, history-replay idempotency, metrics and
offline ledger verification. Set `ASM_E2E_KEEP=1` to keep its work directory.

### PostgreSQL/AGE + Redis test dependencies

```bash
docker run -d --name asm-pg-test -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=asm_test -e POSTGRES_USER=postgres -e POSTGRES_DB=asm \
  apache/age:release_PG16_1.6.0

docker run -d --name asm-redis-test -p 127.0.0.1:56379:6379 redis:7-alpine

# The AGE image initializes, restarts once and becomes ready after ~15–20s.
make integration
make e2e
```

Integration tests skip cleanly when `ASM_TEST_PG_DSN` / `ASM_TEST_REDIS_ADDR`
are not set. Existing migrations are immutable: new schema changes must be
added as new migration files (the test database has `0003`–`0008`). The relay
is global by design, so relay-using tests in `internal/outbox` and the core
E2E test share a PostgreSQL advisory lock and drain any unpublished outbox
rows left by earlier failed runs; this keeps `go test ./... -count=1` (with
live services and parallel packages) and `make integration` deterministic.

## Running `asm-core`

`bin/asm-core` reads `ASM_*` environment variables and then applies flags
(`-addr`, `-pg-dsn`, `-redis-addr`, `-api-token`, `-pubkeys`, `-manifests-dir`,
`-manifests`, `-ledger`, `-ledger-checkpoint`, `-ast-socket`,
`-annotator-socket`, `-workers`, `-log-level`, `-insecure-no-auth`,
`-trace-stdout`, `-migrate-only`, `-version`). Prefer environment variables for
secrets.

```bash
./bin/asm-core -version
./bin/asm-core -migrate-only -pg-dsn 'postgres://postgres:asm_test@127.0.0.1:55432/asm?sslmode=disable'

ASM_HTTP_ADDR=127.0.0.1:8080 \
ASM_PG_DSN='postgres://postgres:asm_test@127.0.0.1:55432/asm?sslmode=disable' \
ASM_REDIS_ADDR=127.0.0.1:56379 \
ASM_API_TOKEN='replace-with-at-least-16-chars' \
ASM_PUBKEYS_DIR=/tmp/asm-demo/keys \
ASM_MANIFESTS_DIR=/tmp/asm-demo \
ASM_LEDGER_PATH=/tmp/asm-demo/core-audit.jsonl \
ASM_AST_SOCKET=/run/asm/ast.sock \
ASM_ANNOTATOR_SOCKET=/run/asm/annotator.sock \
./bin/asm-core
```

On startup `asm-core` validates its configuration, applies embedded migrations
automatically, opens the audit ledger and manifest set, pings Redis (when
configured), recovers stale running scans, starts workers, retention, relay and
consumer loops, and serves HTTP. Shutdown on SIGINT/SIGTERM stops HTTP first,
cancels background loops, waits up to `ASM_SHUTDOWN_GRACE`, then flushes/closes
the ledger, Redis and database. If Redis is disabled (`ASM_REDIS_ADDR` empty),
scans and findings still work; outbox rows stay unpublished.

| Environment variable | Default | Notes |
|---|---|---|
| `ASM_HTTP_ADDR` | `127.0.0.1:8080` | HTTP listen address |
| `ASM_PG_DSN` | — | Required PostgreSQL DSN |
| `ASM_REDIS_ADDR` | empty | Empty disables relay/consumer; Compose sets `redis:6379` |
| `ASM_REDIS_PASSWORD` / `ASM_REDIS_DB` | empty / `0` | Redis AUTH password and DB `0..15` |
| `ASM_EVENT_STREAM` / `ASM_DLQ_STREAM` | `asm:events` / `asm:events:dlq` | Must differ when Redis is enabled |
| `ASM_CONSUMER_GROUP` | `asm-core` | Consumer group name |
| `ASM_API_TOKEN` | — | Required for `/v1/*` unless `--insecure-no-auth`; minimum 16 chars |
| `ASM_INSECURE_NO_AUTH` | `false` | Development only |
| `ASM_PUBKEYS_DIR` | — | Required. Directory with `<key_id>.pub` files (base64 or raw Ed25519) |
| `ASM_MANIFESTS_DIR` / `ASM_MANIFESTS` | — | Required. Directory scanned for `*.json` and/or comma-separated signed manifest paths |
| `ASM_LEDGER_PATH` | — | Required audit ledger JSONL path |
| `ASM_LEDGER_CHECKPOINT` | `<ledger>.checkpoint` | Atomic checkpoint path |
| `ASM_AST_SOCKET` / `ASM_ANNOTATOR_SOCKET` | empty | AF_UNIX agent sockets; omission disables that feature (`/v1/analyze` → 503, annotations record an error) |
| `ASM_AGENT_TIMEOUT` | `15s` | Per-request agent timeout |
| `ASM_WORKERS` | `2` | Scan workers, `1..64` |
| `ASM_SCAN_POLL_INTERVAL` | `500ms` | Queue poll interval, `(0, 5m]` |
| `ASM_MAX_SCAN_ATTEMPTS` | `4` | Includes rate-limit requeues, `1..20` |
| `ASM_RETENTION_INTERVAL` | `1h` | `0` disables periodic retention |
| `ASM_RETENTION_MAX_AGE` / `ASM_RETENTION_KEEP_LAST` | `720h` / `10` | Deletes snapshots older than max age and beyond newest N per asset |
| `ASM_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `ASM_TRACE_STDOUT` | `false` | Export OTel spans to stdout |
| `ASM_SHUTDOWN_GRACE` | `15s` | Graceful shutdown budget |

## HTTP API

- `/healthz`, `/readyz`, `/metrics` are unauthenticated (`GET` only; wrong
  method returns JSON `405` with `Allow: GET`). `/readyz` checks PostgreSQL,
  ledger, manifests and Redis (critical) plus both agents (informational, 1s
  timeout) and returns `200` `{"status":"ready",...}` or `503`
  `{"status":"not_ready",...}`.
- `/v1/*` requires `Authorization: Bearer <ASM_API_TOKEN>` (constant-time
  comparison); missing/invalid credentials return `401` with
  `WWW-Authenticate: Bearer realm="asm-core"`.
- Errors use `{"error":{"code":"...","message":"..."}}`, optionally with extra
  fields preserved from an agent (e.g. syntax error `line`/`col`). JSON request
  bodies are limited to 8 MiB, require `application/json` when a Content-Type
  is sent (`415` otherwise), reject unknown fields on typed create/analyze
  endpoints, and reject trailing JSON values. `413 request_too_large`, `400
  invalid_json`, and `404`/`405` responses are JSON too. Every response carries
  `X-Request-ID` (echoing a safe client value) and `X-Content-Type-Options:
  nosniff`; `/v1/*` adds `Cache-Control: no-store`.
- Pagination on list endpoints: `limit` (default 50, max 200) and `offset`.

| Method & path | Purpose |
|---|---|
| `GET /v1/info` | Service name, version, limits and capabilities |
| `GET /v1/manifests` | Active signed manifests (`count`, `manifests`, `skipped`) |
| `POST /v1/manifests/reload` | Atomic reload; `422 manifest_reload_failed`, `504 reload_timeout`; old set kept on failure |
| `POST /v1/scans` | Queue scan `{manifest_id?, tenant_id?, target:{scheme,host,port,path?,method?}, skip_annotation?}` → `202` + `Location: /v1/scans/{id}`; `422 invalid_target`, `404 manifest_not_found`, `409 manifest_ambiguous`, `422 manifest_not_yet_valid`/`manifest_expired`/`target_out_of_scope` |
| `GET /v1/scans` | Filters `status` (`queued/running/succeeded/failed`), `tenant_id`, pagination |
| `GET /v1/scans/{id}` | Scan row including `result` once succeeded (probe, snapshot, diff, findings, graph, annotation summaries) |
| `POST /v1/schedules` | Create a recurring scan `{manifest_id?, tenant_id?, target, skip_annotation?, interval_seconds}` (`interval_seconds >= 60`) → `201` + `Location: /v1/schedules/{id}`; same `target_out_of_scope`/manifest errors as `POST /v1/scans`, plus `422 invalid_interval` |
| `GET /v1/schedules` | Filters `tenant_id`, pagination |
| `GET /v1/schedules/{id}` | Schedule row; `404 schedule_not_found` |
| `DELETE /v1/schedules/{id}` | Cancel a schedule → `204`; `404 schedule_not_found` |
| `POST /v1/discover` | Run one on-demand active subdomain-discovery pass `{manifest_id?, tenant_id?}`: brute-forces the manifest's own in-scope base domains, records newly found in-scope hosts as assets with a confirmed finding, and queues a plain scan against each one. Synchronous, opt-in, and scope-gated exactly like every other scan (no domains in a CIDR-only manifest ⇒ discovers nothing). Same manifest-selection/validity errors as `POST /v1/scans`, plus `500 discovery_failed` |
| `GET /v1/findings` | Filters `tenant_id`, `scan_id`, `severity` (`low/medium/high/critical`), `asset_id`, pagination |
| `GET /v1/findings/{id}` | Finding with evidence JSON and annotation card/error |
| `GET /v1/assets` | Filters `tenant_id`, `asset_type`, pagination; snapshot/observation counters |
| `GET /v1/alerts` | Filter `tenant_id`, pagination; idempotent projection of `finding.created` |
| `GET /v1/stats` | Runtime, scan queue, findings/assets/snapshots/observations/alerts, outbox, consumed, retention and ledger counters |
| `POST /v1/analyze` | `{source, filename?}` proxied to the AST analyzer; `422 syntax_error`/`analysis_failed`; `413` oversized; `503 ast_unavailable`; `504 agent_timeout`; `502` agent/protocol failure |
| `POST /v1/annotate` | Raw JSON object proxied to the annotator; `400 invalid_request`; `503 annotator_unavailable`; `504 agent_timeout`; `502` agent/protocol failure |

Target fields: `scheme` is `http`/`https`; `method` defaults to `GET` and must
be `GET` or `HEAD`; `path` defaults to `/` and must be a relative single-slash
path without scheme, fragment, whitespace or control characters; `port` is
`1..65535`. `manifest_id`/`tenant_id` select the manifest (unique match
required). Preflight checks scope statically; the worker's Scope Gate still
authorizes every DNS answer, CNAME hop, redirect and connection attempt.

```bash
TOKEN='replace-with-at-least-16-chars'
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/v1/manifests

curl -fsS -X POST http://127.0.0.1:8080/v1/scans \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":{"scheme":"http","host":"192.168.1.11","port":8080,"path":"/","method":"GET"}}'
```

## Deployment

### Docker Compose (bundled stack)

`deploy/docker/docker-compose.yml` defines PostgreSQL/AGE, Redis (AOF +
password), `asm-core`, the two AF_UNIX Python services, a one-shot init
service, and Prometheus with `deploy/prometheus/alerts.yml`. Published ports
bind to `127.0.0.1` only.

```bash
cd deploy/docker
cp .env.example .env      # replace every CHANGE_ME value; set a random ASM_API_TOKEN

# On the host: create a signing key, sign a manifest, keep the private key offline.
../../bin/asm-scopectl keygen --key-id prod1 --out-dir /tmp/asm-prod-keys
# Copy only the public key into ./data/keys and the signed manifest into ./data/manifests
# with world-readable modes (the core container runs as UID 10001):
install -m 0644 /tmp/asm-prod-keys/prod1.pub ./data/keys/
../../bin/asm-scopectl sign --key /tmp/asm-prod-keys/prod1.key --key-id prod1 \
  --in manifest.payload.json --out /tmp/prod1.signed.json
install -m 0644 /tmp/prod1.signed.json ./data/manifests/prod1.json

docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS -H "Authorization: Bearer $ASM_API_TOKEN" http://127.0.0.1:8080/v1/info
```

- **Isolation**: `ast-analyzer` and `llm-annotator` use `network_mode: none`,
  `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, non-root
  `10001:10001`, 512 MiB / 64 PID limits, `tmpfs /tmp` `noexec,nosuid`, and
  can only be reached through the shared `asm_run` volume at `/run/asm`.
- **Ownership**: the one-shot `init` service (root, then exits) chowns the
  shared socket volume and `./data/ledger` to `10001:10001`, and adds
  read/traverse permission (`chmod -R a+rX`) to `./data/keys` and
  `./data/manifests`; `core` runs read-only as `10001:10001` with only the
  ledger mount writable. Keys and manifests are read-only mounts in `core`;
  the public key and signed manifest are public material and should still be
  installed `0644` so they stay readable if you add files to a running stack
  and call `POST /v1/manifests/reload` (or restart `core`). `.dockerignore`
  keeps `deploy/docker/data` and `.env` out of image build contexts.
- **Ledger**: `./data/ledger/audit.jsonl` + `audit.checkpoint.json`. Verify
  offline with the bundled binary (no container needs to stay up):
  `docker compose run --rm --entrypoint /usr/local/bin/asm-ledger-verify core --path /var/lib/asm/ledger/audit.jsonl`
- **Prometheus**: `http://127.0.0.1:9090` scrapes `core:8080/metrics` and
  loads the 14 alert rules. Validate edits without pulling images via
  `make compose-check`.
- **Secrets**: `.env` is only interpolated by Compose; it is never baked into
  images. Set `POSTGRES_PASSWORD` and the password inside `ASM_PG_DSN` to the
  same value (percent-encode URL-reserved characters in the DSN), and set a
  strong `REDIS_PASSWORD`. Back up `asm_pgdata`, `asm_redisdata` and
  `data/ledger` together for a consistent restore.
- **Upgrades**: rebuild `core` (runs embedded migrations automatically under an
  advisory lock); never edit an already-applied migration file.

### systemd (host install)

Host paths expected by `deploy/systemd/asm-core.service` (and the existing
`asm-ast.service` / `asm-llm.service` units):

```text
/opt/asm/bin/asm-core                 binary
/opt/asm/services/...                 Python service packages + /opt/asm/venv
/etc/asm/core.env                     ASM_* environment (root:asm 0640) — copy asm-core.env.example
/etc/asm/manifests/                   signed *.json manifests
/var/lib/asm/keys/                    public keys (*.pub) — asm-signer 0700, core reads
/var/lib/asm/ledger/                  audit ledger — asm-core:asm 0750
/run/asm-ast/ast.sock, /run/asm-llm/llm.sock   AF_UNIX agent sockets
```

```bash
sudo install -m 0755 bin/asm-core /opt/asm/bin/asm-core
sudo install -m 0644 deploy/systemd/asm-core.service /etc/systemd/system/
sudo install -m 0640 -g asm deploy/systemd/asm-core.env.example /etc/asm/core.env   # edit secrets
sudo install -m 0644 deploy/tmpfiles.d/asm.conf /etc/tmpfiles.d/asm.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/asm.conf
sudo systemctl daemon-reload
sudo systemctl enable --now asm-ast asm-llm asm-core
```

Create the service accounts referenced by the units (`asm-core` primary group
`asm`, `asm-ast`, `asm-llm`, `asm-signer`). `asm-core.service` runs as
`asm-core:asm` with empty capabilities, `NoNewPrivileges`, `ProtectSystem=strict`,
`PrivateTmp`, seccomp `@system-service` with `EPERM`, and only
`/var/lib/asm/ledger` writable; `RestrictAddressFamilies` allows only
`AF_UNIX AF_INET AF_INET6` because the core must make outbound probes and reach
PostgreSQL/Redis. The Python units remain restricted to `AF_UNIX` with a
private network namespace.

## Repository layout

```text
scopewatch/
├── cmd/
│   ├── asm-core/              # unified API + workers + relay/consumer binary
│   ├── asm-scopectl/          # keygen, sign, verify, authorize
│   └── asm-ledger-verify/     # offline ledger verification
├── internal/
│   ├── core/                  # config, manifests, HTTP API, scan pipeline, store, server lifecycle
│   ├── agentclient/           # AF_UNIX NDJSON client (timeouts, size limits, remote errors)
│   ├── scopegate/             # manifests, canonicalization, Gate, limiter, pinning, ledger audit sink
│   ├── prober/                # pinned HTTP(S) prober + 429/403 circuit breaker
│   ├── ledger/                # hash-chained single-writer audit ledger
│   ├── pgstore/               # migrations, assets, snapshots, observations, retention, AGE graph
│   ├── diff/                  # snapshot diff engine
│   ├── outbox/                # transactional outbox, Redis Streams relay, consumer, DLQ
│   └── observability/         # Prometheus metrics, OTel tracing, JSON logging
├── pkg/canonicaljson/         # RFC 8785-style deterministic JSON
├── services/
│   ├── ast-analyzer/          # ast_analyzer package, tests, Dockerfile (AF_UNIX NDJSON)
│   └── llm-annotator/         # llm_annotator package, tests, Dockerfile (AF_UNIX NDJSON)
├── contracts/schemas/         # JSON Schema draft 2020-12 contracts
├── migrations/                # embedded PostgreSQL DDL 0003..0008 (+ down migrations)
├── deploy/
│   ├── docker/                # docker-compose.yml, .env.example, data/{keys,manifests,ledger}
│   ├── prometheus/            # prometheus.yml + alerts.yml (14 rules)
│   ├── systemd/               # asm-core.service + env example; isolated asm-ast/asm-llm units
│   ├── netns/                 # nftables egress and isolated netns policies
│   └── tmpfiles.d/            # runtime accounts/directories
├── scripts/
│   ├── demo.sh                # Scope Gate + manifest + ledger demo
│   ├── e2e.sh                 # full live E2E orchestration
│   └── e2e_checks.py          # stdlib HTTP assertions for scripts/e2e.sh
├── test/boundary/             # kernel isolation + Python import boundary checks
├── Dockerfile.core
├── .dockerignore
└── Makefile
```

## Module notes

### Unified core pipeline and API

- `internal/core.Server` owns config, structured logger, metrics, PostgreSQL
  store, ledger writer, manifest manager, agent clients, Redis relay/consumer
  and HTTP server. It applies migrations on startup and shuts down HTTP before
  cancelling background work, bounded by `ASM_SHUTDOWN_GRACE`.
- Scan workers claim `queued` rows whose `not_before <= now()` with
  `FOR UPDATE SKIP LOCKED`, increment `attempt`, and mark them `running`.
  Scans left `running` by a crashed process are requeued at startup. Rate-limit
  errors requeue with `retry_after` backoff until `ASM_MAX_SCAN_ATTEMPTS`.
- The probe result is converted to a deterministic snapshot: volatile headers
  (`date`, `age`, `set-cookie`, request/trace IDs, CDN timing headers, ...) are
  dropped, headers bounded, body represented by length/truncation/SHA-256 plus
  JSON leaf extraction. Snapshot hashing and diffing use this filtered form.
- A per-asset lock serializes observe/commit; the first touch in a process
  replays up to the latest 10,000 observation rows from `snapshot_observations`
  so a restart preserves baselines, pending candidates and volatile windows.
- One transaction records the snapshot (insert or dedup), inserts findings for
  confirmed changes, enqueues `finding.created` and `scan.completed` outbox
  events, and marks the scan `succeeded` with its core result. Post-commit work
  then upserts the AGE asset node (`graph: ok|budget_exceeded|error`), calls
  the annotator per finding with evidence-gated claims/evidence, and updates
  the final scan result summary. Annotation failures never change finding
  confirmation/severity.
- The outbox consumer handles `finding.created` by inserting into
  `public.alerts` with `ON CONFLICT (event_id) DO NOTHING` inside the same
  transaction as the consumer-group marker, so redelivery cannot duplicate
  alerts. `scan.completed` is acknowledged without an alert. Poison messages
  are dead-lettered after inline retries.
- Manifest selection follows `manifest_id`/`tenant_id`; expired and
  not-yet-valid envelopes are skipped with a warning on load, while bad
  signatures/keys/JSON fail the whole reload and keep the previous active set.

### Scope Gate, manifests and audit ledger

- `CanonicalHostname` rejects URL delimiters/ports, strips a single trailing
  root dot, applies NFC normalization, converts with the IDNA Lookup profile
  (Punycode), lowercases, validates labels, and canonicalizes IPv4-mapped IPv6.
  The rate key is `manifest_id + "|" + canonical_hostname`; port and scheme are
  excluded.
- Every `AuthorizeConnect` call generates a fresh `decision_id`. Exactly one
  `scope.allow` or `scope.deny` ledger entry is appended with that top-level
  `decision_id`; grants carry the same ID and grant hash. Allow is returned
  only after the ledger append (including fsync) succeeds, otherwise
  `ErrAuditFailed` is returned and no grant escapes.
- Ledger format: genesis block (`seq=0`), entry hash =
  `SHA-256(canonical_json(entry without "hash"))`, per-process mutex + exclusive
  `flock`, JSONL append + `fsync`, atomic checkpoints every N records, torn-tail
  truncation on crash recovery, fail-closed on tampered records or checkpoint
  mismatch.
- `PinnedDialer` validates grant freshness, port and canonical host, then dials
  only `grant.PinnedIPs`; tests prove a post-authorization DNS rebound cannot
  influence the dialed address.

### Collectors, probers and circuit breaker

- `prober.Prober` asks the Scope Gate for a fresh grant for the initial request
  and **every redirect hop**, then uses the pinned dialer and `ConnectGrant`
  pinned hostname for TLS `ServerName`. Only GET/HEAD are allowed; HTTPS→HTTP
  redirects are rejected; redirects are followed manually with a hard cap;
  response bytes and total time are bounded.
- `prober.CircuitBreaker` is keyed by `(manifest_id, host)`. Sustained 429/403
  responses over the sustain window open the circuit; cooldown escalates
  30m → 2h → 12h for failed half-open probes; only one half-open probe is
  permitted at a time.

### PostgreSQL / Apache AGE store

- `pgstore.Open` + `ApplyMigrations` run embedded migrations `0003`–`0008`
  under a PostgreSQL advisory lock with checksum verification;
  `public.schema_migrations` records applied versions. Migration `0003`
  manages the audit-ledger schema; graph code uses `withAgeTx` and qualifies
  `public.graph_budgets` so `ag_catalog`'s `search_path` never leaks.
- Migrations: `0004` assets/snapshots, `0005` graph budgets, `0006` outbox and
  consumer markers, `0007` scans/findings/observation log, `0008` alerts.
- Snapshots are deduplicated per asset by SHA-256 of canonical JSON: repeated
  content increments `observation_count` and widens first/last observed
  timestamps instead of inserting a new row; the observation log records every
  scan observation for replay.
- `ApplyRetention` deletes snapshots that are simultaneously older than
  `MaxAge` and beyond the newest `KeepLast` snapshots per asset, recording a
  `retention_runs` row atomically with the delete (cascading observation rows).
- Graph writes (`UpsertNode`/`UpsertEdge`) enforce per-tenant node/edge budgets
  inside the transaction; updates of existing objects do not consume budget.

### Diff engine

`diff.Engine` flattens JSON snapshots into RFC 6901 JSON Pointer leaves (empty
containers are leaves at nested paths; root `{}`/`[]` produce no leaves),
compares against a per-asset baseline, requires the default 2 observations
before confirming a change, classifies `reverted`/`superseded` flakes, and
suppresses changes while paths stay volatile in a sliding observation window.
`Reset(assetID)` discards cached state so the core can replay persisted
history. Confirmed `/status_code` changes are `high` severity; other confirmed
paths are `medium`.

### Transactional outbox, Redis Streams and DLQ

- `outbox.EnqueueTx` writes an event inside the caller's PostgreSQL transaction.
- `outbox.Relay` claims unpublished rows with `FOR UPDATE SKIP LOCKED`,
  re-canonicalizes JSONB payloads before `XADD` to the stream (default
  `asm:events`), and marks rows published in the same DB transaction. A crash
  between `XADD` and commit gives at-least-once delivery, handled by consumer
  idempotency.
- `outbox.Consumer` runs an `XREADGROUP` loop, executes `Handler(ctx, tx, event)`
  together with a `(consumer_group, event_id)` insert in one transaction,
  retries failures inline (default 3 attempts, 50ms backoff), then dead-letters
  to `asm:events:dlq` with a `DeadLetter` envelope, writes a `dead_lettered`
  marker and `XACK`s. Duplicate redeliveries never re-run the handler.
  Malformed stream entries are dead-lettered without invoking the handler.
  `RecoverPending` uses `XAUTOCLAIM` for entries abandoned by crashed consumers.
- Relay and consumer accept an optional `Metrics` observer;
  `*observability.Metrics` implements it. In `asm-core`, transient loop errors
  are retried with exponential backoff (200ms → 30s).

### Python services (AF_UNIX only)

Both services use stdlib `asyncio` Unix-domain sockets and newline-delimited
JSON (one JSON object per line). They are statically banned from importing
network modules (`socket`, `http`, `urllib`, `requests`, `httpx`, `aiohttp`,
`ftplib`, `smtplib`, `telnetlib`, `websockets`, `xmlrpc`, etc.); the scanner
also catches dynamic `__import__`/`import_module` calls.

```bash
cd services/ast-analyzer && python3 -m ast_analyzer.server --socket /run/asm-ast/ast.sock [--socket-mode 0660]
cd services/llm-annotator && python3 -m llm_annotator.server --socket /run/asm-llm/llm.sock [--socket-mode 0660]
```

- Envelope: request `{"id": ..., "method": "...", "params": {...}}`; response
  `{"id": ..., "ok": true, "result": {...}}` or
  `{"id": ..., "ok": false, "error": {"code": ..., "message": ...}}`.
- Shared server behavior: max line 8 MiB, blank lines skipped, malformed JSON →
  `invalid_json` (id `null`), non-object → `invalid_request`, unknown method →
  `method_not_found`, oversized line → `request_too_large` then connection
  closed, socket mode default `0660`, refuses to unlink a non-socket path,
  active-socket detection, clean SIGTERM/SIGINT shutdown unlinking the socket.
- `ast-analyzer`: methods `health`, `analyze` (params `source`, optional
  `filename`). Result contains `language:"python"`, `analysis_version:1`,
  `filename`, `source_hash:"sha256:<hex>"`, `entity_count`, entities
  (`class|function|method|import`; functions/methods include `is_async`;
  imports include `import_type`, `module`, `alias`, `level`), `imports`, and
  `source_map` (`version`, `filename`, `line_count`, `byte_length`,
  `line_starts` in UTF-8 bytes, spans with byte offsets). Syntax errors return
  `syntax_error` with `line`/`col`; >1 MiB source returns `source_too_large`.
- `llm-annotator`: methods `health`, `annotate` (required `asset_id`; optional
  `finding_id`, `claims` `[{id?, text, evidence:[ids]}]`, `evidence`
  `[{id, source, asset_id?, summary?, trusted?}]`). Only evidence from trusted
  sources (`dns_probe`, `tcp_probe`, `tls_probe`, `http_probe`, `banner_grab`,
  `ast_analyzer`, `source_map`, `snapshot_diff`, case-insensitive) is
  admissible; `trusted:true` cannot promote an untrusted source and
  `trusted:false` vetoes a trusted one. A claim is supported only when it has
  evidence refs, all refs exist, all are trusted/unvetoed and at least one
  evidence item's `asset_id` matches. Drop reasons: `no_evidence`,
  `unknown_evidence`, `untrusted_source`, `asset_mismatch`. Score =
  `0.45*coverage + 0.30*min(distinct_sources,3)/3 + 0.25*min(distinct_evidence,4)/4`
  (coverage = supported/total claims, 0 when none), rounded half-up to 4
  decimals; routing `suppressed` < 0.40, `analyst_review` 0.40–< 0.75,
  `analyst_review_priority` ≥ 0.75. Every card has
  `human_review_required = routing != suppressed` and `auto_confirmed: false`;
  model fields like confidence/verified are ignored. Limits: 200 claims, 1000
  evidence, 64 refs/claim, 256-char IDs/sources, 4096-char text/summary;
  duplicate evidence entries are deduped and conflicting duplicates rejected.

### Kernel isolation

- Python service units (`deploy/systemd/asm-ast.service`, `asm-llm.service`)
  enforce `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`,
  `IPAddressDeny=any`, empty capability sets, `NoNewPrivileges=yes`,
  `ProtectSystem=strict`, `PrivateTmp=yes`, `SystemCallFilter=@system-service`
  with `EPERM`, non-root users, 512M memory cap and read-only access limited to
  session data.
- `deploy/docker/docker-compose.yml` applies equivalent container isolation to
  both Python services: `network_mode: none` (no interface at all),
  `read_only`, `cap_drop: ALL`, `no-new-privileges`, non-root uid 10001,
  pids/memory limits and only the shared AF_UNIX volume writable.
- `deploy/netns/asm-egress.nft` is the default-drop egress policy: only TCP
  80/443 to Gate-approved `target_v4`/`target_v6` addresses are accepted;
  metadata/link-local/loopback/multicast ranges are explicitly dropped.
  `deploy/netns/asm-isolated.nft` is defense-in-depth for isolated service
  namespaces (loopback-only output, default drop).
- `test/boundary` verifies unit directives, loads the nftables rulesets in
  user+network namespaces and attempts to prove Python cannot emit packets from
  an isolated namespace (skips with explicit reason if the host lacks `nft` or
  unprivileged user namespaces).

### Observability

- **Metrics**: `observability.NewMetrics()` creates an isolated Prometheus
  registry; `Handler()` serves it at `/metrics`, and `asm-core` feeds it:
  - `asm_gate_decisions_total{outcome,reason}`, `asm_gate_authorize_duration_seconds{outcome}`, `asm_gate_audit_failures_total`
  - `asm_store_snapshots_recorded_total{result}`, `asm_store_retention_runs_total{status}`, `asm_store_retention_deleted_snapshots_total`
  - `asm_graph_budget_rejections_total{operation}`
  - `asm_outbox_published_total`, `asm_outbox_relay_errors_total`
  - `asm_stream_events_consumed_total{consumer_group,result}`, `asm_stream_errors_total{consumer_group}`
  - `asm_scan_jobs_finished_total{status}`, `asm_scan_duration_seconds{status}`

  Gate outcomes are `allow` (reason `allowed`), `deny` (stable deny reason
  code), `audit_error` (reason `audit_failed`) and `error` (reason
  `decision_id_failed`). All metric methods are nil-safe.
- **Tracing**: `observability.NewTracerProvider(ctx, TracingOptions{...})`
  builds an OTel SDK provider (`service.name` default `scopewatch`, optional
  `service.version`; stdout exporter by default, injectable exporter, batch by
  default or `Sync:true` for tests/CLIs; `ASM_TRACE_STDOUT=true` enables stdout
  export in `asm-core`). Gate emits one span `scopegate.authorize_connect` per
  call with `asm.decision_id`, `asm.outcome`, `asm.reason_code`,
  `asm.manifest_id`, `asm.session_id`, `asm.canonical_hostname`,
  `asm.rate_key`, `asm.requested_host`, `asm.port`, `asm.scheme`,
  `asm.allowed`, and records errors/status on audit or decision-id failures.
- **Logging**: `observability.NewLogger(w, LoggerOptions{...})` emits JSON
  `slog` lines. Attribute keys matching sensitive fragments (password, secret,
  token, api_key, private_key, authorization, cookie, credential, bearer, pwd,
  dsn, ...) are replaced with `[REDACTED]` at the top level, in `WithAttrs` and
  inside nested groups. Records logged with a valid span context gain top-level
  `trace_id`/`span_id` unless already present. HTTP access logs include
  `request_id`, method, path, status, bytes and duration; the API token and
  secrets are never logged.
- **Alerts**: `deploy/prometheus/alerts.yml` contains 14 rules: audit failures,
  deny-ratio spike, Gate p99 latency, failed retention, retention deletion
  anomaly, snapshot dedup anomaly, graph budget rejections, outbox relay
  errors/stall, dead letters, consumer errors, stalled consumption, scan
  failure rate and scan duration. A unit test parses the file and verifies
  every referenced metric is exported by `observability.Metrics`.

## CLI examples

```bash
# 1. Generate a signing key pair
./bin/asm-scopectl keygen --key-id demo1 --out-dir /tmp/asm-demo/keys

# 2. Sign a manifest payload
./bin/asm-scopectl sign --key /tmp/asm-demo/keys/demo1.key --key-id demo1 \
  --in manifest.payload.json --out manifest.signed.json

# 3. Verify a signed manifest
./bin/asm-scopectl verify --pubkeys /tmp/asm-demo/keys --in manifest.signed.json

# 4. Authorize one connection and append the decision to the audit ledger
./bin/asm-scopectl authorize --pubkeys /tmp/asm-demo/keys \
  --manifest manifest.signed.json --host 203.0.113.10 --port 443 --scheme https \
  --session sess_demo --ledger /tmp/asm-demo/audit.jsonl \
  --checkpoint /tmp/asm-demo/checkpoint.json

# 5. Verify an audit ledger chain offline
./bin/asm-ledger-verify --path /tmp/asm-demo/audit.jsonl

# 6. Apply database migrations only and exit
./bin/asm-core -migrate-only -pg-dsn 'postgres://postgres:asm_test@127.0.0.1:55432/asm?sslmode=disable'
```

## Test matrix

| Command | Scope |
|---|---|
| `make test-go` | All Go packages (`./...`); env-guarded integration tests skip without PG/Redis |
| `make test-python` | AST analyzer (12 tests) + LLM annotator (16 tests), including AF_UNIX servers and CLI lifecycle |
| `make test-boundary` | systemd/nftables isolation + live netns isolation + Python banned-import scan |
| `make integration` | Live PostgreSQL/AGE migrations `0003`–`0008`, snapshots/dedup/retention/observation log, graph budgets, outbox/streams/DLQ, plus Go core E2E test (real PG/Redis, local HTTP target on non-loopback IPv4, fake AF_UNIX agents); relay tests serialize via advisory lock and drain stray unpublished rows |
| `make e2e` | `scripts/e2e.sh`: real `asm-core`/`asm-scopectl`/`asm-ledger-verify` binaries, real Python AST/annotator processes, real target, restart + history replay, offline ledger verification |
| `make demo` | Builds CLIs and runs signed-manifest → Gate → ledger → correlation demo |
| `make compose-check` | `docker compose --env-file .env.example config` model validation (no images pulled) |
 Author
Maintained by **Mohamed Sharaf** ([@Sharaf-sec](https://github.com/Sharaf-sec))
