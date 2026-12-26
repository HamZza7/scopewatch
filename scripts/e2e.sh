#!/usr/bin/env bash
# Live end-to-end test of the full ASM & Reconnaissance Framework.
#
# Unlike `go test ./internal/core -run TestCoreEndToEnd` (which uses fake
# AF_UNIX agents), this script runs the real binaries and both real Python
# services:
#
#   asm-scopectl keygen/sign/verify -> signed manifest
#   asm-core (real process, PostgreSQL/AGE, Redis Streams, ledger, HTTP API)
#   ast_analyzer.server + llm_annotator.server (AF_UNIX NDJSON, kernel-free)
#   local HTTP target on a non-loopback IPv4 address (Scope Gate allows it)
#
# Flow: baseline 200 -> dedup -> first 503 (pending) -> second 503 (confirmed
# high finding, evidence annotation, alert projection) -> graceful shutdown ->
# ledger verification -> restart -> fifth scan (history replay, no duplicate
# finding/alert) -> ledger verification and offline/online cross-check.
#
# Requirements:
#   - Go 1.26+ (GOPROXY=off build), Python 3.10+, curl
#   - PostgreSQL/AGE on ASM_E2E_PG_DSN (or ASM_TEST_PG_DSN); default:
#       postgres://postgres:asm_test@127.0.0.1:55432/asm?sslmode=disable
#   - Redis on ASM_E2E_REDIS_ADDR (or ASM_TEST_REDIS_ADDR); default 127.0.0.1:56379
#   - A bindable non-loopback IPv4 address (override with ASM_E2E_BIND_IP)
#
# Environment:
#   ASM_E2E_KEEP=1        keep the temporary work directory and logs
#   ASM_E2E_WORKDIR=DIR   use a specific (new/empty) work directory
#   ASM_E2E_SUFFIX=...    override the unique tenant/manifest/stream suffix
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v go >/dev/null 2>&1 || { echo "e2e: go is required" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "e2e: python3 is required" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "e2e: curl is required" >&2; exit 1; }

PG_DSN="${ASM_E2E_PG_DSN:-${ASM_TEST_PG_DSN:-postgres://postgres:asm_test@127.0.0.1:55432/asm?sslmode=disable}}"
REDIS_ADDR="${ASM_E2E_REDIS_ADDR:-${ASM_TEST_REDIS_ADDR:-127.0.0.1:56379}}"
SUFFIX="${ASM_E2E_SUFFIX:-$(date +%s)-$RANDOM$RANDOM}"
KEEP="${ASM_E2E_KEEP:-0}"

if [[ -n "${ASM_E2E_WORKDIR:-}" ]]; then
  WORK="$ASM_E2E_WORKDIR"
  rm -rf "$WORK"
  mkdir -p "$WORK"
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/asm-e2e.XXXXXX")"
fi
mkdir -p "$WORK/bin" "$WORK/keys" "$WORK/manifests" "$WORK/run"

TARGET_PID=""
AST_PID=""
ANNOT_PID=""
CORE_PID=""

die() {
  echo "e2e: $*" >&2
  exit 1
}

stop_pid() {
  local pid="${1:-}"
  [[ -n "$pid" ]] || return 0
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    for _ in $(seq 1 100); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  fi
}

stop_core() {
  local pid="${1:-}"
  [[ -n "$pid" ]] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  local rc=0
  wait "$pid" || rc=$?
  CORE_PID=""
  if (( rc != 0 )); then
    echo "e2e: asm-core did not exit cleanly on SIGTERM (rc=$rc)" >&2
    return 1
  fi
}

cleanup() {
  local status=$?
  trap - EXIT
  stop_pid "$CORE_PID"
  stop_pid "$TARGET_PID"
  stop_pid "$AST_PID"
  stop_pid "$ANNOT_PID"
  if (( status != 0 )); then
    echo "e2e: FAILED (work directory kept at $WORK)" >&2
    local log
    for log in "$WORK/core1.log" "$WORK/core2.log" "$WORK/target.log" "$WORK/ast.log" "$WORK/annot.log"; do
      if [[ -f "$log" ]]; then
        echo "--- $(basename "$log") (tail) ---" >&2
        tail -n 25 "$log" >&2 || true
      fi
    done
  elif [[ "$KEEP" == "1" ]]; then
    echo "e2e: artifacts kept at $WORK"
  else
    rm -rf "$WORK"
  fi
  exit "$status"
}
trap cleanup EXIT

free_port() {
  python3 - "$1" <<'PY'
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind((sys.argv[1], 0))
print(sock.getsockname()[1])
sock.close()
PY
}

wait_socket() {
  local sock="$1" pid="$2" name="$3"
  for _ in $(seq 1 150); do
    [[ -S "$sock" ]] && return 0
    kill -0 "$pid" 2>/dev/null || die "$name exited before creating socket $sock"
    sleep 0.05
  done
  die "timed out waiting for $name socket $sock"
}

wait_http_ok() {
  local url="$1" name="$2"
  for _ in $(seq 1 150); do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.05
  done
  die "timed out waiting for $name at $url"
}

wait_ready() {
  local pid="$1" body=""
  for _ in $(seq 1 300); do
    if body="$(curl -fsS --max-time 2 "http://127.0.0.1:$HTTP_PORT/readyz" 2>/dev/null)"; then
      if [[ "$body" == *'"status":"ready"'* ]]; then
        return 0
      fi
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  echo "e2e: /readyz last response: ${body:-<none>}" >&2
  return 1
}

# A usable bind address must be a real (bindable) IPv4 address that the Scope
# Gate's SSRF hard-deny list will not reject outright: that rules out
# loopback, link-local, multicast/reserved, AND private RFC1918/CGNAT ranges
# (10/8, 172.16/12, 192.168/16, 100.64/10) -- the last group is routinely the
# *only* non-loopback address a container/CI runner has (e.g. a Docker
# bridge or GitHub Actions' eth0), so it must be excluded explicitly rather
# than assumed away.
is_usable_bind_ip() {
  python3 - "$1" <<'PY'
# Mirrors internal/scopegate/manifest.go's hardDenyNets (IPv4 subset)
# exactly -- deliberately NOT Python's broader is_private/is_reserved,
# which (unlike the Go hard-deny list) also flag RFC 5737 TEST-NET ranges
# such as 192.0.2.0/24 as non-global, even though the Scope Gate allows them.
import ipaddress, sys
HARD_DENY = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4",
)]
try:
    ip = ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
if any(ip in n for n in HARD_DENY):
    raise SystemExit(1)
PY
}

if [[ -z "${ASM_E2E_BIND_IP:-}" ]]; then
  for candidate in $(hostname -I 2>/dev/null); do
    if is_usable_bind_ip "$candidate"; then
      ASM_E2E_BIND_IP="$candidate"
      break
    fi
  done
fi
if [[ -z "${ASM_E2E_BIND_IP:-}" ]]; then
  # No existing interface has a usable address (the common case in
  # containers/CI, which typically only have loopback + a private address).
  # Provision one: 192.0.2.0/24 is RFC 5737 TEST-NET-1 -- reserved for
  # documentation/testing, never publicly routable, and (unlike the IPv6
  # documentation range) intentionally NOT in the Scope Gate's hard-deny
  # list, so it is safe and valid to use as a realistic external-looking
  # e2e target. Adding it as a secondary address on loopback needs no real
  # networking and works identically on a laptop, a container, or CI.
  if ip addr add 192.0.2.1/32 dev lo label lo:e2e >/dev/null 2>&1 || \
     sudo -n ip addr add 192.0.2.1/32 dev lo label lo:e2e >/dev/null 2>&1 || \
     ip addr show dev lo 2>/dev/null | grep -q '192\.0\.2\.1/32'; then
    ASM_E2E_BIND_IP="192.0.2.1"
  fi
fi
BIND_IP="${ASM_E2E_BIND_IP:-}"
[[ -n "$BIND_IP" ]] || die "no usable non-loopback/non-private IPv4 found and could not provision 192.0.2.1 on lo (needs CAP_NET_ADMIN, e.g. root or passwordless sudo); set ASM_E2E_BIND_IP"
is_usable_bind_ip "$BIND_IP" || die "ASM_E2E_BIND_IP=$BIND_IP is not a usable IPv4 address (loopback, link-local, private, multicast, or reserved)"

HTTP_PORT="$(free_port 127.0.0.1)"
TARGET_PORT="$(free_port "$BIND_IP")"
BASE="http://127.0.0.1:$HTTP_PORT"

TENANT="tenant_e2e_$SUFFIX"
MANIFEST_ID="mf_e2e_$SUFFIX"
API_TOKEN="e2e-token-$SUFFIX-0123456789"
EVENT_STREAM="asm:e2e:$SUFFIX:events"
DLQ_STREAM="$EVENT_STREAM:dlq"
GROUP="asm-core-e2e-$SUFFIX"
LEDGER_PATH="$WORK/ledger.jsonl"
LEDGER_CHECKPOINT="$WORK/ledger.checkpoint.json"
AST_SOCK="$WORK/run/ast.sock"
ANNOT_SOCK="$WORK/run/annotator.sock"
STATUS_FILE="$WORK/target_status"
STATE_FILE="$WORK/state.json"

echo "e2e: work=$WORK target=http://$BIND_IP:$TARGET_PORT api=$BASE tenant=$TENANT"

# --- build real binaries into the work directory ---------------------------
echo "--- building asm-core, asm-scopectl, asm-ledger-verify ---"
export GOPROXY="${GOPROXY:-off}"
go build -o "$WORK/bin/asm-core" ./cmd/asm-core
go build -o "$WORK/bin/asm-scopectl" ./cmd/asm-scopectl
go build -o "$WORK/bin/asm-ledger-verify" ./cmd/asm-ledger-verify

# --- signed manifest for the local target ----------------------------------
echo "--- keygen / sign / verify manifest ---"
"$WORK/bin/asm-scopectl" keygen --key-id e2e1 --out-dir "$WORK/keys" >/dev/null
python3 - "$WORK/manifest.payload.json" "$MANIFEST_ID" "$TENANT" "$BIND_IP" "$TARGET_PORT" <<'PY'
import datetime, json, pathlib, sys
out, manifest_id, tenant, ip, port = sys.argv[1:6]
now = datetime.datetime.now(datetime.timezone.utc)
fmt = lambda t: t.isoformat().replace("+00:00", "Z")
manifest = {
    "schema_version": "1.0",
    "manifest_id": manifest_id,
    "tenant_id": tenant,
    "issued_at": fmt(now - datetime.timedelta(minutes=1)),
    "not_before": fmt(now - datetime.timedelta(minutes=1)),
    "expires_at": fmt(now + datetime.timedelta(hours=1)),
    "sequence": 1,
    "scope": {
        "cidrs": [f"{ip}/32"],
        "ports": [int(port)],
        "schemes": ["http"],
    },
    "limits": {
        "max_rps_per_host": 10,
        "max_total_rps": 50,
        "max_concurrent_per_host": 2,
        "max_concurrent_total": 10,
        "max_session_duration_seconds": 3600,
    },
}
pathlib.Path(out).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY
"$WORK/bin/asm-scopectl" sign \
  --key "$WORK/keys/e2e1.key" --key-id e2e1 \
  --in "$WORK/manifest.payload.json" --out "$WORK/manifests/manifest.json" >/dev/null
"$WORK/bin/asm-scopectl" verify --pubkeys "$WORK/keys" --in "$WORK/manifests/manifest.json" >/dev/null

# --- local HTTP target on the non-loopback address -------------------------
echo "--- starting local target on $BIND_IP:$TARGET_PORT ---"
echo 200 >"$STATUS_FILE"
cat >"$WORK/target.py" <<'PY'
"""Tiny mutable-status HTTP target for the live E2E test."""
import http.server
import itertools
import pathlib
import sys

bind_ip, port, status_file = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3])
counter = itertools.count(1)
BODY = b'{"status":"ok","version":1}\n'


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        try:
            status = int(status_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            status = 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("ETag", '"v1"')
        # Varies on every request; the core must filter it out of snapshots.
        self.send_header("X-Request-ID", f"target-req-{next(counter)}")
        self.end_headers()
        try:
            self.wfile.write(BODY)
        except (BrokenPipeError, ConnectionResetError):
            pass


class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


server = Server((bind_ip, port), Handler)
print(f"target listening on http://{bind_ip}:{port}/", flush=True)
try:
    server.serve_forever(poll_interval=0.1)
except KeyboardInterrupt:
    pass
finally:
    server.server_close()
PY
python3 "$WORK/target.py" "$BIND_IP" "$TARGET_PORT" "$STATUS_FILE" >"$WORK/target.log" 2>&1 &
TARGET_PID=$!
wait_http_ok "http://$BIND_IP:$TARGET_PORT/" "local target"

# --- real Python services over AF_UNIX -------------------------------------
echo "--- starting ast_analyzer and llm_annotator (real Python services) ---"
PYTHONPATH="$ROOT/services/ast-analyzer${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -m ast_analyzer.server --socket "$AST_SOCK" --socket-mode 0660 >"$WORK/ast.log" 2>&1 &
AST_PID=$!
wait_socket "$AST_SOCK" "$AST_PID" "ast_analyzer"

PYTHONPATH="$ROOT/services/llm-annotator${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -m llm_annotator.server --socket "$ANNOT_SOCK" --socket-mode 0660 >"$WORK/annot.log" 2>&1 &
ANNOT_PID=$!
wait_socket "$ANNOT_SOCK" "$ANNOT_PID" "llm_annotator"

# --- asm-core ---------------------------------------------------------------
start_core() {
  local log="$1"
  env \
    ASM_HTTP_ADDR="127.0.0.1:$HTTP_PORT" \
    ASM_PG_DSN="$PG_DSN" \
    ASM_REDIS_ADDR="$REDIS_ADDR" \
    ASM_EVENT_STREAM="$EVENT_STREAM" \
    ASM_DLQ_STREAM="$DLQ_STREAM" \
    ASM_CONSUMER_GROUP="$GROUP" \
    ASM_API_TOKEN="$API_TOKEN" \
    ASM_PUBKEYS_DIR="$WORK/keys" \
    ASM_MANIFESTS_DIR="$WORK/manifests" \
    ASM_LEDGER_PATH="$LEDGER_PATH" \
    ASM_LEDGER_CHECKPOINT="$LEDGER_CHECKPOINT" \
    ASM_AST_SOCKET="$AST_SOCK" \
    ASM_ANNOTATOR_SOCKET="$ANNOT_SOCK" \
    ASM_WORKERS=1 \
    ASM_SCAN_POLL_INTERVAL=30ms \
    ASM_MAX_SCAN_ATTEMPTS=8 \
    ASM_RETENTION_INTERVAL=0 \
    ASM_LOG_LEVEL=info \
    ASM_SHUTDOWN_GRACE=10s \
    "$WORK/bin/asm-core" >>"$WORK/$log" 2>&1 &
  CORE_PID=$!
}

export E2E_BASE="$BASE"
export E2E_TOKEN="$API_TOKEN"
export E2E_MANIFEST_ID="$MANIFEST_ID"
export E2E_TENANT="$TENANT"
export E2E_TARGET_IP="$BIND_IP"
export E2E_TARGET_PORT="$TARGET_PORT"
export E2E_STATUS_FILE="$STATUS_FILE"
export E2E_STREAM="$EVENT_STREAM"
export E2E_GROUP="$GROUP"
export E2E_STATE_FILE="$STATE_FILE"

echo "--- starting asm-core (first run) ---"
start_core core1.log
wait_ready "$CORE_PID" || die "asm-core first start did not become ready"
echo "--- phase 1: API flow, scans, agents, alerts, metrics ---"
python3 "$ROOT/scripts/e2e_checks.py" flow1

echo "--- graceful shutdown #1 and offline ledger verification ---"
stop_core "$CORE_PID"
[[ -s "$LEDGER_PATH" ]] || die "ledger was not written"
[[ -s "$LEDGER_CHECKPOINT" ]] || die "ledger checkpoint was not written"
"$WORK/bin/asm-ledger-verify" --path "$LEDGER_PATH" >"$WORK/ledger1.json"
echo "ledger after shutdown #1: $(tr -d '\n' <"$WORK/ledger1.json")"

echo "--- restarting asm-core (second run, same DB/stream/ledger/sockets) ---"
start_core core2.log
wait_ready "$CORE_PID" || die "asm-core restart did not become ready"
echo "--- phase 2: history replay, idempotency, metrics ---"
python3 "$ROOT/scripts/e2e_checks.py" flow2

echo "--- graceful shutdown #2 and offline ledger verification ---"
stop_core "$CORE_PID"
"$WORK/bin/asm-ledger-verify" --path "$LEDGER_PATH" >"$WORK/ledger2.json"
echo "ledger after shutdown #2: $(tr -d '\n' <"$WORK/ledger2.json")"
E2E_LEDGER_VERIFY_JSON="$WORK/ledger2.json" python3 "$ROOT/scripts/e2e_checks.py" verify-ledger

echo "e2e OK: full live flow passed (work=$WORK)"
