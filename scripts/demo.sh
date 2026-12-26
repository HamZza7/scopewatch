#!/usr/bin/env bash
# End-to-end demo of Module 0 (Scope Gate + Ed25519 manifest + Audit Ledger).
# Runs entirely in a temporary directory and does not touch repository files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
DEMO="${1:-/tmp/opencode/asm-demo}"
rm -rf "$DEMO"
mkdir -p "$DEMO"

./bin/asm-scopectl keygen --key-id demo1 --out-dir "$DEMO/keys"

python3 - "$DEMO/manifest.payload.json" <<'PY'
import datetime, json, pathlib, sys
now = datetime.datetime.now(datetime.timezone.utc)
f = lambda t: t.isoformat().replace("+00:00", "Z")
m = {
    "schema_version": "1.0",
    "manifest_id": "mf_demo_001",
    "tenant_id": "demo_tenant",
    "issued_at": f(now - datetime.timedelta(minutes=1)),
    "not_before": f(now - datetime.timedelta(minutes=1)),
    "expires_at": f(now + datetime.timedelta(hours=1)),
    "sequence": 1,
    "scope": {
        "domains": ["example.com", "*.example.org"],
        "cidrs": ["203.0.113.0/24", "2606:4700:4700::/48"],
        "ports": [80, 443],
        "schemes": ["http", "https"],
    },
    "limits": {
        "max_rps_per_host": 2,
        "max_total_rps": 10,
        "max_concurrent_per_host": 2,
        "max_concurrent_total": 10,
        "max_session_duration_seconds": 3600,
    },
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(m, indent=2))
PY

./bin/asm-scopectl sign \
  --key "$DEMO/keys/demo1.key" --key-id demo1 \
  --in "$DEMO/manifest.payload.json" --out "$DEMO/manifest.signed.json"

echo "--- verify signed manifest ---"
./bin/asm-scopectl verify --pubkeys "$DEMO/keys" --in "$DEMO/manifest.signed.json"

echo "--- authorize in-scope IP (203.0.113.10) ---"
./bin/asm-scopectl authorize \
  --pubkeys "$DEMO/keys" --manifest "$DEMO/manifest.signed.json" \
  --host 203.0.113.10 --port 443 --scheme https \
  --session sess_demo --ledger "$DEMO/audit.jsonl" --checkpoint "$DEMO/checkpoint.json"

echo "--- deny cloud metadata IP (169.254.169.254) ---"
if ./bin/asm-scopectl authorize \
  --pubkeys "$DEMO/keys" --manifest "$DEMO/manifest.signed.json" \
  --host 169.254.169.254 --port 443 --scheme https \
  --session sess_demo --ledger "$DEMO/audit.jsonl" --checkpoint "$DEMO/checkpoint.json"; then
  echo "ERROR: metadata IP was unexpectedly authorized" >&2
  exit 1
fi

echo "--- verify hash-chained audit ledger ---"
./bin/asm-ledger-verify --path "$DEMO/audit.jsonl"
echo "--- ledger entries ---"
wc -l "$DEMO/audit.jsonl"

echo "--- verify every Gate decision is linked by decision_id ---"
python3 - "$DEMO/audit.jsonl" <<'PY'
import json
import pathlib
import sys

entries = [json.loads(line) for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.strip()]
decisions = [e for e in entries if e["event_type"] in {"scope.allow", "scope.deny"}]
assert [e["event_type"] for e in decisions] == ["scope.allow", "scope.deny"], decisions
seen = set()
for entry in decisions:
    decision_id = entry["decision_id"]
    payload = entry["payload"]
    assert decision_id and decision_id not in seen, decision_id
    seen.add(decision_id)
    assert payload["decision_id"] == decision_id, (entry["seq"], decision_id, payload["decision_id"])
    if entry["event_type"] == "scope.allow":
        assert payload["allowed"] is True
        assert payload["grant"]["decision_id"] == decision_id
        assert entry["manifest_hash"] == payload["grant"]["manifest_hash"]
    else:
        assert payload["allowed"] is False
        assert payload["reason_code"] == "ip_denied"
print(f"OK: {len(decisions)} decisions linked by decision_id ({', '.join(sorted(seen))})")
PY

echo "demo OK: artifacts in $DEMO"
