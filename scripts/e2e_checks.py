#!/usr/bin/env python3
"""Live API assertions used by scripts/e2e.sh.

This is a test client only: it uses the Python standard library HTTP client
against the running asm-core process. It never talks to the Python agent
sockets directly (the core does that over AF_UNIX).

Phases:
  flow1          baseline -> dedup -> pending -> confirmed finding/alert,
                 agent proxies, validation and state capture
  flow2          restart -> history replay -> no duplicate finding/alert,
                 metrics and continued consumption
  verify-ledger  compare offline asm-ledger-verify output with /v1/stats
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
TERMINAL_FAIL = "failed"


class CheckError(AssertionError):
    pass


def check(cond: bool, message: str) -> None:
    if not cond:
        raise CheckError(message)


def env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise CheckError(f"missing required environment variable {name}")
    return value


def header(headers: dict[str, str], name: str) -> str | None:
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def request(
    base: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    body: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], bytes, Any]:
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            status = resp.status
            hdrs = dict(resp.headers.items())
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        hdrs = dict(exc.headers.items()) if exc.headers is not None else {}
        raw = exc.read()
    text = raw.decode("utf-8", errors="replace")
    payload: Any = None
    if text.strip():
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
    return status, hdrs, raw, payload


def brief(resp: tuple[int, dict[str, str], bytes, Any]) -> str:
    status, _, raw, _ = resp
    return f"status={status} body={raw[:700]!r}"


def want(
    resp: tuple[int, dict[str, str], bytes, Any],
    status: int,
    what: str,
) -> Any:
    if resp[0] != status:
        raise CheckError(f"{what}: expected HTTP {status}, got {brief(resp)}")
    payload = resp[3]
    if payload is None:
        raise CheckError(f"{what}: response is not JSON: {brief(resp)}")
    return payload


def want_error(
    resp: tuple[int, dict[str, str], bytes, Any],
    status: int,
    code: str,
    what: str,
) -> dict[str, Any]:
    payload = want(resp, status, what)
    err = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(err, dict) or err.get("code") != code:
        raise CheckError(f"{what}: expected error code {code!r}, got {payload!r}")
    return err


def api(
    base: str,
    token: str,
    method: str,
    path: str,
    *,
    body: Any = None,
    expect: int = 200,
    what: str | None = None,
) -> Any:
    label = what or f"{method} {path}"
    return want(request(base, method, path, token=token, body=body), expect, label)


def wait_for(
    what: str,
    timeout: float,
    probe: Callable[[], tuple[bool, str]],
) -> None:
    deadline = time.monotonic() + timeout
    last = "no attempt"
    while True:
        ok, detail = probe()
        if ok:
            return
        last = detail
        if time.monotonic() >= deadline:
            raise CheckError(f"timed out after {timeout:.0f}s waiting for {what}: {last}")
        time.sleep(0.05)


# --- scans -----------------------------------------------------------------


def target_body(ip: str, port: int) -> dict[str, Any]:
    return {"scheme": "http", "host": ip, "port": port, "path": "/", "method": "GET"}


def create_scan(
    base: str,
    token: str,
    manifest_id: str,
    tenant: str,
    target: dict[str, Any],
) -> str:
    status, hdrs, raw, payload = request(
        base,
        "POST",
        "/v1/scans",
        token=token,
        body={"manifest_id": manifest_id, "tenant_id": tenant, "target": target},
    )
    if status != 202 or not isinstance(payload, dict):
        raise CheckError(f"create scan: expected 202, got status={status} body={raw[:700]!r}")
    scan_id = payload.get("id", "")
    check(isinstance(scan_id, str) and scan_id.startswith("scan_"), f"bad scan id: {payload!r}")
    check(payload.get("status") == "queued", f"new scan not queued: {payload!r}")
    check(payload.get("manifest_id") == manifest_id, f"scan manifest mismatch: {payload!r}")
    check(payload.get("tenant_id") == tenant, f"scan tenant mismatch: {payload!r}")
    check(header(hdrs, "Location") == f"/v1/scans/{scan_id}", f"bad Location header: {hdrs!r}")
    return scan_id


def wait_scan(base: str, token: str, scan_id: str, timeout: float = 30.0) -> tuple[dict[str, Any], dict[str, Any]]:
    deadline = time.monotonic() + timeout
    last = "no response"
    while True:
        status, _, raw, scan = request(base, "GET", f"/v1/scans/{scan_id}", token=token)
        if status == 200 and isinstance(scan, dict):
            state = scan.get("status")
            if state == TERMINAL_FAIL:
                raise CheckError(
                    f"scan {scan_id} failed: code={scan.get('error_code')!r} "
                    f"error={scan.get('error')!r} attempt={scan.get('attempt')!r}"
                )
            if state == "succeeded":
                result = scan.get("result") or {}
                # commitScan sets succeeded in the transaction and a follow-up
                # UPDATE writes the graph/annotation summary. graph is always
                # present once that final write completed.
                if result.get("graph"):
                    return scan, result
                last = "succeeded but post-commit summary not written yet"
            else:
                last = (
                    f"status={state!r} attempt={scan.get('attempt')!r} "
                    f"error_code={scan.get('error_code')!r} error={scan.get('error')!r}"
                )
        else:
            last = f"status={status} body={raw[:500]!r}"
        if time.monotonic() >= deadline:
            raise CheckError(f"timed out after {timeout:.0f}s waiting for scan {scan_id}: {last}")
        time.sleep(0.05)


def get_stats(base: str, token: str) -> dict[str, Any]:
    return api(base, token, "GET", "/v1/stats")


def stats_alert_rows(base: str, token: str, tenant: str) -> list[dict[str, Any]]:
    payload = api(
        base,
        token,
        "GET",
        "/v1/alerts?" + urllib.parse.urlencode({"tenant_id": tenant}),
    )
    return payload["alerts"]


# --- phase 1 ---------------------------------------------------------------


def flow1() -> None:
    base = env("E2E_BASE")
    token = env("E2E_TOKEN")
    manifest_id = env("E2E_MANIFEST_ID")
    tenant = env("E2E_TENANT")
    target_ip = env("E2E_TARGET_IP")
    target_port = int(env("E2E_TARGET_PORT"))
    status_file = Path(env("E2E_STATUS_FILE"))
    stream = env("E2E_STREAM")
    group = env("E2E_GROUP")
    state_file = Path(env("E2E_STATE_FILE"))

    # --- health, auth and routing ------------------------------------------
    health = want(request(base, "GET", "/healthz"), 200, "GET /healthz")
    check(health.get("service") == "asm-core" and health.get("status") == "ok", f"unexpected healthz: {health!r}")

    unauth = request(base, "GET", "/v1/info")
    want_error(unauth, 401, "unauthorized", "unauthenticated /v1/info")
    check("Bearer" in (header(unauth[1], "WWW-Authenticate") or ""), "missing Bearer WWW-Authenticate header")
    wrong = request(base, "GET", "/v1/info", token="wrong-token-0123456789")
    want_error(wrong, 401, "unauthorized", "wrong-token /v1/info")

    info = api(base, token, "GET", "/v1/info")
    check(info.get("service") == "asm-core" and info.get("version"), f"unexpected /v1/info: {info!r}")

    want_error(request(base, "GET", "/no-such-endpoint", token=token), 404, "not_found", "unknown endpoint")
    method_resp = request(base, "POST", "/healthz")
    want_error(method_resp, 405, "method_not_allowed", "POST /healthz")
    check("GET" in (header(method_resp[1], "Allow") or ""), "405 response missing Allow header")

    # --- manifests -----------------------------------------------------------
    manifests = api(base, token, "GET", "/v1/manifests")
    check(manifests.get("count") == 1 and len(manifests.get("manifests", [])) == 1, f"manifests: {manifests!r}")
    info_row = manifests["manifests"][0]
    check(info_row.get("manifest_id") == manifest_id, f"manifest id: {info_row!r}")
    check(info_row.get("tenant_id") == tenant, f"manifest tenant: {info_row!r}")
    reloaded = api(base, token, "POST", "/v1/manifests/reload")
    check(reloaded.get("count") == 1 and not reloaded.get("skipped"), f"reload: {reloaded!r}")

    # --- target validation ---------------------------------------------------
    target = target_body(target_ip, target_port)
    want_error(
        request(base, "POST", "/v1/scans", token=token, body={}),
        422,
        "invalid_target",
        "scan without target",
    )
    want_error(
        request(base, "POST", "/v1/scans", token=token, body={"target": target, "bogus": True}),
        400,
        "invalid_json",
        "scan with unknown field",
    )
    for label, mutate in (
        ("host", {"host": "203.0.113.10"}),
        ("scheme", {"scheme": "https"}),
        ("port", {"port": target_port + 1}),
    ):
        bad = dict(target)
        bad.update(mutate)
        want_error(
            request(base, "POST", "/v1/scans", token=token, body={"manifest_id": manifest_id, "target": bad}),
            422,
            "target_out_of_scope",
            f"scan with out-of-scope {label}",
        )
    bad_method = dict(target)
    bad_method["method"] = "POST"
    want_error(
        request(base, "POST", "/v1/scans", token=token, body={"target": bad_method}),
        422,
        "invalid_target",
        "scan with POST method",
    )
    want_error(
        request(
            base,
            "POST",
            "/v1/scans",
            token=token,
            body={"manifest_id": "mf_missing", "target": target},
        ),
        404,
        "manifest_not_found",
        "scan with missing manifest",
    )
    want_error(
        request(
            base,
            "POST",
            "/v1/scans",
            token=token,
            body={"manifest_id": manifest_id, "tenant_id": "another-tenant", "target": target},
        ),
        404,
        "manifest_not_found",
        "scan with wrong tenant",
    )

    want_asset_key = f"http://{target_ip}:{target_port}/"

    # --- scan 1: baseline 200 ------------------------------------------------
    scan1_id = create_scan(base, token, manifest_id, tenant, target)
    _, res1 = wait_scan(base, token, scan1_id)
    snap1 = res1["snapshot"]
    check(res1.get("baseline_established") is True, f"scan1 baseline: {res1!r}")
    check(snap1.get("deduplicated") is False and snap1.get("observation_count") == 1, f"scan1 snapshot: {snap1!r}")
    check(res1.get("finding_ids") == [] and res1.get("pending_count") == 0 and res1.get("flake_count") == 0, f"scan1 changes: {res1!r}")
    check(res1.get("asset_type") == "web_endpoint" and res1.get("asset_key") == want_asset_key, f"scan1 asset: {res1!r}")
    check(res1.get("graph") == "ok", f"scan1 graph: {res1.get('graph')!r}")
    check(res1.get("probe", {}).get("status_code") == 200, f"scan1 probe: {res1.get('probe')!r}")
    check(res1.get("probe", {}).get("decision_id"), "scan1 probe missing decision_id")
    check(res1.get("annotation", {}).get("attempted") is False, f"scan1 annotation: {res1.get('annotation')!r}")

    # --- scan 2: identical 200 -> snapshot dedup -----------------------------
    scan2_id = create_scan(base, token, manifest_id, tenant, target)
    _, res2 = wait_scan(base, token, scan2_id)
    check(res2.get("baseline_established") is False, "scan2 must not re-establish baseline")
    check(res2["snapshot"].get("deduplicated") is True, f"scan2 should dedup: {res2['snapshot']!r}")
    check(res2["snapshot"].get("id") == snap1["id"], "scan2 should reuse scan1 snapshot id")
    check(res2["snapshot"].get("observation_count") == 2, f"scan2 observations: {res2['snapshot']!r}")
    check(res2.get("finding_ids") == [] and res2.get("pending_count") == 0 and res2.get("diff", {}).get("confirmed_changes", []) == [], f"scan2 unexpected diff: {res2.get('diff')!r}")

    # --- scan 3: first 503 observation -> pending only -----------------------
    status_file.write_text("503\n", encoding="utf-8")
    scan3_id = create_scan(base, token, manifest_id, tenant, target)
    _, res3 = wait_scan(base, token, scan3_id)
    snap3 = res3["snapshot"]
    check(res3.get("baseline_established") is False, "scan3 must not re-establish baseline")
    check(snap3.get("deduplicated") is False and snap3.get("id") != snap1["id"], f"scan3 should store a new snapshot: {snap3!r}")
    check(snap3.get("observation_count") == 1, f"scan3 snapshot observations: {snap3!r}")
    check(res3.get("probe", {}).get("status_code") == 503, f"scan3 probe: {res3.get('probe')!r}")
    diff3 = res3.get("diff", {})
    check(diff3.get("confirmed_changes", []) == [] and len(diff3.get("pending_changes", [])) == 1, f"scan3 should only be pending: {diff3!r}")
    check(res3.get("pending_count") == 1 and res3.get("finding_ids") == [], f"scan3 counts: {res3!r}")
    check(diff3["pending_changes"][0].get("path") == "/status_code", f"scan3 pending path: {diff3['pending_changes']!r}")
    check(res3.get("annotation", {}).get("attempted") is False, f"scan3 should not annotate: {res3.get('annotation')!r}")

    # --- scan 4: second 503 observation -> confirmed finding + annotation ----
    scan4_id = create_scan(base, token, manifest_id, tenant, target)
    scan4, res4 = wait_scan(base, token, scan4_id)
    check(res4.get("baseline_established") is False, "scan4 baseline flag")
    check(res4["snapshot"].get("deduplicated") is True and res4["snapshot"].get("id") == snap3["id"], f"scan4 snapshot: {res4['snapshot']!r}")
    check(res4["snapshot"].get("observation_count") == 2, f"scan4 observations: {res4['snapshot']!r}")
    diff4 = res4.get("diff", {})
    check(len(diff4.get("confirmed_changes", [])) == 1 and diff4.get("pending_changes", []) == [], f"scan4 diff: {diff4!r}")
    check(res4.get("pending_count") == 0 and len(res4.get("finding_ids", [])) == 1, f"scan4 findings: {res4!r}")
    change = diff4["confirmed_changes"][0]
    check(change.get("path") == "/status_code" and change.get("kind") == "modified", f"scan4 change: {change!r}")
    fid = res4["finding_ids"][0]
    ann4 = res4.get("annotation", {})
    check(ann4.get("attempted") is True and ann4.get("findings_annotated") == 1 and ann4.get("findings_failed") == 0, f"scan4 annotation: {ann4!r}")
    check((ann4.get("routings") or {}).get(fid) == "analyst_review_priority", f"scan4 routing: {ann4!r}")
    check(not ann4.get("error"), f"scan4 annotation error: {ann4.get('error')!r}")
    check(res4.get("graph") == "ok", f"scan4 graph: {res4.get('graph')!r}")
    check(len(res4.get("outbox_event_ids", [])) == 2, f"scan4 outbox events: {res4.get('outbox_event_ids')!r}")
    check(scan4["attempt"] >= 1 and scan4.get("finished_at"), f"scan4 row: {scan4!r}")

    # --- finding, evidence and annotation card -------------------------------
    finding = api(base, token, "GET", f"/v1/findings/{fid}")
    check(finding.get("id") == fid and finding.get("scan_id") == scan4_id, f"finding identity: {finding!r}")
    check(finding.get("tenant_id") == tenant and finding.get("asset_key") == want_asset_key, f"finding tenant/asset: {finding!r}")
    check(finding.get("asset_type") == "web_endpoint" and finding.get("kind") == "snapshot_change", f"finding kind: {finding!r}")
    check(finding.get("severity") == "high", f"finding severity: {finding.get('severity')!r}")
    check(not finding.get("annotation_error"), f"finding annotation_error: {finding.get('annotation_error')!r}")
    card = finding.get("annotation")
    check(isinstance(card, dict) and card.get("routing") == "analyst_review_priority", f"finding card: {card!r}")
    check(card.get("auto_confirmed") is False and card.get("finding_id") == fid, f"finding card invariants: {card!r}")
    evidence = finding.get("evidence")
    check(isinstance(evidence, dict), f"finding evidence missing: {evidence!r}")
    check(evidence.get("manifest_id") == manifest_id and evidence.get("scan_id") == scan4_id, f"evidence header: {evidence!r}")
    check(evidence.get("change", {}).get("path") == "/status_code", f"evidence change: {evidence.get('change')!r}")
    check(evidence.get("probe", {}).get("status_code") == 503, f"evidence probe: {evidence.get('probe')!r}")
    check(evidence.get("probe", {}).get("decision_id"), "evidence probe missing decision_id")
    check(evidence.get("snapshot", {}).get("id") == res4["snapshot"]["id"], f"evidence snapshot: {evidence.get('snapshot')!r}")

    # --- lists and filters ----------------------------------------------------
    enc_tenant = urllib.parse.urlencode({"tenant_id": tenant})
    findings_one = api(base, token, "GET", f"/v1/findings?{enc_tenant}&scan_id={scan4_id}")
    check(findings_one.get("count") == 1 and findings_one["findings"][0]["id"] == fid, f"findings filter: {findings_one!r}")
    findings_high = api(base, token, "GET", f"/v1/findings?{enc_tenant}&severity=high")
    check(findings_high.get("count") == 1 and findings_high["findings"][0]["id"] == fid, f"findings severity filter: {findings_high!r}")
    want_error(request(base, "GET", "/v1/findings?limit=500", token=token), 400, "invalid_request", "findings limit=500")
    want_error(request(base, "GET", "/v1/findings?severity=extreme", token=token), 400, "invalid_request", "findings bad severity")
    want_error(request(base, "GET", "/v1/findings/find_missing", token=token), 404, "finding_not_found", "missing finding")
    want_error(request(base, "GET", "/v1/scans/scan_missing", token=token), 404, "scan_not_found", "missing scan")

    assets = api(base, token, "GET", f"/v1/assets?{enc_tenant}")
    check(assets.get("count") == 1 and len(assets.get("assets", [])) == 1, f"assets list: {assets!r}")
    asset = assets["assets"][0]
    check(asset.get("asset_key") == want_asset_key and asset.get("asset_type") == "web_endpoint", f"asset row: {asset!r}")
    check(asset.get("snapshot_count") == 2 and asset.get("observation_count") == 4, f"asset counters: {asset!r}")

    scans = api(base, token, "GET", f"/v1/scans?{enc_tenant}&status=succeeded")
    check(scans.get("count") == 4, f"succeeded scans count: {scans.get('count')!r}")
    want_error(request(base, "GET", "/v1/scans?status=bogus", token=token), 400, "invalid_request", "scans bad status")

    # --- alert projection via outbox -> Redis Streams -> consumer ------------
    alert_holder: dict[str, Any] = {}

    def alert_ready() -> tuple[bool, str]:
        rows = stats_alert_rows(base, token, tenant)
        if len(rows) >= 1 and rows[0].get("finding_id") == fid:
            alert_holder["alert"] = rows[0]
            return True, ""
        return False, f"alerts={rows!r}"

    wait_for("finding.created alert projection", 20.0, alert_ready)
    alert = alert_holder["alert"]
    check(alert.get("tenant_id") == tenant and alert.get("severity") == "high", f"alert fields: {alert!r}")
    check(alert.get("event_id") and alert.get("finding_id") == fid, f"alert ids: {alert!r}")
    check("HTTP response change" in alert.get("title", "") and want_asset_key in alert.get("title", ""), f"alert title: {alert.get('title')!r}")
    payload = alert.get("payload") or {}
    check(payload.get("finding_id") == fid and payload.get("path") == "/status_code" and payload.get("scan_id") == scan4_id, f"alert payload: {payload!r}")
    alerts = stats_alert_rows(base, token, tenant)
    check(len(alerts) == 1, f"consumer idempotency: expected exactly 1 alert, got {len(alerts)}")

    # --- stats and outbox/stream progress -------------------------------------
    stats_holder: dict[str, Any] = {}

    def stats_ready() -> tuple[bool, str]:
        stats = get_stats(base, token)
        stats_holder["stats"] = stats
        consumed = stats.get("consumed", {})
        outbox = stats.get("outbox", {})
        ok = (
            consumed.get("processed", 0) >= 5
            and outbox.get("unpublished") == 0
            and outbox.get("published", 0) >= 5
            and stats.get("findings", 0) >= 1
            and stats.get("alerts", 0) >= 1
            and stats.get("scans", {}).get("succeeded", 0) >= 4
        )
        return ok, (
            f"consumed={consumed!r} outbox={outbox!r} findings={stats.get('findings')!r} "
            f"alerts={stats.get('alerts')!r} scans={stats.get('scans')!r}"
        )

    wait_for("all outbox events consumed", 20.0, stats_ready)
    stats = stats_holder["stats"]
    check(stats.get("redis_enabled") is True, f"redis_enabled: {stats.get('redis_enabled')!r}")
    check(stats.get("consumer_group") == group, f"consumer_group: {stats.get('consumer_group')!r}")
    check(stats.get("event_stream") == stream, f"event_stream: {stats.get('event_stream')!r}")
    check(stats.get("workers") == 1 and stats.get("manifests") == 1, f"stats core fields: {stats!r}")
    check(stats.get("consumed", {}).get("dead_lettered") == 0, f"unexpected dead letters: {stats['consumed']!r}")
    check(stats.get("outbox", {}).get("unpublished") == 0, f"unpublished outbox rows: {stats['outbox']!r}")
    check(stats.get("snapshots", 0) >= 2 and stats.get("observations", 0) >= 4, f"stats storage counters: {stats!r}")
    ledger = stats.get("ledger", {})
    check(ledger.get("last_seq", 0) >= 1 and ledger.get("offset", 0) > 0, f"stats ledger: {ledger!r}")
    check(isinstance(ledger.get("last_hash"), str) and len(ledger["last_hash"]) == 64, f"stats ledger hash: {ledger!r}")

    # --- AST analyzer proxy (real Python service over AF_UNIX) ---------------
    analysis = api(
        base,
        token,
        "POST",
        "/v1/analyze",
        body={"source": "def hello(name):\n    return name\n", "filename": "hello.py"},
    )
    check(analysis.get("language") == "python" and analysis.get("filename") == "hello.py", f"analyze result: {analysis!r}")
    check(str(analysis.get("source_hash", "")).startswith("sha256:"), f"analyze source_hash: {analysis.get('source_hash')!r}")
    check(analysis.get("entity_count", 0) >= 1, f"analyze entities: {analysis.get('entity_count')!r}")
    syntax_err = want_error(
        request(base, "POST", "/v1/analyze", token=token, body={"source": "def broken(:\n"}),
        422,
        "syntax_error",
        "analyze syntax error",
    )
    check(isinstance(syntax_err.get("line"), int) and isinstance(syntax_err.get("col"), int), f"analyze syntax error details: {syntax_err!r}")
    want_error(
        request(base, "POST", "/v1/analyze", token=token, body={"source": "x = 1\n", "extra": 1}),
        400,
        "invalid_json",
        "analyze unknown field",
    )
    want_error(
        request(base, "POST", "/v1/analyze", token=token, body={}),
        400,
        "invalid_request",
        "analyze missing source",
    )

    # --- annotator proxy (real Python service over AF_UNIX) -------------------
    card = api(
        base,
        token,
        "POST",
        "/v1/annotate",
        body={
            "asset_id": "asset-1",
            "claims": [{"id": "c1", "text": "Use of eval on untrusted input", "evidence": ["e1"]}],
            "evidence": [{"id": "e1", "source": "http_probe", "asset_id": "asset-1", "summary": "HTTP 200 returned a script with eval"}],
        },
    )
    check(card.get("routing") == "analyst_review" and card.get("auto_confirmed") is False, f"annotate card: {card!r}")
    check(card.get("human_review_required") is True and card.get("asset_id") == "asset-1", f"annotate card fields: {card!r}")
    check(abs(float(card.get("score", 0)) - 0.6125) < 1e-9, f"annotate score: {card.get('score')!r}")
    want_error(
        request(
            base,
            "POST",
            "/v1/annotate",
            token=token,
            body={
                "claims": [{"id": "c1", "text": "t", "evidence": ["e1"]}],
                "evidence": [{"id": "e1", "source": "http_probe", "summary": "s"}],
            },
        ),
        400,
        "invalid_request",
        "annotate missing asset_id",
    )

    state = {
        "tenant": tenant,
        "manifest_id": manifest_id,
        "asset_key": want_asset_key,
        "finding_id": fid,
        "scan4_id": scan4_id,
        "snapshot_id": res4["snapshot"]["id"],
        "alert_event_id": alert["event_id"],
        "phase1_consumed_processed": stats["consumed"]["processed"],
        "phase1_ledger_last_seq": stats["ledger"]["last_seq"],
        "phase1_ledger_last_hash": stats["ledger"]["last_hash"],
    }
    state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(
        "phase 1 OK: baseline -> dedup -> pending -> confirmed finding "
        f"{fid} (high) -> alert -> annotation priority; consumed={stats['consumed']['processed']} "
        f"ledger_seq={stats['ledger']['last_seq']}"
    )


# --- phase 2 ---------------------------------------------------------------


def flow2() -> None:
    base = env("E2E_BASE")
    token = env("E2E_TOKEN")
    target_ip = env("E2E_TARGET_IP")
    target_port = int(env("E2E_TARGET_PORT"))
    group = env("E2E_GROUP")
    stream = env("E2E_STREAM")
    state_file = Path(env("E2E_STATE_FILE"))
    state = json.loads(state_file.read_text(encoding="utf-8"))
    tenant = state["tenant"]
    manifest_id = state["manifest_id"]
    fid = state["finding_id"]
    snapshot_id = state["snapshot_id"]
    enc_tenant = urllib.parse.urlencode({"tenant_id": tenant})

    health = want(request(base, "GET", "/healthz"), 200, "GET /healthz after restart")
    check(health.get("service") == "asm-core", f"healthz after restart: {health!r}")
    methods = request(base, "POST", "/healthz")
    want_error(methods, 405, "method_not_allowed", "POST /healthz after restart")
    check("GET" in (header(methods[1], "Allow") or ""), "405 after restart missing Allow header")

    # No duplicate findings or alerts exist after restart.
    findings = api(base, token, "GET", f"/v1/findings?{enc_tenant}")
    check(findings.get("count") == 1 and findings["findings"][0]["id"] == fid, f"findings after restart: {findings!r}")
    alerts = stats_alert_rows(base, token, tenant)
    check(len(alerts) == 1 and alerts[0].get("finding_id") == fid, f"alerts after restart: {alerts!r}")
    check(alerts[0].get("event_id") == state["alert_event_id"], "alert event id changed after restart")

    # --- scan 5: same 503 content after restart; replay must suppress diff ----
    target = target_body(target_ip, target_port)
    scan5_id = create_scan(base, token, manifest_id, tenant, target)
    scan5, res5 = wait_scan(base, token, scan5_id)
    check(res5.get("baseline_established") is False, "scan5 must not re-establish baseline after restart")
    snap5 = res5["snapshot"]
    check(snap5.get("deduplicated") is True and snap5.get("id") == snapshot_id, f"scan5 snapshot: {snap5!r} (want dedup id {snapshot_id})")
    check(snap5.get("observation_count") == 3, f"scan5 observation_count: {snap5.get('observation_count')!r} (want 3)")
    diff5 = res5.get("diff", {})
    check(diff5.get("confirmed_changes", []) == [] and diff5.get("pending_changes", []) == [], f"scan5 unexpected changes: {diff5!r}")
    check(res5.get("finding_ids") == [] and res5.get("pending_count") == 0, f"scan5 must not create findings/pending: {res5!r}")
    check(res5.get("graph") == "ok", f"scan5 graph: {res5.get('graph')!r}")
    check(res5.get("annotation", {}).get("attempted") is False, f"scan5 should not annotate: {res5.get('annotation')!r}")
    check(scan5.get("attempt") == 1, f"scan5 attempt: {scan5.get('attempt')!r}")

    # --- stats / consumer continuation ---------------------------------------
    stats_holder: dict[str, Any] = {}
    want_consumed = int(state["phase1_consumed_processed"]) + 1

    def stats_ready() -> tuple[bool, str]:
        stats = get_stats(base, token)
        stats_holder["stats"] = stats
        outbox = stats.get("outbox", {})
        ok = (
            stats.get("consumed", {}).get("processed", 0) >= want_consumed
            and outbox.get("unpublished") == 0
            and stats.get("findings", 0) >= 1
            and stats.get("alerts", 0) >= 1
            and stats.get("scans", {}).get("succeeded", 0) >= 5
            and stats.get("ledger", {}).get("last_seq", 0) >= int(state["phase1_ledger_last_seq"])
        )
        return ok, (
            f"consumed={stats.get('consumed')!r} outbox={outbox!r} "
            f"scans={stats.get('scans')!r} ledger={stats.get('ledger')!r}"
        )

    wait_for("post-restart outbox consumption", 20.0, stats_ready)
    stats = stats_holder["stats"]
    check(stats.get("consumed", {}).get("processed", 0) >= want_consumed, f"consumer did not advance: {stats['consumed']!r}")
    check(stats.get("consumed", {}).get("dead_lettered") == 0, f"unexpected dead letters: {stats['consumed']!r}")
    check(stats.get("consumer_group") == group and stats.get("event_stream") == stream, f"stream config changed: {stats!r}")
    check(stats.get("redis_enabled") is True, "redis should be enabled")
    ledger_now = stats.get("ledger", {})
    check(ledger_now.get("last_seq", 0) >= int(state["phase1_ledger_last_seq"]), "ledger sequence moved backwards after restart")
    check(len(ledger_now.get("last_hash", "")) == 64, f"ledger last_hash: {ledger_now!r}")

    # Still exactly one finding and one alert after the fifth scan.
    after_findings = api(base, token, "GET", f"/v1/findings?{enc_tenant}")
    check(after_findings.get("count") == 1 and after_findings["findings"][0]["id"] == fid, f"findings after scan5: {after_findings!r}")
    after_alerts = stats_alert_rows(base, token, tenant)
    check(len(after_alerts) == 1 and after_alerts[0].get("finding_id") == fid, f"alerts after scan5: {after_alerts!r}")

    # --- Prometheus metrics ---------------------------------------------------
    metrics_resp = request(base, "GET", "/metrics")
    check(metrics_resp[0] == 200, f"/metrics: {brief(metrics_resp)}")
    metrics_text = metrics_resp[2].decode("utf-8", errors="replace")
    for needle in (
        "# TYPE asm_scan_jobs_finished_total counter",
        "# TYPE asm_scan_duration_seconds histogram",
        "# TYPE asm_gate_decisions_total counter",
        "# TYPE asm_stream_events_consumed_total counter",
        "# TYPE asm_outbox_published_total counter",
        'asm_scan_jobs_finished_total{status="succeeded"}',
        'asm_gate_decisions_total{outcome="allow"',
    ):
        check(needle in metrics_text, f"/metrics missing {needle!r}")

    state["scan5_id"] = scan5_id
    state["final_consumed_processed"] = stats["consumed"]["processed"]
    state["final_ledger_last_seq"] = stats["ledger"]["last_seq"]
    state["final_ledger_last_hash"] = stats["ledger"]["last_hash"]
    state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(
        "phase 2 OK: restart replay produced no duplicate finding/alert; "
        f"scan5 snapshot dedup obs=3; consumed={stats['consumed']['processed']} "
        f"ledger_seq={stats['ledger']['last_seq']}"
    )


# --- offline ledger verification cross-check -------------------------------


def verify_ledger() -> None:
    state = json.loads(Path(env("E2E_STATE_FILE")).read_text(encoding="utf-8"))
    verify = json.loads(Path(env("E2E_LEDGER_VERIFY_JSON")).read_text(encoding="utf-8"))
    check(verify.get("verified") is True, f"offline verify: {verify!r}")
    entries = int(verify.get("entries", 0))
    last_seq = int(verify.get("last_seq", -1))
    check(entries == last_seq + 1, f"offline verify entries={entries} does not match last_seq={last_seq} + genesis")
    check(last_seq >= int(state["final_ledger_last_seq"]), f"offline ledger seq {last_seq} < stats seq {state['final_ledger_last_seq']}")
    check(last_seq >= int(state["phase1_ledger_last_seq"]), "ledger did not grow across restart")
    check(verify.get("last_hash") == state["final_ledger_last_hash"], f"offline ledger hash {verify.get('last_hash')!r} != stats hash {state['final_ledger_last_hash']!r}")
    check(len(str(verify.get("last_hash", ""))) == 64, "ledger last_hash is not 64 hex chars")
    check(bool(verify.get("ledger_id")), "ledger_id missing")
    print(f"ledger OK: {entries} entries, last_seq={last_seq}, chain verified offline")


def main() -> int:
    parser = argparse.ArgumentParser(description="Live E2E assertions for asm-core")
    parser.add_argument("phase", choices=["flow1", "flow2", "verify-ledger"])
    args = parser.parse_args()
    try:
        if args.phase == "flow1":
            flow1()
        elif args.phase == "flow2":
            flow2()
        else:
            verify_ledger()
    except CheckError as exc:
        print(f"E2E CHECK FAILED ({args.phase}): {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
