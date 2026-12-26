package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hamzza7/scopewatch/internal/diff"
	"github.com/hamzza7/scopewatch/internal/ledger"
	"github.com/hamzza7/scopewatch/internal/outbox"
	"github.com/hamzza7/scopewatch/internal/pgstore"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

// relayTestLockKey is shared with internal/outbox's lock_test.go.
const relayTestLockKey int64 = 0x41534D4F55544258 // "ASMOUTBX"

// serializeWithOutboxTests prepares the shared test database for this
// end-to-end test. The live server below runs a real outbox relay that
// publishes every unpublished row in public.outbox, while the outbox
// package's tests expect the events they enqueue to stay unpublished until
// their own relay runs. `go test ./...` runs packages in parallel, so a
// PostgreSQL advisory lock shared with internal/outbox serializes the two.
// While holding the lock, unpublished rows abandoned by earlier failed test
// runs are drained to a throwaway stream so they cannot leak into this test's
// stream and satisfy its consumption checks.
func serializeWithOutboxTests(t *testing.T, pgDSN, redisAddr string) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := pgstore.Open(ctx, pgDSN)
	if err != nil {
		t.Fatalf("open database for relay test lock: %v", err)
	}
	// On a genuinely fresh database (no prior asm-core run and no prior
	// pgstore/outbox integration test in this process group) public.outbox
	// does not exist yet. core.New() below applies migrations too, but only
	// after this function has already tried to query that table to drain
	// rows left over by earlier failed runs, so migrations must be applied
	// here first. ApplyMigrations is idempotent, so re-running it against an
	// already-migrated database (the common case in CI/dev) is a no-op.
	if err := store.ApplyMigrations(ctx); err != nil {
		_ = store.Close()
		t.Fatalf("apply migrations before draining outbox: %v", err)
	}
	conn, err := store.DB().Conn(ctx)
	if err != nil {
		_ = store.Close()
		t.Fatalf("reserve connection for relay test lock: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, relayTestLockKey); err != nil {
		_ = conn.Close()
		_ = store.Close()
		t.Fatalf("acquire relay test lock: %v", err)
	}
	release := func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer unlockCancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, relayTestLockKey)
		_ = conn.Close()
		_ = store.Close()
	}

	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		release()
		t.Fatalf("redis at %s unavailable for relay test drain: %v", redisAddr, err)
	}
	drainStream := "asm:test:drain:" + uniqueSuffix(t)
	relay, err := outbox.NewRelay(store.DB(), rdb, outbox.RelayOptions{Stream: drainStream, BatchSize: 1000})
	if err != nil {
		_ = rdb.Close()
		release()
		t.Fatalf("drain relay: %v", err)
	}
	for {
		n, err := relay.RelayOnce(ctx)
		if err != nil {
			_ = rdb.Close()
			release()
			t.Fatalf("drain unpublished outbox rows: %v", err)
		}
		if n == 0 {
			break
		}
	}
	if err := rdb.Del(ctx, drainStream).Err(); err != nil {
		_ = rdb.Close()
		release()
		t.Fatalf("delete drain stream: %v", err)
	}
	_ = rdb.Close()
	return release
}

// TestCoreEndToEnd exercises the real asm-core Server against real
// PostgreSQL, Redis, the audit ledger, a local HTTP target on a non-loopback
// address and fake AF_UNIX agents speaking the same NDJSON protocol as the
// Python services. It is skipped unless ASM_TEST_PG_DSN and
// ASM_TEST_REDIS_ADDR are set.
func TestCoreEndToEnd(t *testing.T) {
	pgDSN := os.Getenv("ASM_TEST_PG_DSN")
	redisAddr := os.Getenv("ASM_TEST_REDIS_ADDR")
	if pgDSN == "" || redisAddr == "" {
		t.Skip("ASM_TEST_PG_DSN and ASM_TEST_REDIS_ADDR are required for the core E2E test")
	}
	unlockRelayTests := serializeWithOutboxTests(t, pgDSN, redisAddr)
	defer unlockRelayTests()

	suffix := uniqueSuffix(t)
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	ledgerPath := filepath.Join(base, "ledger.jsonl")
	astSock := filepath.Join(base, "ast.sock")
	annotSock := filepath.Join(base, "annot.sock")

	key := newTestKey(t, keyDir, "e2e-key")

	// Local HTTP target bound to a non-loopback IPv4 so the Scope Gate's
	// hard-denied loopback ranges are not involved.
	targetLn, targetIP := listenNonLoopbackIPv4(t)
	targetState, stopTarget := startTargetServer(targetLn)
	defer stopTarget()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port
	targetCIDR := targetIP.String() + "/32"

	tenant := "tenant_e2e_" + suffix
	manifestID := "mf_e2e_" + suffix
	now := time.Now().UTC()
	manifest := newTestManifest(manifestID, tenant, now)
	manifest.Scope = scopegate.Scope{
		CIDRs:   []string{targetCIDR},
		Ports:   []int{targetPort},
		Schemes: []string{"http"},
	}
	writeSignedManifest(t, manDir, "manifest.json", key, manifest)

	astAgent := startFakeAgent(t, astSock, fakeASTHandler)
	defer astAgent.close()
	annotAgent := startFakeAgent(t, annotSock, fakeAnnotatorHandler)
	defer annotAgent.close()

	token := "e2e-token-" + suffix
	stream := "asm:test:" + suffix + ":events"
	cfg := DefaultConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.PGDSN = pgDSN
	cfg.RedisAddr = redisAddr
	cfg.EventStream = stream
	cfg.DLQStream = stream + ":dlq"
	cfg.ConsumerGroup = "asm-core-test-" + suffix
	cfg.APIToken = token
	cfg.PubKeysDir = keyDir
	cfg.ManifestsDir = manDir
	cfg.LedgerPath = ledgerPath
	cfg.LedgerCheckpoint = ledgerPath + ".checkpoint"
	cfg.ASTSocket = astSock
	cfg.AnnotatorSocket = annotSock
	cfg.AgentTimeout = 5 * time.Second
	cfg.Workers = 1
	cfg.ScanPollInterval = 30 * time.Millisecond
	cfg.MaxScanAttempts = 8
	cfg.RetentionInterval = 0
	cfg.RetentionMaxAge = 30 * 24 * time.Hour
	cfg.RetentionKeepLast = 10
	cfg.LogLevel = "error"
	cfg.ShutdownGracePeriod = 10 * time.Second

	startServer := func() *Server {
		t.Helper()
		s, err := New(context.Background(), cfg, discardLogger())
		if err != nil {
			t.Fatalf("core.New: %v", err)
		}
		if err := s.Start(context.Background()); err != nil {
			_ = s.Shutdown(context.Background())
			t.Fatalf("core.Start: %v", err)
		}
		return s
	}
	shutdownServer := func(s *Server) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Fatalf("core.Shutdown: %v", err)
		}
	}

	client := &http.Client{Timeout: 15 * time.Second}
	srv := startServer()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	baseURL := "http://" + srv.Addr()

	// --- readiness ---------------------------------------------------------
	waitUntil(t, 15*time.Second, "readyz 200", func() (bool, string) {
		status, _, raw, err := e2eDo(client, http.MethodGet, baseURL+"/readyz", "", nil)
		if err != nil {
			return false, err.Error()
		}
		if status != http.StatusOK {
			return false, fmt.Sprintf("status %d body %s", status, raw)
		}
		return true, ""
	})
	status, _, raw := e2eMust(t, client, http.MethodGet, baseURL+"/readyz", "", nil)
	if status != http.StatusOK {
		t.Fatalf("/readyz = %d: %s", status, raw)
	}
	var readyBody struct {
		Status string                    `json:"status"`
		Checks map[string]readinessCheck `json:"checks"`
	}
	if err := json.Unmarshal(raw, &readyBody); err != nil {
		t.Fatalf("readyz JSON: %v", err)
	}
	if readyBody.Status != "ready" {
		t.Fatalf("readyz status = %q", readyBody.Status)
	}
	for _, name := range []string{"postgres", "ledger", "manifests", "redis"} {
		c, ok := readyBody.Checks[name]
		if !ok || !c.OK || !c.Critical {
			t.Fatalf("readyz check %q = %+v (present=%v)", name, c, ok)
		}
	}
	for _, name := range []string{"ast_analyzer", "annotator"} {
		c, ok := readyBody.Checks[name]
		if !ok || !c.OK || c.Critical {
			t.Fatalf("readyz agent check %q = %+v (present=%v)", name, c, ok)
		}
	}

	// --- scan helpers -------------------------------------------------------
	wantAssetKey := fmt.Sprintf("http://%s/", net.JoinHostPort(targetIP.String(), strconv.Itoa(targetPort)))
	targetBody := map[string]any{
		"scheme": "http",
		"host":   targetIP.String(),
		"port":   targetPort,
		"path":   "/",
		"method": "GET",
	}
	createScan := func(base string) string {
		t.Helper()
		status, hdr, raw := e2eMust(t, client, http.MethodPost, base+"/v1/scans", token, map[string]any{"target": targetBody})
		if status != http.StatusAccepted {
			t.Fatalf("create scan status = %d: %s", status, raw)
		}
		var sc Scan
		if err := json.Unmarshal(raw, &sc); err != nil {
			t.Fatalf("decode scan: %v", err)
		}
		if sc.ID == "" || sc.Status != "queued" || sc.ManifestID != manifestID || sc.TenantID != tenant {
			t.Fatalf("unexpected created scan: %+v", sc)
		}
		if loc := hdr.Get("Location"); loc != "/v1/scans/"+sc.ID {
			t.Fatalf("Location = %q", loc)
		}
		return sc.ID
	}
	waitScan := func(base, id string) (Scan, scanResult) {
		t.Helper()
		var last string
		deadline := time.Now().Add(20 * time.Second)
		for {
			status, _, raw, err := e2eDo(client, http.MethodGet, base+"/v1/scans/"+id, token, nil)
			if err != nil {
				last = err.Error()
			} else if status != http.StatusOK {
				last = fmt.Sprintf("status %d: %s", status, raw)
			} else {
				var sc Scan
				if jerr := json.Unmarshal(raw, &sc); jerr != nil {
					t.Fatalf("decode scan %s: %v", id, jerr)
				}
				switch sc.Status {
				case "succeeded":
					var res scanResult
					if jerr := json.Unmarshal(sc.Result, &res); jerr != nil {
						t.Fatalf("decode scan result: %v (%s)", jerr, sc.Result)
					}
					// The transaction marks the scan succeeded with the core
					// result first; graph and annotation summaries are written
					// by a follow-up UPDATE. Graph is always set by that update.
					if res.Graph == "" {
						last = "succeeded but post-commit summary not written yet"
						break
					}
					return sc, res
				case "failed":
					t.Fatalf("scan %s failed: code=%s error=%s attempts=%d", id, sc.ErrorCode, sc.Error, sc.Attempt)
				default:
					last = fmt.Sprintf("status=%s attempt=%d error_code=%s error=%s", sc.Status, sc.Attempt, sc.ErrorCode, sc.Error)
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for scan %s: %s", id, last)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
	apiJSON := func(method, path string, body any, wantStatus int, out any) []byte {
		t.Helper()
		status, _, raw := e2eMust(t, client, method, baseURL+path, token, body)
		if status != wantStatus {
			t.Fatalf("%s %s status = %d, want %d: %s", method, path, status, wantStatus, raw)
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s %s decode: %v (%s)", method, path, err, raw)
			}
		}
		return raw
	}
	apiErrorCode := func(method, path string, body any, wantStatus int) map[string]any {
		t.Helper()
		status, _, raw := e2eMust(t, client, method, baseURL+path, token, body)
		if status != wantStatus {
			t.Fatalf("%s %s status = %d, want %d: %s", method, path, status, wantStatus, raw)
		}
		var env struct {
			Error map[string]any `json:"error"`
		}
		if err := json.Unmarshal(raw, &env); err != nil || env.Error == nil {
			t.Fatalf("%s %s error body: %s", method, path, raw)
		}
		return env.Error
	}

	// --- auth ----------------------------------------------------------------
	status, _, _ = e2eMust(t, client, http.MethodGet, baseURL+"/v1/info", "", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/info status = %d, want 401", status)
	}
	status, _, _ = e2eMust(t, client, http.MethodGet, baseURL+"/v1/info", "wrong-token-0123456789", nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", status)
	}
	var info map[string]any
	apiJSON(http.MethodGet, "/v1/info", nil, http.StatusOK, &info)
	if info["service"] != "asm-core" || info["version"] != Version {
		t.Fatalf("unexpected /v1/info: %v", info)
	}

	// --- manifests -----------------------------------------------------------
	var manifestsResp manifestsResponse
	apiJSON(http.MethodGet, "/v1/manifests", nil, http.StatusOK, &manifestsResp)
	if manifestsResp.Count != 1 || len(manifestsResp.Manifests) != 1 || manifestsResp.Manifests[0].ManifestID != manifestID || len(manifestsResp.Skipped) != 0 {
		t.Fatalf("unexpected manifests response: %+v", manifestsResp)
	}
	apiJSON(http.MethodPost, "/v1/manifests/reload", nil, http.StatusOK, &manifestsResp)
	if manifestsResp.Count != 1 {
		t.Fatalf("reload count = %d", manifestsResp.Count)
	}
	badManifestPath := filepath.Join(manDir, "zz_bad.json")
	if err := os.WriteFile(badManifestPath, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/manifests/reload", nil, http.StatusUnprocessableEntity); errObj["code"] != "manifest_reload_failed" {
		t.Fatalf("bad reload error = %v", errObj)
	}
	apiJSON(http.MethodGet, "/v1/manifests", nil, http.StatusOK, &manifestsResp)
	if manifestsResp.Count != 1 || manifestsResp.Manifests[0].ManifestID != manifestID {
		t.Fatalf("failed reload changed active manifests: %+v", manifestsResp)
	}
	if err := os.Remove(badManifestPath); err != nil {
		t.Fatal(err)
	}
	apiJSON(http.MethodPost, "/v1/manifests/reload", nil, http.StatusOK, &manifestsResp)

	// --- scan validation ------------------------------------------------------
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", map[string]any{}, http.StatusUnprocessableEntity); errObj["code"] != "invalid_target" {
		t.Fatalf("empty scan error = %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", map[string]any{"target": targetBody, "bogus": true}, http.StatusBadRequest); errObj["code"] != "invalid_json" {
		t.Fatalf("unknown field error = %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", map[string]any{"manifest_id": "mf_missing", "target": targetBody}, http.StatusNotFound); errObj["code"] != "manifest_not_found" {
		t.Fatalf("missing manifest error = %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", map[string]any{"manifest_id": manifestID, "tenant_id": "other-tenant", "target": targetBody}, http.StatusNotFound); errObj["code"] != "manifest_not_found" {
		t.Fatalf("tenant mismatch error = %v", errObj)
	}
	outOfScopeTarget := func(mutate func(map[string]any)) map[string]any {
		target := map[string]any{"scheme": "http", "host": targetIP.String(), "port": targetPort, "path": "/", "method": "GET"}
		mutate(target)
		return map[string]any{"manifest_id": manifestID, "target": target}
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", outOfScopeTarget(func(m map[string]any) { m["host"] = "203.0.113.10" }), http.StatusUnprocessableEntity); errObj["code"] != "target_out_of_scope" {
		t.Fatalf("out-of-scope host error = %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", outOfScopeTarget(func(m map[string]any) { m["scheme"] = "https" }), http.StatusUnprocessableEntity); errObj["code"] != "target_out_of_scope" {
		t.Fatalf("out-of-scope scheme error = %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", outOfScopeTarget(func(m map[string]any) { m["port"] = targetPort + 1 }), http.StatusUnprocessableEntity); errObj["code"] != "target_out_of_scope" {
		t.Fatalf("out-of-scope port error = %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/scans", outOfScopeTarget(func(m map[string]any) { m["method"] = "POST" }), http.StatusUnprocessableEntity); errObj["code"] != "invalid_target" {
		t.Fatalf("bad method error = %v", errObj)
	}

	// --- baseline scan (200) ---------------------------------------------------
	scan1ID := createScan(baseURL)
	sc1, res1 := waitScan(baseURL, scan1ID)
	if !res1.BaselineEstablished || res1.Snapshot.ObservationCount != 1 || res1.Snapshot.Deduplicated {
		t.Fatalf("scan1 snapshot/baseline: %+v baseline=%v", res1.Snapshot, res1.BaselineEstablished)
	}
	if len(res1.FindingIDs) != 0 || res1.PendingCount != 0 || res1.FlakeCount != 0 {
		t.Fatalf("scan1 unexpected changes: findings=%v pending=%d flakes=%d", res1.FindingIDs, res1.PendingCount, res1.FlakeCount)
	}
	if res1.AssetType != assetTypeWebEndpoint || res1.AssetKey != wantAssetKey || res1.AssetID == 0 || res1.Snapshot.ID == 0 {
		t.Fatalf("scan1 asset fields: %+v", res1)
	}
	if res1.Probe.StatusCode != http.StatusOK || res1.Probe.Method != "GET" || res1.Probe.DecisionID == "" || res1.Probe.BodyTruncated {
		t.Fatalf("scan1 probe summary: %+v", res1.Probe)
	}
	if res1.Graph != "ok" || res1.Annotation.Attempted || res1.Annotation.FindingsAnnotated != 0 {
		t.Fatalf("scan1 post-commit: graph=%q annotation=%+v", res1.Graph, res1.Annotation)
	}
	if sc1.StartedAt == nil || sc1.FinishedAt == nil || sc1.Attempt < 1 {
		t.Fatalf("scan1 row timestamps/attempt: %+v", sc1)
	}

	// --- identical scan (deduplicated, still no findings) ----------------------
	scan2ID := createScan(baseURL)
	_, res2 := waitScan(baseURL, scan2ID)
	if res2.BaselineEstablished || !res2.Snapshot.Deduplicated || res2.Snapshot.ID != res1.Snapshot.ID || res2.Snapshot.ObservationCount != 2 {
		t.Fatalf("scan2 should deduplicate: %+v baseline=%v", res2.Snapshot, res2.BaselineEstablished)
	}
	if len(res2.FindingIDs) != 0 || res2.PendingCount != 0 || len(res2.Diff.Changes) != 0 {
		t.Fatalf("scan2 unexpected diffs: %+v", res2.Diff)
	}

	// --- first observation of a status-code change -> pending ------------------
	targetState.status.Store(http.StatusServiceUnavailable)
	scan3ID := createScan(baseURL)
	_, res3 := waitScan(baseURL, scan3ID)
	if res3.BaselineEstablished || res3.Snapshot.Deduplicated || res3.Snapshot.ID == res1.Snapshot.ID || res3.Snapshot.ObservationCount != 1 {
		t.Fatalf("scan3 snapshot fields: %+v", res3.Snapshot)
	}
	if res3.Probe.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("scan3 status = %d", res3.Probe.StatusCode)
	}
	if len(res3.Diff.Changes) != 0 || len(res3.Diff.Pending) != 1 || res3.PendingCount != 1 || len(res3.FindingIDs) != 0 {
		t.Fatalf("scan3 should only have one pending change: changes=%v pending=%v findings=%v", res3.Diff.Changes, res3.Diff.Pending, res3.FindingIDs)
	}
	if res3.Diff.Pending[0].Path != "/status_code" {
		t.Fatalf("scan3 pending path = %q", res3.Diff.Pending[0].Path)
	}
	if res3.Annotation.Attempted || res3.Annotation.FindingsAnnotated != 0 {
		t.Fatalf("scan3 annotation should not run without findings: %+v", res3.Annotation)
	}

	// --- second observation confirms, creates finding, alert and annotation ----
	scan4ID := createScan(baseURL)
	_, res4 := waitScan(baseURL, scan4ID)
	if res4.BaselineEstablished || !res4.Snapshot.Deduplicated || res4.Snapshot.ID != res3.Snapshot.ID || res4.Snapshot.ObservationCount != 2 {
		t.Fatalf("scan4 snapshot fields: %+v", res4.Snapshot)
	}
	if len(res4.Diff.Changes) != 1 || len(res4.Diff.Pending) != 0 || res4.PendingCount != 0 || len(res4.FindingIDs) != 1 {
		t.Fatalf("scan4 expected exactly one confirmed finding: changes=%+v pending=%v findings=%v", res4.Diff.Changes, res4.Diff.Pending, res4.FindingIDs)
	}
	ch := res4.Diff.Changes[0]
	if ch.Path != "/status_code" || ch.Kind != diff.KindModified {
		t.Fatalf("scan4 change = %+v", ch)
	}
	fid := res4.FindingIDs[0]
	if res4.Annotation.FindingsAnnotated != 1 || res4.Annotation.FindingsFailed != 0 || !res4.Annotation.Attempted || res4.Annotation.Routings[fid] != "analyst_review_priority" || res4.Annotation.Error != "" {
		t.Fatalf("scan4 annotation summary: %+v", res4.Annotation)
	}
	if res4.Graph != "ok" {
		t.Fatalf("scan4 graph = %q", res4.Graph)
	}
	if len(res4.OutboxEventIDs) != 2 {
		t.Fatalf("scan4 outbox event ids = %v", res4.OutboxEventIDs)
	}

	var finding Finding
	apiJSON(http.MethodGet, "/v1/findings/"+fid, nil, http.StatusOK, &finding)
	if finding.ID != fid || finding.ScanID != scan4ID || finding.TenantID != tenant || finding.AssetID != res4.AssetID {
		t.Fatalf("finding identity: %+v", finding)
	}
	if finding.AssetType != assetTypeWebEndpoint || finding.AssetKey != wantAssetKey || finding.Kind != findingKindSnapshot || finding.Severity != "high" {
		t.Fatalf("finding classification: %+v", finding)
	}
	if finding.AnnotationError != "" || len(finding.Annotation) == 0 {
		t.Fatalf("finding annotation missing: annotation=%s error=%q", finding.Annotation, finding.AnnotationError)
	}
	var card map[string]any
	if err := json.Unmarshal(finding.Annotation, &card); err != nil {
		t.Fatalf("finding annotation JSON: %v", err)
	}
	if card["routing"] != "analyst_review_priority" || card["auto_confirmed"] != false || card["finding_id"] != fid {
		t.Fatalf("unexpected annotation card: %v", card)
	}
	var ev findingEvidence
	if err := json.Unmarshal(finding.Evidence, &ev); err != nil {
		t.Fatalf("finding evidence JSON: %v", err)
	}
	if ev.ScanID != scan4ID || ev.ManifestID != manifestID || ev.Change.Path != "/status_code" || ev.Change.Kind != diff.KindModified {
		t.Fatalf("finding evidence header/change: %+v", ev)
	}
	if ev.Asset.ID != res4.AssetID || ev.Asset.Key != wantAssetKey || ev.Snapshot.ID != res4.Snapshot.ID || ev.Snapshot.ContentHash != res4.Snapshot.ContentHash || len(ev.Snapshot.Data) == 0 {
		t.Fatalf("finding evidence asset/snapshot: %+v", ev)
	}
	if ev.Probe.StatusCode != http.StatusServiceUnavailable || ev.Probe.DecisionID == "" || ev.Diff.ConfirmedChanges != 1 || ev.Diff.ObservationSeq < 2 {
		t.Fatalf("finding evidence probe/diff: %+v", ev)
	}

	// --- findings, assets, scans list endpoints --------------------------------
	var findingsList struct {
		Findings []Finding `json:"findings"`
		Count    int       `json:"count"`
	}
	apiJSON(http.MethodGet, "/v1/findings?tenant_id="+url.QueryEscape(tenant)+"&scan_id="+scan4ID, nil, http.StatusOK, &findingsList)
	if findingsList.Count != 1 || len(findingsList.Findings) != 1 || findingsList.Findings[0].ID != fid {
		t.Fatalf("findings?scan_id filter: %+v", findingsList)
	}
	apiJSON(http.MethodGet, "/v1/findings?tenant_id="+url.QueryEscape(tenant)+"&severity=high", nil, http.StatusOK, &findingsList)
	if findingsList.Count != 1 || findingsList.Findings[0].ID != fid {
		t.Fatalf("findings?severity filter: %+v", findingsList)
	}
	apiErrorCode(http.MethodGet, "/v1/findings?limit=500", nil, http.StatusBadRequest)
	apiErrorCode(http.MethodGet, "/v1/findings?severity=extreme", nil, http.StatusBadRequest)
	apiErrorCode(http.MethodGet, "/v1/findings/find_missing", nil, http.StatusNotFound)
	apiErrorCode(http.MethodGet, "/v1/scans/scan_missing", nil, http.StatusNotFound)

	var assetsList struct {
		Assets []Asset `json:"assets"`
		Count  int     `json:"count"`
	}
	apiJSON(http.MethodGet, "/v1/assets?tenant_id="+url.QueryEscape(tenant), nil, http.StatusOK, &assetsList)
	if assetsList.Count != 1 || len(assetsList.Assets) != 1 {
		t.Fatalf("assets list: %+v", assetsList)
	}
	asset := assetsList.Assets[0]
	if asset.AssetKey != wantAssetKey || asset.AssetType != assetTypeWebEndpoint || asset.SnapshotCount != 2 || asset.ObservationCount != 4 {
		t.Fatalf("asset counters: %+v", asset)
	}

	var scansList struct {
		Scans []Scan `json:"scans"`
		Count int    `json:"count"`
	}
	apiJSON(http.MethodGet, "/v1/scans?tenant_id="+url.QueryEscape(tenant)+"&status=succeeded", nil, http.StatusOK, &scansList)
	if scansList.Count != 4 {
		t.Fatalf("succeeded scans count = %d, want 4: %+v", scansList.Count, scansList.Scans)
	}
	apiErrorCode(http.MethodGet, "/v1/scans?status=bogus", nil, http.StatusBadRequest)

	// --- alert projection via outbox -> Redis -> consumer ----------------------
	var alert Alert
	waitUntil(t, 15*time.Second, "alert projected from finding.created", func() (bool, string) {
		status, _, raw, err := e2eDo(client, http.MethodGet, baseURL+"/v1/alerts?tenant_id="+url.QueryEscape(tenant), token, nil)
		if err != nil {
			return false, err.Error()
		}
		if status != http.StatusOK {
			return false, fmt.Sprintf("status %d: %s", status, raw)
		}
		var list struct {
			Alerts []Alert `json:"alerts"`
			Count  int     `json:"count"`
		}
		if jerr := json.Unmarshal(raw, &list); jerr != nil {
			return false, jerr.Error()
		}
		if list.Count >= 1 && len(list.Alerts) >= 1 && list.Alerts[0].FindingID == fid {
			alert = list.Alerts[0]
			return true, ""
		}
		return false, fmt.Sprintf("alerts=%d body=%s", list.Count, raw)
	})
	if alert.TenantID != tenant || alert.Severity != "high" || alert.EventID == "" || alert.FindingID != fid {
		t.Fatalf("unexpected alert: %+v", alert)
	}
	if !strings.Contains(alert.Title, "HTTP response change") || !strings.Contains(alert.Title, wantAssetKey) {
		t.Fatalf("alert title = %q", alert.Title)
	}
	var alertPayload map[string]any
	if err := json.Unmarshal(alert.Payload, &alertPayload); err != nil {
		t.Fatalf("alert payload JSON: %v", err)
	}
	if alertPayload["finding_id"] != fid || alertPayload["path"] != "/status_code" || alertPayload["scan_id"] != scan4ID {
		t.Fatalf("alert payload = %v", alertPayload)
	}
	// The consumer deduplicates by event id; there must be exactly one alert.
	var alertsList struct {
		Alerts []Alert `json:"alerts"`
		Count  int     `json:"count"`
	}
	apiJSON(http.MethodGet, "/v1/alerts?tenant_id="+url.QueryEscape(tenant), nil, http.StatusOK, &alertsList)
	if alertsList.Count != 1 {
		t.Fatalf("expected exactly one alert, got %d", alertsList.Count)
	}

	// --- stats ---------------------------------------------------------------
	var stats Stats
	waitUntil(t, 15*time.Second, "all outbox events consumed", func() (bool, string) {
		status, _, raw, err := e2eDo(client, http.MethodGet, baseURL+"/v1/stats", token, nil)
		if err != nil {
			return false, err.Error()
		}
		if status != http.StatusOK {
			return false, fmt.Sprintf("status %d: %s", status, raw)
		}
		if jerr := json.Unmarshal(raw, &stats); jerr != nil {
			return false, jerr.Error()
		}
		if stats.Consumed.Processed >= 5 && stats.Alerts >= 1 && stats.Findings >= 1 && stats.Scans["succeeded"] >= 4 {
			return true, ""
		}
		return false, fmt.Sprintf("consumed=%+v alerts=%d findings=%d scans=%v", stats.Consumed, stats.Alerts, stats.Findings, stats.Scans)
	})
	if !stats.RedisEnabled || stats.ConsumerGroup != cfg.ConsumerGroup || stats.EventStream != stream {
		t.Fatalf("stats redis fields: %+v", stats)
	}
	if stats.Ledger.LastSeq < 1 || stats.Ledger.Offset <= 0 || len(stats.Ledger.LastHash) != 64 {
		t.Fatalf("stats ledger fields: %+v", stats.Ledger)
	}
	if stats.Assets < 1 || stats.Snapshots < 2 || stats.Observations < 4 || stats.Outbox.Total < 5 || stats.Outbox.Published < 5 || stats.Outbox.Unpublished != stats.Outbox.Total-stats.Outbox.Published {
		t.Fatalf("stats storage fields: %+v", stats)
	}

	// --- AST analyzer proxy ----------------------------------------------------
	var analysis map[string]any
	apiJSON(http.MethodPost, "/v1/analyze", map[string]any{"source": "x = 1\n", "filename": "a.py"}, http.StatusOK, &analysis)
	if analysis["version"] != "test-1" || analysis["filename"] != "a.py" {
		t.Fatalf("analyze result: %v", analysis)
	}
	synErr := apiErrorCode(http.MethodPost, "/v1/analyze", map[string]any{"source": "SYNTAX_ERROR\n"}, http.StatusUnprocessableEntity)
	if synErr["code"] != "syntax_error" || synErr["line"] != float64(1) || synErr["col"] != float64(1) {
		t.Fatalf("analyze syntax error payload: %v", synErr)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/analyze", map[string]any{"source": "x=1", "extra": 1}, http.StatusBadRequest); errObj["code"] != "invalid_json" {
		t.Fatalf("analyze unknown field: %v", errObj)
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/analyze", map[string]any{}, http.StatusBadRequest); errObj["code"] != "invalid_request" {
		t.Fatalf("analyze missing source: %v", errObj)
	}

	// --- annotator proxy ---------------------------------------------------------
	annotateOK := map[string]any{
		"asset_id": "asset-1",
		"claims": []map[string]any{
			{"id": "c1", "text": "Use of eval on untrusted input", "evidence": []string{"e1"}},
		},
		"evidence": []map[string]any{
			{"id": "e1", "source": "http_probe", "asset_id": "asset-1", "summary": "HTTP 200 returned a script with eval"},
		},
	}
	var cardResp map[string]any
	apiJSON(http.MethodPost, "/v1/annotate", annotateOK, http.StatusOK, &cardResp)
	if cardResp["routing"] != "analyst_review" || cardResp["auto_confirmed"] != false || cardResp["human_review_required"] != true || cardResp["asset_id"] != "asset-1" {
		t.Fatalf("annotate response: %v", cardResp)
	}
	if score, _ := cardResp["score"].(float64); math.Abs(score-0.6125) > 1e-9 {
		t.Fatalf("annotate score = %v, want 0.6125", cardResp["score"])
	}
	annotateBad := map[string]any{
		"claims":   []map[string]any{{"id": "c1", "text": "t", "evidence": []string{"e1"}}},
		"evidence": []map[string]any{{"id": "e1", "source": "http_probe", "summary": "s"}},
	}
	if errObj := apiErrorCode(http.MethodPost, "/v1/annotate", annotateBad, http.StatusBadRequest); errObj["code"] != "invalid_request" {
		t.Fatalf("annotate invalid request payload: %v", errObj)
	}

	// --- graceful shutdown and ledger verification ------------------------------
	shutdownServer(srv)
	verify1, err := ledger.VerifyFile(ledgerPath)
	if err != nil {
		t.Fatalf("ledger verify after shutdown: %v", err)
	}
	if verify1.Entries < 1 || verify1.LastSeq < stats.Ledger.LastSeq {
		t.Fatalf("ledger verify result: %+v (stats last seq %d)", verify1, stats.Ledger.LastSeq)
	}
	if _, err := os.Stat(cfg.LedgerCheckpoint); err != nil {
		t.Fatalf("ledger checkpoint missing: %v", err)
	}

	// --- restart: observation history replay must prevent duplicate findings ----
	srv2 := startServer()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv2.Shutdown(ctx)
	}()
	baseURL2 := "http://" + srv2.Addr()
	waitUntil(t, 15*time.Second, "server restart readyz 200", func() (bool, string) {
		status, _, raw, err := e2eDo(client, http.MethodGet, baseURL2+"/readyz", "", nil)
		if err != nil {
			return false, err.Error()
		}
		if status != http.StatusOK {
			return false, fmt.Sprintf("status %d body %s", status, raw)
		}
		return true, ""
	})

	scan5ID := createScan(baseURL2)
	sc5, res5 := waitScan(baseURL2, scan5ID)
	if res5.BaselineEstablished || len(res5.Diff.Changes) != 0 || len(res5.Diff.Pending) != 0 || len(res5.FindingIDs) != 0 || res5.PendingCount != 0 {
		t.Fatalf("scan5 after restart should see no changes: changes=%v pending=%v findings=%v baseline=%v", res5.Diff.Changes, res5.Diff.Pending, res5.FindingIDs, res5.BaselineEstablished)
	}
	if !res5.Snapshot.Deduplicated || res5.Snapshot.ID != res4.Snapshot.ID || res5.Snapshot.ObservationCount != 3 {
		t.Fatalf("scan5 snapshot: %+v (want dedup id=%d obs=3)", res5.Snapshot, res4.Snapshot.ID)
	}
	if res5.Graph != "ok" || res5.Annotation.Attempted || sc5.Attempt != 1 {
		t.Fatalf("scan5 post-commit/graph=%q annotation=%+v attempt=%d", res5.Graph, res5.Annotation, sc5.Attempt)
	}

	// Still exactly one finding and one alert for the tenant.
	var findingsAfter struct {
		Findings []Finding `json:"findings"`
		Count    int       `json:"count"`
	}
	status, _, raw = e2eMust(t, client, http.MethodGet, baseURL2+"/v1/findings?tenant_id="+url.QueryEscape(tenant), token, nil)
	if status != http.StatusOK {
		t.Fatalf("findings after restart: status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &findingsAfter); err != nil {
		t.Fatalf("decode findings after restart: %v", err)
	}
	if findingsAfter.Count != 1 || findingsAfter.Findings[0].ID != fid {
		t.Fatalf("findings after restart = %+v", findingsAfter)
	}
	var alertsAfter struct {
		Alerts []Alert `json:"alerts"`
		Count  int     `json:"count"`
	}
	status, _, raw = e2eMust(t, client, http.MethodGet, baseURL2+"/v1/alerts?tenant_id="+url.QueryEscape(tenant), token, nil)
	if status != http.StatusOK {
		t.Fatalf("alerts after restart: status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &alertsAfter); err != nil {
		t.Fatalf("decode alerts after restart: %v", err)
	}
	if alertsAfter.Count != 1 || alertsAfter.Alerts[0].FindingID != fid {
		t.Fatalf("alerts after restart = %+v", alertsAfter)
	}

	// The new server's consumer group continues the same stream.
	var stats2 Stats
	waitUntil(t, 15*time.Second, "scan5 events consumed after restart", func() (bool, string) {
		status, _, raw, err := e2eDo(client, http.MethodGet, baseURL2+"/v1/stats", token, nil)
		if err != nil {
			return false, err.Error()
		}
		if status != http.StatusOK {
			return false, fmt.Sprintf("status %d: %s", status, raw)
		}
		if jerr := json.Unmarshal(raw, &stats2); jerr != nil {
			return false, jerr.Error()
		}
		if stats2.Consumed.Processed >= 6 {
			return true, ""
		}
		return false, fmt.Sprintf("consumed=%+v", stats2.Consumed)
	})
	if stats2.Ledger.LastSeq < verify1.LastSeq {
		t.Fatalf("ledger seq went backwards after restart: %d < %d", stats2.Ledger.LastSeq, verify1.LastSeq)
	}

	shutdownServer(srv2)
	verify2, err := ledger.VerifyFile(ledgerPath)
	if err != nil {
		t.Fatalf("ledger verify after second shutdown: %v", err)
	}
	if verify2.LastSeq < verify1.LastSeq || verify2.Entries < verify1.Entries {
		t.Fatalf("ledger did not grow across restart: before=%+v after=%+v", verify1, verify2)
	}
}

func uniqueSuffix(t *testing.T) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random suffix: %v", err)
	}
	return hex.EncodeToString(b[:])
}

// listenNonLoopbackIPv4 binds a TCP listener on a local non-loopback IPv4
// address that the Scope Gate does not hard-deny.
func listenNonLoopbackIPv4(t *testing.T) (net.Listener, net.IP) {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("list network interfaces: %v", err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch a := addr.(type) {
			case *net.IPNet:
				ip = a.IP
			case *net.IPAddr:
				ip = a.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() || scopegate.HardDeniedIP(ip4) {
				continue
			}
			ln, err := net.Listen("tcp4", net.JoinHostPort(ip4.String(), "0"))
			if err != nil {
				continue
			}
			return ln, append(net.IP(nil), ip4...)
		}
	}
	t.Skip("no bindable non-loopback IPv4 address available for the E2E target")
	return nil, nil
}

type targetState struct {
	status   atomic.Int32
	requests atomic.Int64
}

// startTargetServer serves a constant JSON body whose HTTP status code can be
// flipped by the test. X-Request-ID and Date vary per request and must be
// filtered out of snapshots by the core.
func startTargetServer(ln net.Listener) (*targetState, func()) {
	st := &targetState{}
	st.status.Store(http.StatusOK)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := st.requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("X-Request-ID", fmt.Sprintf("target-req-%d", n))
		w.WriteHeader(int(st.status.Load()))
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"ok","version":1}`))
		}
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	}
	return st, stop
}

// --- fake AF_UNIX NDJSON agents -------------------------------------------

type fakeAgent struct {
	ln   net.Listener
	done chan struct{}
}

func startFakeAgent(t *testing.T, socketPath string, handle func(method string, params json.RawMessage) (any, map[string]any)) *fakeAgent {
	t.Helper()
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", socketPath, err)
	}
	a := &fakeAgent{ln: ln, done: make(chan struct{})}
	go func() {
		defer close(a.done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			serveFakeAgentConn(conn, handle)
		}
	}()
	return a
}

func (a *fakeAgent) close() {
	if a == nil || a.ln == nil {
		return
	}
	_ = a.ln.Close()
	select {
	case <-a.done:
	case <-time.After(2 * time.Second):
	}
}

func serveFakeAgentConn(conn net.Conn, handle func(string, json.RawMessage) (any, map[string]any)) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(conn, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			resp := map[string]any{"id": nil}
			if err := json.Unmarshal(trimmed, &req); err != nil {
				resp["ok"] = false
				resp["error"] = map[string]any{"code": "invalid_json", "message": "request is not valid JSON"}
			} else {
				resp["id"] = req.ID
				result, remoteErr := handle(req.Method, req.Params)
				if remoteErr != nil {
					resp["ok"] = false
					resp["error"] = remoteErr
				} else {
					resp["ok"] = true
					resp["result"] = result
				}
			}
			out, _ := json.Marshal(resp)
			out = append(out, '\n')
			if _, err := conn.Write(out); err != nil {
				return
			}
		}
		if readErr != nil {
			return
		}
	}
}

func fakeASTHandler(method string, params json.RawMessage) (any, map[string]any) {
	switch method {
	case "health":
		return map[string]any{"status": "ok", "service": "ast_analyzer", "version": "test"}, nil
	case "analyze":
		var p struct {
			Source   string `json:"source"`
			Filename string `json:"filename"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, map[string]any{"code": "invalid_request", "message": "params must be a JSON object"}
		}
		if strings.Contains(p.Source, "SYNTAX_ERROR") {
			return nil, map[string]any{"code": "syntax_error", "message": "invalid syntax", "line": 1, "col": 1}
		}
		filename := p.Filename
		if filename == "" {
			filename = "<memory>"
		}
		return map[string]any{
			"version":     "test-1",
			"filename":    filename,
			"line_count":  1,
			"byte_length": len(p.Source),
			"entities":    []any{},
			"spans":       []any{},
		}, nil
	default:
		return nil, map[string]any{"code": "method_not_found", "message": "unknown method"}
	}
}

func fakeAnnotatorHandler(method string, params json.RawMessage) (any, map[string]any) {
	switch method {
	case "health":
		return map[string]any{"status": "ok", "service": "llm_annotator", "version": "test"}, nil
	case "annotate":
		var p struct {
			AssetID   string `json:"asset_id"`
			FindingID string `json:"finding_id"`
			Claims    []struct {
				ID       string   `json:"id"`
				Text     string   `json:"text"`
				Evidence []string `json:"evidence"`
			} `json:"claims"`
			Evidence []struct {
				ID      string `json:"id"`
				Source  string `json:"source"`
				AssetID string `json:"asset_id"`
				Summary string `json:"summary"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, map[string]any{"code": "invalid_request", "message": "params must be a JSON object"}
		}
		if p.AssetID == "" {
			return nil, map[string]any{"code": "invalid_request", "message": "asset_id is required"}
		}
		if len(p.Claims) == 0 {
			return nil, map[string]any{"code": "invalid_request", "message": "claims must contain at least one item"}
		}
		if len(p.Evidence) == 0 {
			return nil, map[string]any{"code": "invalid_request", "message": "evidence must contain at least one item"}
		}
		byID := map[string]string{}
		sources := map[string]bool{}
		for _, ev := range p.Evidence {
			if ev.ID == "" || ev.Source == "" {
				return nil, map[string]any{"code": "invalid_request", "message": "evidence items need id and source"}
			}
			byID[ev.ID] = ev.Source
			sources[ev.Source] = true
		}
		covered := 0
		refsTotal := 0
		for _, c := range p.Claims {
			ok := false
			for _, ref := range c.Evidence {
				if _, exists := byID[ref]; exists {
					ok = true
					refsTotal++
				}
			}
			if ok {
				covered++
			}
		}
		coverage := float64(covered) / float64(len(p.Claims))
		distinctSources := len(sources)
		distinctEvidence := len(byID)
		if distinctEvidence < len(p.Evidence) {
			distinctEvidence = len(p.Evidence) - distinctEvidence + distinctEvidence
		}
		score := 0.45*coverage + 0.30*float64(minInt(distinctSources, 3))/3 + 0.25*float64(minInt(distinctEvidence, 4))/4
		score = math.Round(score*10000) / 10000
		routing := "analyst_review_priority"
		switch {
		case score < 0.40:
			routing = "suppressed"
		case score < 0.75:
			routing = "analyst_review"
		}
		result := map[string]any{
			"card_version":          1,
			"asset_id":              p.AssetID,
			"routing":               routing,
			"score":                 score,
			"auto_confirmed":        false,
			"human_review_required": routing != "suppressed",
			"claims":                len(p.Claims),
			"evidence":              len(p.Evidence),
		}
		if p.FindingID != "" {
			result["finding_id"] = p.FindingID
		}
		return result, nil
	default:
		return nil, map[string]any{"code": "method_not_found", "message": "unknown method"}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// --- HTTP / polling helpers ------------------------------------------------

func e2eDo(client *http.Client, method, rawURL, token string, body any) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			reader = strings.NewReader(b)
		case []byte:
			reader = bytes.NewReader(b)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				return 0, nil, nil, fmt.Errorf("encode request: %w", err)
			}
			reader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func e2eMust(t *testing.T, client *http.Client, method, rawURL, token string, body any) (int, http.Header, []byte) {
	t.Helper()
	status, hdr, raw, err := e2eDo(client, method, rawURL, token, body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	return status, hdr, raw
}

func waitUntil(t *testing.T, timeout time.Duration, what string, fn func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for {
		ok, detail := fn()
		if ok {
			return
		}
		last = detail
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s: %s", timeout, what, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
