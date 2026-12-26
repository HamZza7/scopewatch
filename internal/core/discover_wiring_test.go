package core

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hamzza7/scopewatch/internal/discover"
	"github.com/hamzza7/scopewatch/internal/observability"
	"github.com/hamzza7/scopewatch/internal/pgstore"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

// requirePGDSN returns ASM_TEST_PG_DSN or skips, matching every other
// PostgreSQL integration test in this repository.
func requirePGDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("ASM_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ASM_TEST_PG_DSN not set; skipping discovery integration test")
	}
	return dsn
}

// openMigratedStore opens a real pgstore.Store with migrations applied and
// registers cleanup, for tests that build a *Server by hand instead of
// going through core.New.
func openMigratedStore(t *testing.T, dsn string) *pgstore.Store {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	store, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("pgstore.Open: %v", err)
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("ApplyMigrations: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// stubDiscoveryResolver is a minimal scopegate.Resolver fake for exercising
// active brute-force discovery without touching real DNS: it answers only
// the hostnames it is told about and errors, as a real NXDOMAIN lookup
// would, for everything else.
type stubDiscoveryResolver struct {
	answers map[string][]net.IP
}

func (r stubDiscoveryResolver) Resolve(_ context.Context, canonicalHost string) (scopegate.Resolution, error) {
	ips, ok := r.answers[canonicalHost]
	if !ok {
		return scopegate.Resolution{}, errors.New("no such host")
	}
	return scopegate.Resolution{Host: canonicalHost, IPs: ips}, nil
}

// startBodyTargetServer serves a fixed, caller-supplied JSON-ish body so a
// test can control exactly what passive discovery has to find.
func startBodyTargetServer(ln net.Listener, body string) func() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(body))
		}
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	}
}

// findAsset is a small test helper around listAssets that returns whether an
// asset with the given key exists, to keep the tests below readable.
func findAsset(t *testing.T, s *Server, tenantID, assetType, key string) *Asset {
	t.Helper()
	assets, err := s.listAssets(context.Background(), tenantID, assetType, 100, 0)
	if err != nil {
		t.Fatalf("listAssets: %v", err)
	}
	for i := range assets {
		if assets[i].AssetKey == key {
			return &assets[i]
		}
	}
	return nil
}

func countFindings(t *testing.T, s *Server, tenantID, kind, assetKey string) int {
	t.Helper()
	findings, err := s.listFindings(context.Background(), findingFilter{TenantID: tenantID, Limit: 1000})
	if err != nil {
		t.Fatalf("listFindings: %v", err)
	}
	n := 0
	for _, f := range findings {
		if f.Kind == kind && f.AssetKey == assetKey {
			n++
		}
	}
	return n
}

// TestRecordDiscoveredHostDeduplicatesAcrossCalls proves the core invariant
// the whole discovery feature depends on: the exact same discovery evidence
// for a host (same hostname/source/IPs) must raise a confirmed finding only
// once, no matter how many times it is re-observed across scans, while a
// genuinely new host still gets its own asset and finding.
func TestRecordDiscoveredHostDeduplicatesAcrossCalls(t *testing.T) {
	s := newScheduleTestServer(t)
	ctx := context.Background()
	manifest := s.manifests.snapshot().byID["mf_sched"].verified.Manifest

	// public.assets (and its snapshots) is a real, persistent table shared
	// across test runs against the same long-lived database, exactly like
	// public.scan_schedules in schedules_test.go. A fresh, unique hostname
	// per run keeps "first observation" assertions meaningful regardless
	// of what earlier runs left behind.
	hostname := "new-" + uniqueSuffix(t) + ".example.org"
	cand := discover.Candidate{Hostname: hostname, Source: discover.SourcePassiveBody}

	isNew, err := s.recordDiscoveredHost(ctx, manifest, "", cand)
	if err != nil {
		t.Fatalf("recordDiscoveredHost (first): %v", err)
	}
	if !isNew {
		t.Fatal("first observation of a brand-new host must be reported as new")
	}
	if a := findAsset(t, s, manifest.TenantID, assetTypeDiscoveredHost, hostname); a == nil {
		t.Fatalf("expected a discovered_host asset for %s", hostname)
	}
	if n := countFindings(t, s, manifest.TenantID, findingKindAssetDiscovered, hostname); n != 1 {
		t.Fatalf("expected exactly 1 asset_discovered finding after first observation, got %d", n)
	}

	isNew, err = s.recordDiscoveredHost(ctx, manifest, "", cand)
	if err != nil {
		t.Fatalf("recordDiscoveredHost (repeat): %v", err)
	}
	if isNew {
		t.Fatal("repeat observation of the same evidence must not be reported as new")
	}
	if n := countFindings(t, s, manifest.TenantID, findingKindAssetDiscovered, hostname); n != 1 {
		t.Fatalf("expected the finding count to stay at 1 after a repeat observation, got %d", n)
	}
}

// TestRunActiveDiscoveryQueuesScanForNewlyDiscoveredHost exercises the full
// on-demand active discovery path: brute force through a stub resolver that
// answers for exactly one in-scope wordlist label, record it as an asset
// and finding, and auto-queue one ordinary scan against it - and proves
// that re-running discovery afterward is idempotent (no duplicate scan, no
// duplicate finding) since the host is no longer new.
func TestRunActiveDiscoveryQueuesScanForNewlyDiscoveredHost(t *testing.T) {
	dsn := requirePGDSN(t)
	suffix := uniqueSuffix(t)
	tenant := "tenant_active_disc_" + suffix
	manifestID := "mf_active_disc_" + suffix
	targetLn, targetIP := listenNonLoopbackIPv4(t)
	stopTarget := startBodyTargetServer(targetLn, `{"status":"ok"}`)
	defer stopTarget()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	store := openMigratedStore(t, dsn)

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	manDir := filepath.Join(dir, "manifests")
	key := newTestKey(t, keyDir, "key-active-disc")
	m := newTestManifest(manifestID, tenant, now)
	m.Scope = scopegate.Scope{
		Domains: []string{"*.example.org"},
		CIDRs:   []string{targetIP.String() + "/32"},
		Ports:   []int{targetPort},
		Schemes: []string{"http"},
	}
	writeSignedManifest(t, manDir, "m.json", key, m)

	resolver := stubDiscoveryResolver{answers: map[string][]net.IP{
		"api.example.org": {targetIP},
	}}
	src := testManifestSource(keyDir, manDir, now)
	src.resolver = resolver
	mgr, err := newManifestManager(src)
	if err != nil {
		t.Fatalf("newManifestManager: %v", err)
	}

	s := &Server{
		store:     store,
		log:       discardLogger(),
		metrics:   observability.NewMetrics(),
		manifests: mgr,
		now:       func() time.Time { return now },
	}

	rt, err := s.manifests.snapshot().selectManifest(manifestID, tenant)
	if err != nil {
		t.Fatalf("selectManifest: %v", err)
	}

	res, err := s.runActiveDiscovery(context.Background(), rt)
	if err != nil {
		t.Fatalf("runActiveDiscovery: %v", err)
	}
	if len(res.Discovered) != 1 || res.Discovered[0].Hostname != "api.example.org" {
		t.Fatalf("expected exactly api.example.org discovered, got %+v", res.Discovered)
	}
	if len(res.ScansQueued) != 1 {
		t.Fatalf("expected exactly 1 scan queued for the newly discovered host, got %d", len(res.ScansQueued))
	}
	scan, err := s.getScan(context.Background(), res.ScansQueued[0])
	if err != nil {
		t.Fatalf("getScan: %v", err)
	}
	if scan.Target.Host != "api.example.org" {
		t.Fatalf("queued scan targets %q, want api.example.org", scan.Target.Host)
	}
	if a := findAsset(t, s, tenant, assetTypeDiscoveredHost, "api.example.org"); a == nil {
		t.Fatal("expected a discovered_host asset for api.example.org")
	}
	if n := countFindings(t, s, tenant, findingKindAssetDiscovered, "api.example.org"); n != 1 {
		t.Fatalf("expected exactly 1 asset_discovered finding, got %d", n)
	}

	// Re-running discovery must be idempotent: the host is no longer new,
	// so no second scan and no second finding.
	res2, err := s.runActiveDiscovery(context.Background(), rt)
	if err != nil {
		t.Fatalf("runActiveDiscovery (second run): %v", err)
	}
	if len(res2.ScansQueued) != 0 {
		t.Fatalf("expected no scan queued on a repeat discovery run, got %d", len(res2.ScansQueued))
	}
	if n := countFindings(t, s, tenant, findingKindAssetDiscovered, "api.example.org"); n != 1 {
		t.Fatalf("expected the finding count to stay at 1 after a repeat discovery run, got %d", n)
	}
}

// TestDiscoverPassiveAssetsViaRealScanPipeline proves passive discovery is
// actually wired into the live scan pipeline end to end: a real server,
// started with Start() exactly like production, probes a target whose
// response body happens to mention an in-scope subdomain it never
// otherwise touches, and that subdomain must come out the other side as a
// discovered_host asset with a confirmed finding - with no manual call into
// the discovery package from the test at all.
func TestDiscoverPassiveAssetsViaRealScanPipeline(t *testing.T) {
	dsn := requirePGDSN(t)
	suffix := uniqueSuffix(t)
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	ledgerPath := filepath.Join(base, "ledger.jsonl")

	key := newTestKey(t, keyDir, "disc-key")
	targetLn, targetIP := listenNonLoopbackIPv4(t)
	stopTarget := startBodyTargetServer(targetLn, `{"status":"ok","notes":"see https://beta.example.org/status for live details"}`)
	defer stopTarget()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port

	tenant := "tenant_disc_e2e_" + suffix
	manifestID := "mf_disc_e2e_" + suffix
	now := time.Now().UTC()
	manifest := newTestManifest(manifestID, tenant, now)
	manifest.Scope = scopegate.Scope{
		Domains: []string{"*.example.org"},
		CIDRs:   []string{targetIP.String() + "/32"},
		Ports:   []int{targetPort},
		Schemes: []string{"http"},
	}
	writeSignedManifest(t, manDir, "manifest.json", key, manifest)

	cfg := DefaultConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.PGDSN = dsn
	cfg.APIToken = "disc-e2e-token-" + suffix
	cfg.PubKeysDir = keyDir
	cfg.ManifestsDir = manDir
	cfg.LedgerPath = ledgerPath
	cfg.LedgerCheckpoint = ledgerPath + ".checkpoint"
	cfg.Workers = 1
	cfg.ScanPollInterval = 30 * time.Millisecond
	cfg.RetentionInterval = 0
	cfg.ScheduleInterval = 0
	cfg.LogLevel = "error"
	cfg.ShutdownGracePeriod = 5 * time.Second

	s, err := New(context.Background(), cfg, discardLogger())
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("core.Start: %v", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(sctx)
	}()

	target := ScanTarget{Scheme: "http", Host: targetIP.String(), Port: targetPort, Path: "/", Method: "GET"}
	scan, err := s.createScan(context.Background(), tenant, manifestID, target, ScanOptions{SkipAnnotation: true})
	if err != nil {
		t.Fatalf("createScan: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	var completed *Scan
	for time.Now().Before(deadline) {
		completed, err = s.getScan(context.Background(), scan.ID)
		if err != nil {
			t.Fatalf("getScan: %v", err)
		}
		if completed.Status == "succeeded" || completed.Status == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if completed == nil || completed.Status != "succeeded" {
		t.Fatalf("scan did not complete successfully: %+v", completed)
	}

	// Passive discovery runs synchronously inside processScan, so by the
	// time the scan is "succeeded" the discovered asset and finding must
	// already exist - no extra polling needed.
	if a := findAsset(t, s, tenant, assetTypeDiscoveredHost, "beta.example.org"); a == nil {
		t.Fatal("expected beta.example.org, mentioned only in the response body, to be recorded as a discovered_host asset")
	}
	if n := countFindings(t, s, tenant, findingKindAssetDiscovered, "beta.example.org"); n != 1 {
		t.Fatalf("expected exactly 1 asset_discovered finding for beta.example.org, got %d", n)
	}
}
