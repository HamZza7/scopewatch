package core

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hamzza7/scopewatch/internal/observability"
	"github.com/hamzza7/scopewatch/internal/pgstore"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

// newScheduleTestServer opens a real PostgreSQL-backed Server (migrations
// applied) with one active manifest, for exercising the scan-schedule store
// methods and fireSchedule end to end. It skips unless ASM_TEST_PG_DSN is
// set, matching every other PostgreSQL integration test in this repository.
func newScheduleTestServer(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("ASM_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ASM_TEST_PG_DSN not set; skipping scan schedule integration test")
	}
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

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	manDir := filepath.Join(dir, "manifests")
	key := newTestKey(t, keyDir, "key-1")
	m := newTestManifest("mf_sched", "tenant_sched", now)
	writeSignedManifest(t, manDir, "m.json", key, m)
	src := testManifestSource(keyDir, manDir, now)
	mgr, err := newManifestManager(src)
	if err != nil {
		t.Fatalf("newManifestManager: %v", err)
	}

	// claimDueSchedules compares next_run_at against PostgreSQL's own now(),
	// not the injected s.now() (matching claimNextScan's existing
	// not_before <= now() convention for the scans table), and this table is
	// shared by every test in this file plus any earlier run against the
	// same database. Start from a clean table so "what is due" reflects
	// only the rows this test creates.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM public.scan_schedules`); err != nil {
		t.Fatalf("clear scan_schedules: %v", err)
	}

	return &Server{
		store:     store,
		log:       discardLogger(),
		metrics:   observability.NewMetrics(),
		manifests: mgr,
		now:       func() time.Time { return now },
	}
}

func testScheduleTarget() ScanTarget {
	return ScanTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/", Method: "GET"}
}

func TestScanScheduleCRUDRoundTrip(t *testing.T) {
	s := newScheduleTestServer(t)
	ctx := context.Background()

	sched, err := s.createScanSchedule(ctx, "tenant_sched", "mf_sched", testScheduleTarget(), ScanOptions{SkipAnnotation: true}, 300)
	if err != nil {
		t.Fatalf("createScanSchedule: %v", err)
	}
	if sched.ID == "" || !sched.Enabled || sched.IntervalSeconds != 300 {
		t.Fatalf("unexpected schedule: %+v", sched)
	}
	wallNow := time.Now().UTC()
	if !sched.NextRunAt.After(wallNow) || sched.NextRunAt.After(wallNow.Add(301*time.Second)) {
		t.Fatalf("NextRunAt = %v, want roughly wall-clock-now+300s (first fire is now+interval, not immediate): wall now=%v", sched.NextRunAt, wallNow)
	}

	got, err := s.getScanSchedule(ctx, sched.ID)
	if err != nil {
		t.Fatalf("getScanSchedule: %v", err)
	}
	if got.Target != testScheduleTarget() {
		t.Fatalf("round-tripped target = %+v", got.Target)
	}
	if !got.Options.SkipAnnotation {
		t.Fatal("round-tripped options lost SkipAnnotation")
	}

	list, err := s.listScanSchedules(ctx, "tenant_sched", 50, 0)
	if err != nil {
		t.Fatalf("listScanSchedules: %v", err)
	}
	found := false
	for _, sc := range list {
		if sc.ID == sched.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("created schedule missing from list: %+v", list)
	}

	if err := s.deleteScanSchedule(ctx, sched.ID); err != nil {
		t.Fatalf("deleteScanSchedule: %v", err)
	}
	if _, err := s.getScanSchedule(ctx, sched.ID); !errors.Is(err, ErrScheduleNotFound) {
		t.Fatalf("getScanSchedule after delete = %v, want ErrScheduleNotFound", err)
	}
	if err := s.deleteScanSchedule(ctx, sched.ID); !errors.Is(err, ErrScheduleNotFound) {
		t.Fatalf("delete of already-deleted schedule = %v, want ErrScheduleNotFound", err)
	}
}

// Regression test: claiming a due schedule must atomically advance its
// next_run_at so the same firing is never dispatched twice, and a schedule
// not yet due must never be claimed.
func TestClaimDueSchedulesAdvancesNextRun(t *testing.T) {
	s := newScheduleTestServer(t)
	ctx := context.Background()

	due, err := s.createScanSchedule(ctx, "tenant_sched", "mf_sched", testScheduleTarget(), ScanOptions{}, 120)
	if err != nil {
		t.Fatalf("createScanSchedule: %v", err)
	}
	// Force it due now, using PostgreSQL's own clock: next_run_at is always
	// compared against the database's now(), not the server's injectable
	// (and in this test, fixed/fake) s.now().
	if _, err := s.store.DB().ExecContext(ctx, `UPDATE public.scan_schedules SET next_run_at = now() WHERE id = $1`, due.ID); err != nil {
		t.Fatalf("force due: %v", err)
	}
	notDue, err := s.createScanSchedule(ctx, "tenant_sched", "mf_sched", testScheduleTarget(), ScanOptions{}, 3600)
	if err != nil {
		t.Fatalf("createScanSchedule(notDue): %v", err)
	}

	claimed, err := s.claimDueSchedules(ctx, 10)
	if err != nil {
		t.Fatalf("claimDueSchedules: %v", err)
	}
	if len(claimed) != 1 || claimed[0].ID != due.ID {
		t.Fatalf("claimed = %+v, want exactly [due]", claimed)
	}
	if !claimed[0].NextRunAt.After(time.Now().UTC()) {
		t.Fatalf("claimed schedule NextRunAt = %v, want advanced into the future", claimed[0].NextRunAt)
	}

	// Immediately claiming again must return nothing: next_run_at was
	// already pushed forward by the first claim.
	claimedAgain, err := s.claimDueSchedules(ctx, 10)
	if err != nil {
		t.Fatalf("claimDueSchedules (again): %v", err)
	}
	if len(claimedAgain) != 0 {
		t.Fatalf("second immediate claim returned %+v, want none", claimedAgain)
	}

	if err := s.deleteScanSchedule(ctx, notDue.ID); err != nil {
		t.Fatalf("cleanup notDue: %v", err)
	}
}

// Regression test: when several asm-core instances race to claim the same
// due schedule (FOR UPDATE SKIP LOCKED), exactly one of them must win -
// never zero (the schedule would silently stop firing) and never more than
// one (the target would be probed twice for one firing).
func TestClaimDueSchedulesIsExclusiveUnderConcurrency(t *testing.T) {
	s := newScheduleTestServer(t)
	ctx := context.Background()

	sched, err := s.createScanSchedule(ctx, "tenant_sched", "mf_sched", testScheduleTarget(), ScanOptions{}, 60)
	if err != nil {
		t.Fatalf("createScanSchedule: %v", err)
	}
	if _, err := s.store.DB().ExecContext(ctx, `UPDATE public.scan_schedules SET next_run_at = now() WHERE id = $1`, sched.ID); err != nil {
		t.Fatalf("force due: %v", err)
	}

	const racers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	totalClaimed := 0
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claimed, err := s.claimDueSchedules(context.Background(), 10)
			if err != nil {
				t.Errorf("claimDueSchedules: %v", err)
				return
			}
			mu.Lock()
			totalClaimed += len(claimed)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if totalClaimed != 1 {
		t.Fatalf("total claims across %d concurrent racers = %d, want exactly 1", racers, totalClaimed)
	}
}

// Regression test: fireSchedule validates and creates a scan exactly like
// POST /v1/scans does, and records the outcome on the schedule row.
func TestFireScheduleCreatesScanAndRecordsOutcome(t *testing.T) {
	s := newScheduleTestServer(t)
	ctx := context.Background()

	sched, err := s.createScanSchedule(ctx, "tenant_sched", "mf_sched", testScheduleTarget(), ScanOptions{SkipAnnotation: true}, 300)
	if err != nil {
		t.Fatalf("createScanSchedule: %v", err)
	}

	s.fireSchedule(ctx, sched)

	updated, err := s.getScanSchedule(ctx, sched.ID)
	if err != nil {
		t.Fatalf("getScanSchedule: %v", err)
	}
	if updated.LastScanID == "" {
		t.Fatalf("fireSchedule did not record a scan id: %+v", updated)
	}
	if updated.LastError != "" {
		t.Fatalf("fireSchedule recorded an unexpected error: %q", updated.LastError)
	}
	if updated.LastRunAt == nil {
		t.Fatal("fireSchedule did not stamp last_run_at")
	}

	scan, err := s.getScan(ctx, updated.LastScanID)
	if err != nil {
		t.Fatalf("getScan(%s): %v", updated.LastScanID, err)
	}
	if scan.Target != testScheduleTarget() || !scan.Options.SkipAnnotation {
		t.Fatalf("created scan does not match schedule: %+v", scan)
	}

	// A schedule pointing at an unknown manifest must fail softly: no scan
	// created, the failure recorded, and (critically) the scheduler loop
	// itself must not be interrupted by this - that property is exercised by
	// runSchedules processing a batch that includes a failing row.
	bad, err := s.createScanSchedule(ctx, "tenant_sched", "mf_does_not_exist", testScheduleTarget(), ScanOptions{}, 300)
	if err != nil {
		t.Fatalf("createScanSchedule(bad): %v", err)
	}
	s.fireSchedule(ctx, bad)
	updatedBad, err := s.getScanSchedule(ctx, bad.ID)
	if err != nil {
		t.Fatalf("getScanSchedule(bad): %v", err)
	}
	if updatedBad.LastScanID != "" {
		t.Fatalf("a schedule with an unknown manifest must not create a scan, got %+v", updatedBad)
	}
	if updatedBad.LastError == "" {
		t.Fatal("expected last_error to be recorded for an unknown manifest")
	}
}

// TestServerSchedulesFireAutomaticallyViaBackgroundLoop runs a real asm-core
// Server (Start/Shutdown, not a hand-called fireSchedule) against a real
// PostgreSQL database and a real local HTTP target, with no Redis/AST/
// annotator agents wired in (SkipAnnotation covers the latter; the outbox
// is simply inactive without Redis). It proves the full path a deployed
// instance would exercise: the scheduler ticker goroutine notices a due
// schedule on its own and a scan appears, is picked up by a scan worker and
// completes - with zero manual intervention - within one short interval.
func TestServerSchedulesFireAutomaticallyViaBackgroundLoop(t *testing.T) {
	pgDSN := os.Getenv("ASM_TEST_PG_DSN")
	if pgDSN == "" {
		t.Skip("ASM_TEST_PG_DSN not set; skipping scheduler background-loop test")
	}
	suffix := uniqueSuffix(t)
	base := t.TempDir()
	keyDir := filepath.Join(base, "keys")
	manDir := filepath.Join(base, "manifests")
	ledgerPath := filepath.Join(base, "ledger.jsonl")

	key := newTestKey(t, keyDir, "sched-key")
	targetLn, targetIP := listenNonLoopbackIPv4(t)
	_, stopTarget := startTargetServer(targetLn)
	defer stopTarget()
	targetPort := targetLn.Addr().(*net.TCPAddr).Port
	targetCIDR := targetIP.String() + "/32"

	tenant := "tenant_sched_e2e_" + suffix
	manifestID := "mf_sched_e2e_" + suffix
	now := time.Now().UTC()
	manifest := newTestManifest(manifestID, tenant, now)
	manifest.Scope = scopegate.Scope{
		CIDRs:   []string{targetCIDR},
		Ports:   []int{targetPort},
		Schemes: []string{"http"},
	}
	writeSignedManifest(t, manDir, "manifest.json", key, manifest)

	cfg := DefaultConfig()
	cfg.Addr = "127.0.0.1:0"
	cfg.PGDSN = pgDSN
	cfg.APIToken = "sched-e2e-token-" + suffix
	cfg.PubKeysDir = keyDir
	cfg.ManifestsDir = manDir
	cfg.LedgerPath = ledgerPath
	cfg.LedgerCheckpoint = ledgerPath + ".checkpoint"
	cfg.Workers = 1
	cfg.ScanPollInterval = 30 * time.Millisecond
	cfg.RetentionInterval = 0
	cfg.ScheduleInterval = 100 * time.Millisecond
	cfg.ScheduleBatch = DefaultScheduleBatch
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
	sched, err := s.createScanSchedule(context.Background(), tenant, manifestID, target, ScanOptions{SkipAnnotation: true}, 60)
	if err != nil {
		t.Fatalf("createScanSchedule: %v", err)
	}
	if _, err := s.store.DB().ExecContext(context.Background(),
		`UPDATE public.scan_schedules SET next_run_at = now() WHERE id = $1`, sched.ID); err != nil {
		t.Fatalf("force due: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	var updated *ScanSchedule
	for time.Now().Before(deadline) {
		updated, err = s.getScanSchedule(context.Background(), sched.ID)
		if err != nil {
			t.Fatalf("getScanSchedule: %v", err)
		}
		if updated.LastScanID != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if updated == nil || updated.LastScanID == "" {
		t.Fatal("background scheduler loop did not fire the due schedule within the deadline")
	}

	// The scan it created must actually run to completion via the real
	// worker loop, not merely exist in "queued".
	deadline = time.Now().Add(10 * time.Second)
	var scan *Scan
	for time.Now().Before(deadline) {
		scan, err = s.getScan(context.Background(), updated.LastScanID)
		if err != nil {
			t.Fatalf("getScan: %v", err)
		}
		if scan.Status == "succeeded" || scan.Status == "failed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if scan == nil || scan.Status != "succeeded" {
		t.Fatalf("scheduled scan did not complete successfully: %+v", scan)
	}
}
