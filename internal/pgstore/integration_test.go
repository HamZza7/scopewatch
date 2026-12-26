package pgstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func testSuffix(t *testing.T) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("ASM_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ASM_TEST_PG_DSN not set; skipping PostgreSQL/AGE integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("pgstore.Open: %v", err)
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		_ = store.Close()
		t.Fatalf("ApplyMigrations: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestMigrationsIdempotentAndRecorded(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	if err := store.ApplyMigrations(ctx); err != nil {
		t.Fatalf("second ApplyMigrations: %v", err)
	}
	rows, err := store.DB().QueryContext(ctx, `SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[int64]string{}
	for rows.Next() {
		var v int64
		var name string
		if err := rows.Scan(&v, &name); err != nil {
			t.Fatal(err)
		}
		got[v] = name
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[int64]string{
		3: "0003_audit_ledger",
		4: "0004_assets_snapshots",
		5: "0005_graph",
		6: "0006_outbox",
		7: "0007_scans_findings",
		8: "0008_alerts",
	} {
		if got[v] != want {
			t.Errorf("migration %d = %q, want %q", v, got[v], want)
		}
	}
	var graphCount int
	if err := store.DB().QueryRowContext(ctx, `SELECT count(*) FROM ag_catalog.ag_graph WHERE name = 'asm_graph'`).Scan(&graphCount); err != nil {
		t.Fatalf("check AGE graph: %v", err)
	}
	if graphCount != 1 {
		t.Fatalf("asm_graph count = %d, want 1", graphCount)
	}
	var ledgerTables int
	if err := store.DB().QueryRowContext(ctx, `
SELECT count(*) FROM information_schema.tables
WHERE table_schema = 'public' AND table_name IN ('audit_ledger', 'audit_ledger_checkpoint', 'assets', 'asset_snapshots', 'retention_runs', 'graph_budgets', 'outbox', 'stream_consumed', 'scans', 'findings', 'snapshot_observations', 'alerts')`).Scan(&ledgerTables); err != nil {
		t.Fatal(err)
	}
	if ledgerTables != 12 {
		t.Fatalf("expected migration tables = 12, got %d", ledgerTables)
	}
}

func TestRecordSnapshotDedupAndAssets(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	tenant := "snap_" + testSuffix(t)
	base := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)

	first, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "host:example.com", AssetName: "Example",
		Data: json.RawMessage(`{ "b": 2, "a": 1 }`), ManifestID: "mf_1", ObservedAt: base,
	})
	if err != nil {
		t.Fatalf("RecordSnapshot first: %v", err)
	}
	if first.Deduplicated || first.ObservationCount != 1 || first.ID == 0 || first.AssetID == 0 {
		t.Fatalf("first record = %+v", first)
	}
	if string(first.Data) != `{"a":1,"b":2}` || first.ContentHash != hashOf(t, first.Data) {
		t.Fatalf("first canonical data/hash mismatch: data=%s hash=%s", first.Data, first.ContentHash)
	}
	if !first.FirstObservedAt.Equal(base) || !first.LastObservedAt.Equal(base) || first.AssetName != "Example" {
		t.Fatalf("first timestamps/name = %+v", first)
	}

	// Equivalent JSON (different whitespace and key order) deduplicates.
	second, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "host:example.com",
		Data: json.RawMessage(`{"a":1,"b":2}`), ManifestID: "mf_2", ObservedAt: base.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("RecordSnapshot second: %v", err)
	}
	if !second.Deduplicated || second.ID != first.ID || second.AssetID != first.AssetID {
		t.Fatalf("second record should deduplicate: first=%+v second=%+v", first, second)
	}
	if second.ObservationCount != 2 || !second.FirstObservedAt.Equal(base) || !second.LastObservedAt.Equal(base.Add(time.Minute)) {
		t.Fatalf("second observation count/timestamps = %+v", second)
	}
	if second.AssetName != "Example" || second.ManifestID != "mf_2" {
		t.Fatalf("asset name / manifest carry-forward = %+v", second)
	}

	// Out-of-order duplicate: count increments, first moves earlier, last stays max.
	third, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "host:example.com",
		Data: json.RawMessage(`{"a":1,"b":2}`), ObservedAt: base.Add(-10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !third.Deduplicated || third.ObservationCount != 3 || !third.FirstObservedAt.Equal(base.Add(-10*time.Minute)) || !third.LastObservedAt.Equal(base.Add(time.Minute)) {
		t.Fatalf("out-of-order dedup = %+v", third)
	}

	// Different content creates a new deduplicated row for the same asset.
	changed, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "host:example.com",
		Data: json.RawMessage(`{"a":1,"b":3}`), ObservedAt: base.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if changed.Deduplicated || changed.ID == first.ID || changed.AssetID != first.AssetID || changed.ObservationCount != 1 {
		t.Fatalf("changed content = %+v", changed)
	}

	// A second asset, and the same canonical key under another asset type.
	other, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "service", AssetKey: "host:example.com",
		Data: json.RawMessage(`{"port":443}`), ObservedAt: base,
	})
	if err != nil {
		t.Fatal(err)
	}
	if other.AssetID == first.AssetID || other.Deduplicated {
		t.Fatalf("other asset type = %+v", other)
	}
	var assets, snapshots int
	if err := store.DB().QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE tenant_id = $1`, tenant).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := store.DB().QueryRowContext(ctx, `
SELECT count(*) FROM asset_snapshots s JOIN assets a ON a.id = s.asset_id WHERE a.tenant_id = $1`, tenant).Scan(&snapshots); err != nil {
		t.Fatal(err)
	}
	if assets != 2 || snapshots != 3 {
		t.Fatalf("db counts assets=%d snapshots=%d, want 2/3", assets, snapshots)
	}

	// Rollback leaves no snapshot or asset behind.
	rolledTenant := "snap_rollback_" + testSuffix(t)
	tx, err := store.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordSnapshotTx(ctx, tx, SnapshotInput{
		TenantID: rolledTenant, AssetType: "host", AssetKey: "host:rollback", Data: json.RawMessage(`{"x":1}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE tenant_id = $1`, rolledTenant).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if assets != 0 {
		t.Fatalf("rolled back transaction left %d assets", assets)
	}
}

func hashOf(t *testing.T, data []byte) string {
	t.Helper()
	_, _, hash, err := normalizeSnapshotInput(SnapshotInput{TenantID: "t", AssetType: "t", AssetKey: "k", Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestApplyRetentionWindowAndKeepLast(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	tenant := "ret_" + testSuffix(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var ids []int64
	for i := 0; i < 4; i++ {
		rec, err := store.RecordSnapshot(ctx, SnapshotInput{
			TenantID: tenant, AssetType: "host", AssetKey: "host:ret.example",
			Data:       json.RawMessage(fmt.Sprintf(`{"version":%d}`, i)),
			ObservedAt: base.Add(time.Duration(i) * time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, rec.ID)
	}
	// A second asset that must never be touched by the first run.
	for i := 0; i < 2; i++ {
		if _, err := store.RecordSnapshot(ctx, SnapshotInput{
			TenantID: tenant, AssetType: "host", AssetKey: "host:other.example",
			Data:       json.RawMessage(fmt.Sprintf(`{"other":%d}`, i)),
			ObservedAt: base.Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// At now=04:00 with MaxAge=2h the cutoff is 02:00. Snapshots at 00:00 and
	// 01:00 are old, but only rows beyond the keep-last-2 window are deleted.
	run, err := store.ApplyRetention(ctx, RetentionPolicy{
		TenantID: tenant, MaxAge: 2 * time.Hour, KeepLast: 2, Now: base.Add(4 * time.Hour),
	})
	if err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if run.DeletedSnapshots != 2 || run.Status != "completed" || run.KeepLast != 2 || run.MaxAgeSeconds != 7200 {
		t.Fatalf("retention run = %+v", run)
	}
	if !run.CutoffAt.Equal(base.Add(2*time.Hour)) || run.ID == 0 {
		t.Fatalf("retention cutoff/id = %+v", run)
	}
	remaining := snapshotIDs(t, store, tenant)
	if len(remaining) != 4 { // 2 kept for asset1 + 2 untouched for asset2
		t.Fatalf("remaining snapshots = %v, want 4", remaining)
	}
	for _, id := range ids[:2] {
		if containsID(remaining, id) {
			t.Errorf("old snapshot %d should have been deleted; remaining=%v", id, remaining)
		}
	}
	for _, id := range ids[2:] {
		if !containsID(remaining, id) {
			t.Errorf("recent snapshot %d should be kept; remaining=%v", id, remaining)
		}
	}
	var runCount int
	if err := store.DB().QueryRowContext(ctx, `SELECT count(*) FROM retention_runs WHERE tenant_id = $1 AND status = 'completed' AND deleted_snapshots = 2`, tenant).Scan(&runCount); err != nil {
		t.Fatal(err)
	}
	if runCount != 1 {
		t.Fatalf("retention run rows = %d, want 1", runCount)
	}

	// Re-running is idempotent.
	again, err := store.ApplyRetention(ctx, RetentionPolicy{
		TenantID: tenant, MaxAge: 2 * time.Hour, KeepLast: 2, Now: base.Add(4 * time.Hour),
	})
	if err != nil || again.DeletedSnapshots != 0 {
		t.Fatalf("second retention = %+v err=%v, want 0 deleted", again, err)
	}

	// Age alone cannot delete inside the keep-last floor, even far in the future.
	floor, err := store.ApplyRetention(ctx, RetentionPolicy{
		TenantID: tenant, MaxAge: time.Second, KeepLast: 5, Now: base.Add(1000 * time.Hour),
	})
	if err != nil || floor.DeletedSnapshots != 0 {
		t.Fatalf("keep-last floor run = %+v err=%v", floor, err)
	}

	// KeepLast=0 with an all-covering age removes all snapshots for the tenant.
	all, err := store.ApplyRetention(ctx, RetentionPolicy{
		TenantID: tenant, MaxAge: time.Second, KeepLast: 0, Now: base.Add(1000 * time.Hour),
	})
	if err != nil || all.DeletedSnapshots != 4 {
		t.Fatalf("delete-all run = %+v err=%v, want 4", all, err)
	}
}

func snapshotIDs(t *testing.T, store *Store, tenant string) []int64 {
	t.Helper()
	rows, err := store.DB().QueryContext(context.Background(), `
SELECT s.id FROM asset_snapshots s JOIN assets a ON a.id = s.asset_id WHERE a.tenant_id = $1 ORDER BY s.id`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}

func containsID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

func TestGraphNodesEdgesAndBudgets(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	tenant := "graph_" + testSuffix(t)

	budget, err := store.SetBudget(ctx, tenant, 2, 1)
	if err != nil {
		t.Fatalf("SetBudget: %v", err)
	}
	if budget.MaxNodes != 2 || budget.MaxEdges != 1 || budget.UsedNodes != 0 || budget.UsedEdges != 0 {
		t.Fatalf("initial budget = %+v", budget)
	}

	a, err := store.UpsertNode(ctx, GraphNode{
		TenantID: tenant, Key: "host:a.example", Kind: "host", Name: "a.example",
		Props: json.RawMessage(`{"z":1,"a":2}`),
	})
	if err != nil {
		t.Fatalf("UpsertNode a: %v", err)
	}
	if string(a.Props) != `{"a":2,"z":1}` || a.Name != "a.example" || a.Kind != "host" {
		t.Fatalf("node a = %+v props=%s", a, a.Props)
	}
	b, err := store.UpsertNode(ctx, GraphNode{TenantID: tenant, Key: "host:b.example", Kind: "host"})
	if err != nil {
		t.Fatalf("UpsertNode b: %v", err)
	}
	if b.Name != "host:b.example" {
		t.Fatalf("default node name = %q", b.Name)
	}

	// Updating an existing node does not consume budget.
	a2, err := store.UpsertNode(ctx, GraphNode{
		TenantID: tenant, Key: "host:a.example", Kind: "domain", Name: "a2.example",
		Props: json.RawMessage(`{"a":3}`),
	})
	if err != nil {
		t.Fatalf("update node a: %v", err)
	}
	if a2.Kind != "domain" || a2.Name != "a2.example" || string(a2.Props) != `{"a":3}` {
		t.Fatalf("updated node a = %+v props=%s", a2, a2.Props)
	}

	// Third node exceeds the node budget.
	if _, err := store.UpsertNode(ctx, GraphNode{TenantID: tenant, Key: "host:c.example", Kind: "host"}); !errors.Is(err, ErrGraphBudgetExceeded) {
		t.Fatalf("third node error = %v, want ErrGraphBudgetExceeded", err)
	}
	budget, err = store.GetBudget(ctx, tenant)
	if err != nil || budget.UsedNodes != 2 || budget.UsedEdges != 0 || budget.MaxNodes != 2 {
		t.Fatalf("budget after nodes = %+v err=%v", budget, err)
	}

	edge, err := store.UpsertEdge(ctx, GraphEdge{
		TenantID: tenant, Key: "edge:a-b", Kind: "resolves_to", Src: "host:a.example", Dst: "host:b.example",
		Props: json.RawMessage(`{"weight":2}`),
	})
	if err != nil {
		t.Fatalf("UpsertEdge: %v", err)
	}
	if edge.Src != "host:a.example" || edge.Dst != "host:b.example" || edge.Kind != "resolves_to" || string(edge.Props) != `{"weight":2}` {
		t.Fatalf("edge = %+v props=%s", edge, edge.Props)
	}
	// Updating the same edge is idempotent and does not consume more budget.
	edge2, err := store.UpsertEdge(ctx, GraphEdge{
		TenantID: tenant, Key: "edge:a-b", Kind: "cname", Src: "host:a.example", Dst: "host:b.example",
	})
	if err != nil {
		t.Fatalf("update edge: %v", err)
	}
	if edge2.Kind != "cname" || string(edge2.Props) != `{}` {
		t.Fatalf("updated edge = %+v props=%s", edge2, edge2.Props)
	}
	edges, err := store.ListEdges(ctx, tenant)
	if err != nil || len(edges) != 1 || edges[0].Key != "edge:a-b" || edges[0].Kind != "cname" {
		t.Fatalf("ListEdges = %+v err=%v", edges, err)
	}
	// Second edge exceeds the edge budget.
	if _, err := store.UpsertEdge(ctx, GraphEdge{
		TenantID: tenant, Key: "edge:b-a", Kind: "resolves_to", Src: "host:b.example", Dst: "host:a.example",
	}); !errors.Is(err, ErrGraphBudgetExceeded) {
		t.Fatalf("second edge error = %v, want ErrGraphBudgetExceeded", err)
	}

	nodes, err := store.ListNodes(ctx, tenant)
	if err != nil || len(nodes) != 2 || nodes[0].Key != "host:a.example" || nodes[1].Key != "host:b.example" {
		t.Fatalf("ListNodes = %+v err=%v", nodes, err)
	}
	if nodes[0].Kind != "domain" || string(nodes[0].Props) != `{"a":3}` {
		t.Fatalf("listed node a = %+v props=%s", nodes[0], nodes[0].Props)
	}
	budget, err = store.GetBudget(ctx, tenant)
	if err != nil || budget.UsedNodes != 2 || budget.UsedEdges != 1 || budget.MaxEdges != 1 {
		t.Fatalf("final budget = %+v err=%v", budget, err)
	}

	// Raising the budget permits the previously rejected objects.
	if _, err := store.SetBudget(ctx, tenant, 3, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertNode(ctx, GraphNode{TenantID: tenant, Key: "host:c.example", Kind: "host"}); err != nil {
		t.Fatalf("third node after budget raise: %v", err)
	}
	if _, err := store.UpsertEdge(ctx, GraphEdge{TenantID: tenant, Key: "edge:b-a", Kind: "resolves_to", Src: "host:b.example", Dst: "host:a.example"}); err != nil {
		t.Fatalf("second edge after budget raise: %v", err)
	}
	if _, err := store.UpsertEdge(ctx, GraphEdge{TenantID: tenant, Key: "edge:a-b", Kind: "bad", Src: "host:b.example", Dst: "host:a.example"}); !errors.Is(err, ErrGraphEdgeConflict) {
		t.Fatalf("edge conflict error = %v, want ErrGraphEdgeConflict", err)
	}
	if _, err := store.UpsertEdge(ctx, GraphEdge{TenantID: tenant, Key: "edge:missing", Kind: "x", Src: "host:a.example", Dst: "host:missing"}); !errors.Is(err, ErrGraphNodeNotFound) {
		t.Fatalf("missing endpoint error = %v, want ErrGraphNodeNotFound", err)
	}
	// Tenant isolation: another tenant sees none of these nodes.
	otherTenant := "graph_other_" + testSuffix(t)
	otherNodes, err := store.ListNodes(ctx, otherTenant)
	if err != nil || len(otherNodes) != 0 {
		t.Fatalf("other tenant nodes = %+v err=%v", otherNodes, err)
	}
}

func TestGraphBudgetConcurrentWriters(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	tenant := "graph_race_" + testSuffix(t)
	if _, err := store.SetBudget(ctx, tenant, 1, 0); err != nil {
		t.Fatal(err)
	}
	const writers = 5
	var wg sync.WaitGroup
	errs := make([]error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = store.UpsertNode(ctx, GraphNode{
				TenantID: tenant, Key: fmt.Sprintf("host:race-%d.example", idx), Kind: "host",
			})
		}(i)
	}
	wg.Wait()
	ok, exceeded := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrGraphBudgetExceeded):
			exceeded++
		default:
			t.Errorf("unexpected writer error: %v", err)
		}
	}
	if ok != 1 || exceeded != writers-1 {
		t.Fatalf("concurrent writers ok=%d exceeded=%d, want 1/%d", ok, exceeded, writers-1)
	}
	nodes, err := store.ListNodes(ctx, tenant)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes after concurrent writers = %+v err=%v", nodes, err)
	}
}
