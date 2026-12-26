package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/hamzza7/scopewatch/internal/observability"
)

func metricSeries(t *testing.T, m *observability.Metrics, name string) map[string]float64 {
	t.Helper()
	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := map[string]float64{}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, sample := range family.Metric {
			key := ""
			for i, pair := range sample.Label {
				if i > 0 {
					key += ","
				}
				key += pair.GetName() + "=" + pair.GetValue()
			}
			var value float64
			switch family.GetType() {
			case dto.MetricType_COUNTER:
				value = sample.GetCounter().GetValue()
			case dto.MetricType_GAUGE:
				value = sample.GetGauge().GetValue()
			default:
				t.Fatalf("metric %s has unsupported type %v", name, family.GetType())
			}
			out[key] = value
		}
	}
	return out
}

func TestStoreMetricsIntegration(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	metrics := observability.NewMetrics()
	store.SetMetrics(metrics)
	tenant := "metrics_" + testSuffix(t)
	now := time.Now().UTC()

	// Snapshots: two new observations and one deduplicated observation.
	s1, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "a.example", ObservedAt: now.Add(-48 * time.Hour),
		Data: json.RawMessage(`{"port":80}`),
	})
	if err != nil || s1.Deduplicated {
		t.Fatalf("snapshot1 = %+v err=%v", s1, err)
	}
	s2, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "a.example", ObservedAt: now.Add(-47 * time.Hour),
		Data: json.RawMessage(`{"port":80}`),
	})
	if err != nil || !s2.Deduplicated {
		t.Fatalf("snapshot2 = %+v err=%v", s2, err)
	}
	s3, err := store.RecordSnapshot(ctx, SnapshotInput{
		TenantID: tenant, AssetType: "host", AssetKey: "a.example", ObservedAt: now.Add(-46 * time.Hour),
		Data: json.RawMessage(`{"port":443}`),
	})
	if err != nil || s3.Deduplicated {
		t.Fatalf("snapshot3 = %+v err=%v", s3, err)
	}

	// Retention: keep_last=0 and both snapshots older than max_age => deleted.
	run, err := store.ApplyRetention(ctx, RetentionPolicy{
		TenantID: tenant, MaxAge: time.Hour, KeepLast: 0, Now: now,
	})
	if err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if run.DeletedSnapshots != 2 || run.Status != retentionRunStatus {
		t.Fatalf("retention run = %+v, want 2 deleted", run)
	}

	// Graph budgets: one node rejection and one edge rejection.
	graphTenant := "metrics_graph_" + testSuffix(t)
	if _, err := store.SetBudget(ctx, graphTenant, 2, 1); err != nil {
		t.Fatalf("SetBudget: %v", err)
	}
	for _, key := range []string{"host:a.example", "host:b.example"} {
		if _, err := store.UpsertNode(ctx, GraphNode{TenantID: graphTenant, Key: key, Kind: "host"}); err != nil {
			t.Fatalf("UpsertNode %s: %v", key, err)
		}
	}
	if _, err := store.UpsertNode(ctx, GraphNode{TenantID: graphTenant, Key: "host:c.example", Kind: "host"}); !errors.Is(err, ErrGraphBudgetExceeded) {
		t.Fatalf("third node error = %v", err)
	}
	if _, err := store.UpsertEdge(ctx, GraphEdge{
		TenantID: graphTenant, Key: "edge:a-b", Kind: "resolves_to", Src: "host:a.example", Dst: "host:b.example",
	}); err != nil {
		t.Fatalf("UpsertEdge a->b: %v", err)
	}
	if _, err := store.UpsertEdge(ctx, GraphEdge{
		TenantID: graphTenant, Key: "edge:b-a", Kind: "resolves_to", Src: "host:b.example", Dst: "host:a.example",
	}); !errors.Is(err, ErrGraphBudgetExceeded) {
		t.Fatalf("second edge error = %v", err)
	}

	snapshots := metricSeries(t, metrics, "asm_store_snapshots_recorded_total")
	if snapshots["result=new"] != 2 || snapshots["result=deduplicated"] != 1 {
		t.Fatalf("snapshot metrics = %v", snapshots)
	}
	if got := metricSeries(t, metrics, "asm_store_retention_deleted_snapshots_total")[""]; got != 2 {
		t.Fatalf("retention deleted metric = %v, want 2", got)
	}
	if got := metricSeries(t, metrics, "asm_store_retention_runs_total")["status=completed"]; got != 1 {
		t.Fatalf("retention completed metric = %v, want 1", got)
	}
	budget := metricSeries(t, metrics, "asm_graph_budget_rejections_total")
	if budget["operation=node"] != 1 || budget["operation=edge"] != 1 {
		t.Fatalf("budget rejection metrics = %v", budget)
	}

	// A retention run that fails at the database records status="failed".
	if err := store.DB().Close(); err != nil {
		t.Fatalf("close DB: %v", err)
	}
	if _, err := store.ApplyRetention(ctx, RetentionPolicy{TenantID: tenant, MaxAge: time.Hour, KeepLast: 4}); err == nil {
		t.Fatal("expected ApplyRetention to fail on closed DB")
	}
	runs := metricSeries(t, metrics, "asm_store_retention_runs_total")
	if runs["status=completed"] != 1 || runs["status=failed"] != 1 {
		t.Fatalf("retention run metrics after failure = %v", runs)
	}
}
