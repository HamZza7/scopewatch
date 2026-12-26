package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/hamzza7/scopewatch/internal/outbox"
)

// Compile-time check that Metrics satisfies the outbox observer contract.
var _ outbox.Metrics = (*Metrics)(nil)

func decodeLogLine(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	line := strings.TrimSpace(buf.String())
	if line == "" {
		t.Fatal("expected a log line")
	}
	if strings.Contains(line, "\n") {
		t.Fatalf("expected one JSON log line, got %q", line)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(line), &decoded); err != nil {
		t.Fatalf("log line is not valid JSON: %v: %q", err, line)
	}
	return decoded
}

func TestLoggerJSONAndRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, LoggerOptions{Level: slog.LevelDebug})

	logger.Info("connected",
		"host", "example.com",
		slog.Int("port", 443),
		"db_password", "s3cr3t",
		slog.String("Authorization", "Bearer abc"),
		slog.String("x-api-key", "k-123"),
		"Set-Cookie", "sid=1",
		"authToken", "tok",
		"DSN", "postgres://u:p@h/db",
		"safe", "ok",
	)
	entry := decodeLogLine(t, &buf)
	for _, key := range []string{"db_password", "Authorization", "x-api-key", "Set-Cookie", "authToken", "DSN"} {
		if entry[key] != RedactedValue {
			t.Errorf("key %q = %v, want %q", key, entry[key], RedactedValue)
		}
	}
	if entry["host"] != "example.com" || entry["port"] != float64(443) || entry["safe"] != "ok" {
		t.Fatalf("non-sensitive fields changed: %v", entry)
	}
	if entry["msg"] != "connected" || entry["level"] != "INFO" {
		t.Fatalf("unexpected base fields: %v", entry)
	}
	raw := buf.String()
	for _, secret := range []string{"s3cr3t", "Bearer abc", "k-123", "sid=1", "tok", "u:p@h"} {
		if strings.Contains(raw, secret) {
			t.Errorf("raw log leaked secret %q: %s", secret, raw)
		}
	}
}

func TestLoggerRedactsNestedGroupsAndWithAttrs(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, LoggerOptions{}).
		With("api_key", "top-secret").
		WithGroup("request").
		With("access_token", "nested-secret")

	logger.Info("nested", slog.Group("auth", slog.String("secret", "group-secret"), slog.String("scheme", "basic")))

	entry := decodeLogLine(t, &buf)
	if entry["api_key"] != RedactedValue {
		t.Fatalf("With attr api_key = %v", entry["api_key"])
	}
	group, ok := entry["request"].(map[string]any)
	if !ok {
		t.Fatalf("missing request group: %v", entry)
	}
	if group["access_token"] != RedactedValue {
		t.Fatalf("nested With attr = %v", group["access_token"])
	}
	auth, ok := group["auth"].(map[string]any)
	if !ok {
		t.Fatalf("missing auth group: %v", group)
	}
	if auth["secret"] != RedactedValue || auth["scheme"] != "basic" {
		t.Fatalf("unexpected auth group: %v", auth)
	}
	if strings.Contains(buf.String(), "secret") && !strings.Contains(buf.String(), RedactedValue) {
		t.Fatalf("unexpected secret leak: %s", buf.String())
	}
}

func TestIsSensitiveKey(t *testing.T) {
	sensitive := []string{
		"password", "user_password", "passwd", "secret", "client_secret",
		"token", "refresh_token", "api_key", "apiKey", "x-api-key",
		"access_key", "accessKey", "private_key", "privateKey", "session_key",
		"authorization", "Authorization", "cookie", "Set-Cookie", "credential",
		"bearer", "pwd", "dsn", "DB_DSN",
	}
	for _, key := range sensitive {
		if !IsSensitiveKey(key) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", key)
		}
	}
	notSensitive := []string{"host", "port", "status", "url", "user", "monkey", "decision_id", "reason"}
	for _, key := range notSensitive {
		if IsSensitiveKey(key) {
			t.Errorf("IsSensitiveKey(%q) = true, want false", key)
		}
	}
}

func TestLoggerTraceCorrelation(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp, err := NewTracerProvider(context.Background(), TracingOptions{
		ServiceName: "asm-test",
		Exporter:    exporter,
		Sync:        true,
	})
	if err != nil {
		t.Fatalf("NewTracerProvider: %v", err)
	}
	defer func() { _ = tp.Shutdown(context.Background()) }()

	ctx, span := tp.Tracer("test").Start(context.Background(), "work")
	wantTrace := span.SpanContext().TraceID().String()
	wantSpan := span.SpanContext().SpanID().String()

	var buf bytes.Buffer
	logger := NewLogger(&buf, LoggerOptions{})
	logger.InfoContext(ctx, "with trace")
	entry := decodeLogLine(t, &buf)
	if entry["trace_id"] != wantTrace || entry["span_id"] != wantSpan {
		t.Fatalf("trace fields = %v/%v, want %s/%s", entry["trace_id"], entry["span_id"], wantTrace, wantSpan)
	}
	if gotTrace, gotSpan := TraceFields(ctx); gotTrace != wantTrace || gotSpan != wantSpan {
		t.Fatalf("TraceFields = %q/%q, want %q/%q", gotTrace, gotSpan, wantTrace, wantSpan)
	}

	// Explicit fields are preserved and not duplicated.
	buf.Reset()
	logger.InfoContext(ctx, "explicit", "trace_id", "manual-trace", "span_id", "manual-span")
	raw := strings.TrimSpace(buf.String())
	if strings.Count(raw, `"trace_id"`) != 1 || strings.Count(raw, `"span_id"`) != 1 {
		t.Fatalf("trace fields duplicated: %s", raw)
	}
	entry = decodeLogLine(t, &buf)
	if entry["trace_id"] != "manual-trace" || entry["span_id"] != "manual-span" {
		t.Fatalf("explicit trace fields overwritten: %v", entry)
	}

	// WithAttrs at top level also suppresses automatic injection.
	buf.Reset()
	logger.With("trace_id", "attr-trace").InfoContext(ctx, "attr")
	raw = strings.TrimSpace(buf.String())
	if strings.Count(raw, `"trace_id"`) != 1 {
		t.Fatalf("WithAttrs trace_id duplicated: %s", raw)
	}
	entry = decodeLogLine(t, &buf)
	if entry["trace_id"] != "attr-trace" || entry["span_id"] != wantSpan {
		t.Fatalf("unexpected trace fields: %v", entry)
	}

	// No valid span context: no trace fields and TraceFields returns empty.
	buf.Reset()
	logger.InfoContext(context.Background(), "no trace")
	entry = decodeLogLine(t, &buf)
	if _, ok := entry["trace_id"]; ok {
		t.Fatalf("unexpected trace_id without span: %v", entry)
	}
	if _, ok := entry["span_id"]; ok {
		t.Fatalf("unexpected span_id without span: %v", entry)
	}
	if tr, sp := TraceFields(context.Background()); tr != "" || sp != "" {
		t.Fatalf("TraceFields without span = %q/%q", tr, sp)
	}

	// Invalid span context behaves like no span.
	invalidCtx := trace.ContextWithSpanContext(context.Background(), trace.SpanContext{})
	buf.Reset()
	logger.InfoContext(invalidCtx, "invalid trace")
	entry = decodeLogLine(t, &buf)
	if _, ok := entry["trace_id"]; ok {
		t.Fatalf("unexpected trace_id for invalid span: %v", entry)
	}

	span.End()
	if err := tp.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	if len(exporter.GetSpans()) == 0 {
		t.Fatal("expected exported span")
	}
}

func TestLoggerLevelAndNilWriter(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, LoggerOptions{Level: slog.LevelWarn})
	logger.Info("hidden")
	if buf.Len() != 0 {
		t.Fatalf("info log emitted at warn level: %s", buf.String())
	}
	logger.Warn("shown")
	entry := decodeLogLine(t, &buf)
	if entry["msg"] != "shown" {
		t.Fatalf("unexpected entry: %v", entry)
	}
	if logger := NewLogger(nil, LoggerOptions{}); logger == nil {
		t.Fatal("NewLogger(nil) returned nil")
	}
}

func gatherMetric(t *testing.T, reg *prometheus.Registry, name string) *dto.Metric {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		if len(family.Metric) != 1 {
			t.Fatalf("metric %s has %d samples, want 1", name, len(family.Metric))
		}
		return family.Metric[0]
	}
	t.Fatalf("metric %s not found", name)
	return nil
}

func TestMetricsRecording(t *testing.T) {
	m := NewMetrics()
	if m.Registry() == nil {
		t.Fatal("Registry() is nil")
	}

	m.ScopeDecision("allow", "allowed", 10*time.Millisecond)
	m.ScopeDecision("allow", "allowed", 20*time.Millisecond)
	m.ScopeDecision("deny", "rate_limited", 5*time.Millisecond)
	m.ScopeDecision("", "", -time.Second)
	m.AuditFailure()
	m.SnapshotRecorded(false)
	m.SnapshotRecorded(false)
	m.SnapshotRecorded(true)
	m.RetentionRun("completed", 7)
	m.RetentionRun("failed", 0)
	m.GraphBudgetRejected("node")
	m.GraphBudgetRejected("edge")
	m.GraphBudgetRejected("")
	m.OutboxPublished(3)
	m.OutboxPublished(0)
	m.OutboxPublished(-1)
	m.OutboxRelayError()
	m.OutboxRelayError()
	m.StreamEventConsumed("workers", false)
	m.StreamEventConsumed("workers", true)
	m.StreamEventConsumed("", false)
	m.StreamEventError("workers")

	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	byName := make(map[string]*dto.MetricFamily, len(families))
	for _, f := range families {
		byName[f.GetName()] = f
	}
	wantNames := []string{
		"asm_gate_decisions_total",
		"asm_gate_authorize_duration_seconds",
		"asm_gate_audit_failures_total",
		"asm_store_snapshots_recorded_total",
		"asm_store_retention_runs_total",
		"asm_store_retention_deleted_snapshots_total",
		"asm_graph_budget_rejections_total",
		"asm_outbox_published_total",
		"asm_outbox_relay_errors_total",
		"asm_stream_events_consumed_total",
		"asm_stream_errors_total",
	}
	for _, name := range wantNames {
		if byName[name] == nil {
			t.Errorf("missing metric family %s", name)
		}
	}

	gateDecisions := byName["asm_gate_decisions_total"]
	if len(gateDecisions.Metric) != 3 {
		t.Fatalf("gate decisions series = %d, want 3", len(gateDecisions.Metric))
	}
	wantLabels := map[string]float64{
		"outcome=allow,reason=allowed":     2,
		"outcome=deny,reason=rate_limited": 1,
		"outcome=other,reason=unknown":     1,
	}
	for _, sample := range gateDecisions.Metric {
		labels := make([]string, 0, len(sample.Label))
		for _, pair := range sample.Label {
			labels = append(labels, pair.GetName()+"="+pair.GetValue())
		}
		key := strings.Join(labels, ",")
		want, ok := wantLabels[key]
		if !ok {
			t.Errorf("unexpected gate label set %q", key)
			continue
		}
		if got := sample.GetCounter().GetValue(); got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
		delete(wantLabels, key)
	}
	if len(wantLabels) != 0 {
		t.Errorf("missing gate series: %v", wantLabels)
	}

	gateDuration := byName["asm_gate_authorize_duration_seconds"]
	if len(gateDuration.Metric) != 3 {
		t.Fatalf("gate duration series = %d, want 3", len(gateDuration.Metric))
	}
	for _, sample := range gateDuration.Metric {
		if sample.GetHistogram().GetSampleCount() == 0 {
			t.Errorf("histogram for %v has no observations", sample.Label)
		}
	}

	checks := []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"asm_gate_audit_failures_total", nil, 1},
		{"asm_store_snapshots_recorded_total", map[string]string{"result": "new"}, 2},
		{"asm_store_snapshots_recorded_total", map[string]string{"result": "deduplicated"}, 1},
		{"asm_store_retention_runs_total", map[string]string{"status": "completed"}, 1},
		{"asm_store_retention_runs_total", map[string]string{"status": "failed"}, 1},
		{"asm_store_retention_deleted_snapshots_total", nil, 7},
		{"asm_graph_budget_rejections_total", map[string]string{"operation": "node"}, 1},
		{"asm_graph_budget_rejections_total", map[string]string{"operation": "edge"}, 1},
		{"asm_graph_budget_rejections_total", map[string]string{"operation": "other"}, 1},
		{"asm_outbox_published_total", nil, 3},
		{"asm_outbox_relay_errors_total", nil, 2},
		{"asm_stream_events_consumed_total", map[string]string{"consumer_group": "workers", "result": "processed"}, 1},
		{"asm_stream_events_consumed_total", map[string]string{"consumer_group": "workers", "result": "dead_lettered"}, 1},
		{"asm_stream_events_consumed_total", map[string]string{"consumer_group": "unknown", "result": "processed"}, 1},
		{"asm_stream_errors_total", map[string]string{"consumer_group": "workers"}, 1},
	}
	for _, check := range checks {
		family := byName[check.name]
		if family == nil {
			t.Errorf("missing family %s", check.name)
			continue
		}
		found := false
		for _, sample := range family.Metric {
			if labelSetMatches(sample.Label, check.labels) {
				found = true
				if got := sample.GetCounter().GetValue(); got != check.want {
					t.Errorf("%s%v = %v, want %v", check.name, check.labels, got, check.want)
				}
			}
		}
		if !found {
			t.Errorf("%s has no series for %v", check.name, check.labels)
		}
	}
}

func labelSetMatches(pairs []*dto.LabelPair, want map[string]string) bool {
	if len(pairs) != len(want) {
		return false
	}
	for _, pair := range pairs {
		if want[pair.GetName()] != pair.GetValue() {
			return false
		}
	}
	return true
}

func TestMetricsHandlerAndRegistryIsolation(t *testing.T) {
	m := NewMetrics()
	m.ScopeDecision("allow", "allowed", time.Millisecond)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	m.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics handler status = %d, body = %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`asm_gate_decisions_total{outcome="allow",reason="allowed"} 1`,
		"asm_gate_authorize_duration_seconds_bucket",
		"asm_gate_audit_failures_total 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics body missing %q:\n%s", want, body)
		}
	}

	// Each NewMetrics has its own registry; duplicate registration on one
	// registry fails instead of panicking.
	reg := prometheus.NewRegistry()
	if _, err := NewMetricsWithRegistry(reg); err != nil {
		t.Fatalf("first NewMetricsWithRegistry: %v", err)
	}
	if _, err := NewMetricsWithRegistry(reg); err == nil {
		t.Fatal("expected duplicate registration error")
	}
	fallback, err := NewMetricsWithRegistry(nil)
	if err != nil || fallback == nil {
		t.Fatalf("NewMetricsWithRegistry(nil) = %v, %v", fallback, err)
	}
	other := NewMetrics()
	if m.Registry() == other.Registry() {
		t.Fatal("NewMetrics instances share a registry")
	}
}

func TestMetricsNilSafe(t *testing.T) {
	var m *Metrics
	m.ScopeDecision("allow", "allowed", time.Second)
	m.AuditFailure()
	m.SnapshotRecorded(false)
	m.RetentionRun("completed", 5)
	m.GraphBudgetRejected("node")
	m.OutboxPublished(2)
	m.OutboxRelayError()
	m.StreamEventConsumed("g", true)
	m.StreamEventError("g")
	if m.Registry() != nil {
		t.Fatal("nil Metrics Registry() should be nil")
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil handler status = %d", rec.Code)
	}
	// Should not register metrics on the default global registry.
	if strings.Contains(rec.Body.String(), "asm_gate_decisions_total") {
		t.Fatalf("nil handler unexpectedly exposes gate metrics: %s", rec.Body.String())
	}
}

func TestTracerProviderDefaultsAndSpanExport(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp, err := NewTracerProvider(context.Background(), TracingOptions{
		ServiceName:    "asm-test",
		ServiceVersion: "1.2.3",
		Exporter:       exporter,
		Sync:           true,
	})
	if err != nil {
		t.Fatalf("NewTracerProvider: %v", err)
	}
	_, span := tp.Tracer("test").Start(context.Background(), "unit-span")
	span.End()
	if err := tp.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("exported spans = %d, want 1", len(spans))
	}
	if spans[0].Name != "unit-span" {
		t.Fatalf("span name = %q", spans[0].Name)
	}
	attrs := map[string]string{}
	for _, attr := range spans[0].Resource.Attributes() {
		attrs[string(attr.Key)] = attr.Value.Emit()
	}
	if attrs["service.name"] != "asm-test" {
		t.Errorf("service.name = %q, want asm-test (attrs=%v)", attrs["service.name"], attrs)
	}
	if attrs["service.version"] != "1.2.3" {
		t.Errorf("service.version = %q, want 1.2.3", attrs["service.version"])
	}
	if err := tp.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestAlertRulesReferenceExportedMetrics(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "prometheus", "alerts.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read alert rules: %v", err)
	}
	content := string(raw)
	if !strings.Contains(content, "groups:") || !strings.Contains(content, "alert:") {
		t.Fatalf("alert rules file missing groups/alert keys")
	}
	exported := map[string]bool{
		"asm_gate_decisions_total":                    true,
		"asm_gate_authorize_duration_seconds":         true,
		"asm_gate_audit_failures_total":               true,
		"asm_store_snapshots_recorded_total":          true,
		"asm_store_retention_runs_total":              true,
		"asm_store_retention_deleted_snapshots_total": true,
		"asm_graph_budget_rejections_total":           true,
		"asm_outbox_published_total":                  true,
		"asm_outbox_relay_errors_total":               true,
		"asm_stream_events_consumed_total":            true,
		"asm_stream_errors_total":                     true,
		"asm_scan_jobs_finished_total":                true,
		"asm_scan_duration_seconds":                   true,
	}
	token := regexp.MustCompile(`asm_[a-z0-9_]+`)
	seen := map[string]bool{}
	for _, match := range token.FindAllString(content, -1) {
		name := strings.TrimSuffix(match, "_bucket")
		name = strings.TrimSuffix(name, "_sum")
		name = strings.TrimSuffix(name, "_count")
		seen[name] = true
		if !exported[name] {
			t.Errorf("alerts.yml references unexported metric %q (token %q)", name, match)
		}
	}
	for name := range exported {
		if !seen[name] {
			t.Errorf("alerts.yml does not reference metric %q", name)
		}
	}
}

func TestTracerProviderStdoutAndBatchDefaults(t *testing.T) {
	var buf bytes.Buffer
	tp, err := NewTracerProvider(context.Background(), TracingOptions{Writer: &buf})
	if err != nil {
		t.Fatalf("NewTracerProvider: %v", err)
	}
	_, span := tp.Tracer("test").Start(context.Background(), "stdout-span")
	span.End()
	if err := tp.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	output := buf.String()
	if !strings.Contains(output, `"Name"`) || !strings.Contains(output, `"stdout-span"`) {
		t.Fatalf("stdout span output missing span: %s", output)
	}
	if !strings.Contains(output, `"service.name"`) || !strings.Contains(output, `"scopewatch"`) {
		t.Fatalf("stdout span output missing default service.name: %s", output)
	}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if line == "" {
			continue
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("stdout span is not JSON: %v: %q", err, line)
		}
	}
	exporter, err := NewStdoutExporter(nil)
	if err != nil || exporter == nil {
		t.Fatalf("NewStdoutExporter(nil) = %v, %v", exporter, err)
	}
}
