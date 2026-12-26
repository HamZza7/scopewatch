package scopegate

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/hamzza7/scopewatch/internal/observability"
)

func gatherSeries(t *testing.T, m *observability.Metrics, name string) map[string]float64 {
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
			out[key] = sample.GetCounter().GetValue()
		}
	}
	if len(out) == 0 {
		t.Fatalf("metric %s not found or has no series", name)
	}
	return out
}

func TestGateMetricsAndTracing(t *testing.T) {
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := base
	exporter := tracetest.NewInMemoryExporter()
	tp, err := observability.NewTracerProvider(context.Background(), observability.TracingOptions{
		ServiceName: "asm-gate-test",
		Exporter:    exporter,
		Sync:        true,
	})
	if err != nil {
		t.Fatalf("NewTracerProvider: %v", err)
	}
	defer func() { _ = tp.Shutdown(context.Background()) }()

	metrics := observability.NewMetrics()
	sink := &failingSink{}
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	var seq int
	nextID := func() (string, error) {
		seq++
		return "dec_obs_" + string(rune('0'+seq)), nil
	}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, audit: sink, newID: nextID})
	g.metrics = metrics
	g.tracer = tp.Tracer("scopegate-test")
	ctx := context.Background()

	// 1. allow
	if _, err := g.AuthorizeConnect(ctx, ConnectRequest{Host: "Example.COM.", Port: 443, Scheme: "https", SessionID: "sess-1"}); err != nil {
		t.Fatalf("allow: %v", err)
	}
	// 2. rate-limited deny
	if _, err := g.AuthorizeConnect(ctx, ConnectRequest{Host: "example.com", Port: 443, Scheme: "https", SessionID: "sess-1"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate-limit deny error = %v", err)
	}
	// 3. allow blocked by audit failure
	sink.err = errors.New("disk full")
	clock = base.Add(2 * time.Second)
	if _, err := g.AuthorizeConnect(ctx, ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("audit failure on allow error = %v", err)
	}
	// 4. deny whose audit record also fails
	clock = base.Add(3 * time.Second)
	if _, err := g.AuthorizeConnect(ctx, ConnectRequest{Host: "169.254.169.254", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) || !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("audit failure on deny error = %v", err)
	}
	// 5. decision id generation failure
	g.newID = func() (string, error) { return "", errors.New("no entropy") }
	if _, err := g.AuthorizeConnect(ctx, ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); err == nil {
		t.Fatal("expected decision id failure")
	}

	decisions := gatherSeries(t, metrics, "asm_gate_decisions_total")
	wantDecisions := map[string]float64{
		"outcome=allow,reason=allowed":            1,
		"outcome=deny,reason=rate_limited":        1,
		"outcome=deny,reason=ip_denied":           1,
		"outcome=audit_error,reason=audit_failed": 1,
		"outcome=error,reason=decision_id_failed": 1,
	}
	if len(decisions) != len(wantDecisions) {
		t.Fatalf("gate decisions = %v, want %v", decisions, wantDecisions)
	}
	for key, want := range wantDecisions {
		if got := decisions[key]; got != want {
			t.Errorf("decisions[%s] = %v, want %v", key, got, want)
		}
	}
	auditFailures := gatherSeries(t, metrics, "asm_gate_audit_failures_total")
	if got := auditFailures[""]; got != 2 {
		t.Fatalf("audit failures = %v, want 2", got)
	}

	spans := exporter.GetSpans()
	if len(spans) != 5 {
		t.Fatalf("exported spans = %d, want 5", len(spans))
	}
	type spanInfo struct {
		name   string
		attrs  map[string]string
		status string
	}
	byDecision := map[string]spanInfo{}
	for _, span := range spans {
		if span.Name != "scopegate.authorize_connect" {
			t.Errorf("span name = %q", span.Name)
		}
		info := spanInfo{name: span.Name, attrs: map[string]string{}, status: span.Status.Code.String()}
		for _, attr := range span.Attributes {
			info.attrs[string(attr.Key)] = attr.Value.Emit()
		}
		if id := info.attrs["asm.decision_id"]; id != "" {
			byDecision[id] = info
		} else if info.attrs["asm.reason_code"] != "decision_id_failed" {
			t.Errorf("span without decision_id has unexpected attrs: %v", info.attrs)
		}
	}

	allow := byDecision["dec_obs_1"]
	if allow.attrs["asm.outcome"] != "allow" || allow.attrs["asm.reason_code"] != "allowed" {
		t.Errorf("allow span attrs = %v", allow.attrs)
	}
	if allow.attrs["asm.canonical_hostname"] != "example.com" {
		t.Errorf("allow span canonical hostname = %q", allow.attrs["asm.canonical_hostname"])
	}
	if allow.attrs["asm.manifest_id"] != "mf_test_001" || allow.attrs["asm.session_id"] != "sess-1" {
		t.Errorf("allow span correlation attrs = %v", allow.attrs)
	}
	if allow.attrs["asm.allowed"] != "true" {
		t.Errorf("allow span asm.allowed = %q", allow.attrs["asm.allowed"])
	}

	rateDeny := byDecision["dec_obs_2"]
	if rateDeny.attrs["asm.outcome"] != "deny" || rateDeny.attrs["asm.reason_code"] != "rate_limited" || rateDeny.attrs["asm.allowed"] != "false" {
		t.Errorf("rate deny span attrs = %v", rateDeny.attrs)
	}
	auditErr := byDecision["dec_obs_3"]
	if auditErr.attrs["asm.outcome"] != "audit_error" || auditErr.attrs["asm.reason_code"] != "audit_failed" || auditErr.status != "Error" {
		t.Errorf("audit error span = %+v", auditErr)
	}
	ipDeny := byDecision["dec_obs_4"]
	if ipDeny.attrs["asm.outcome"] != "deny" || ipDeny.attrs["asm.reason_code"] != "ip_denied" || ipDeny.status != "Error" {
		t.Errorf("audit-failed deny span = %+v", ipDeny)
	}
	if ipDeny.attrs["asm.allowed"] == "true" {
		t.Errorf("deny span marked allowed: %v", ipDeny.attrs)
	}
}
