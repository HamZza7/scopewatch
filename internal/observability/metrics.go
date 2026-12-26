package observability

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds the Prometheus instruments for the Go core. Every method is
// safe to call on a nil *Metrics, which makes instrumentation optional in
// tests and small CLIs.
type Metrics struct {
	registry *prometheus.Registry

	gateDecisions         *prometheus.CounterVec
	gateDuration          *prometheus.HistogramVec
	auditFailures         prometheus.Counter
	snapshotsRecorded     *prometheus.CounterVec
	retentionRuns         *prometheus.CounterVec
	retentionDeleted      prometheus.Counter
	graphBudgetRejections *prometheus.CounterVec
	outboxPublished       prometheus.Counter
	outboxRelayErrors     prometheus.Counter
	streamEventsConsumed  *prometheus.CounterVec
	streamErrors          *prometheus.CounterVec
	scanJobsFinished      *prometheus.CounterVec
	scanDuration          *prometheus.HistogramVec
}

// NewMetrics creates a Metrics with its own isolated Prometheus registry.
func NewMetrics() *Metrics {
	m, err := NewMetricsWithRegistry(prometheus.NewRegistry())
	if err != nil {
		// The instruments are only registered once on a fresh registry, so
		// this can only fail if the definitions themselves are invalid.
		panic(err)
	}
	return m
}

// NewMetricsWithRegistry creates and registers Metrics on reg. It returns an
// error if any instrument is already registered.
func NewMetricsWithRegistry(reg *prometheus.Registry) (*Metrics, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	buckets := []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
	m := &Metrics{
		registry: reg,
		gateDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "gate",
			Name:      "decisions_total",
			Help:      "Scope Gate authorization decisions by outcome and reason code.",
		}, []string{"outcome", "reason"}),
		gateDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "asm",
			Subsystem: "gate",
			Name:      "authorize_duration_seconds",
			Help:      "Scope Gate AuthorizeConnect latency in seconds.",
			Buckets:   buckets,
		}, []string{"outcome"}),
		auditFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "gate",
			Name:      "audit_failures_total",
			Help:      "Scope Gate decisions whose durable audit write failed.",
		}),
		snapshotsRecorded: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "store",
			Name:      "snapshots_recorded_total",
			Help:      "Snapshots recorded by dedup result (new or deduplicated).",
		}, []string{"result"}),
		retentionRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "store",
			Name:      "retention_runs_total",
			Help:      "Retention runs by final status.",
		}, []string{"status"}),
		retentionDeleted: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "store",
			Name:      "retention_deleted_snapshots_total",
			Help:      "Deduplicated snapshots deleted by retention.",
		}),
		graphBudgetRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "graph",
			Name:      "budget_rejections_total",
			Help:      "Graph writes rejected for exceeding per-tenant budget.",
		}, []string{"operation"}),
		outboxPublished: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "outbox",
			Name:      "published_total",
			Help:      "Outbox events published to Redis Streams.",
		}),
		outboxRelayErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "outbox",
			Name:      "relay_errors_total",
			Help:      "Failed outbox relay operations.",
		}),
		streamEventsConsumed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "stream",
			Name:      "events_consumed_total",
			Help:      "Stream events consumed by result (processed or dead_lettered).",
		}, []string{"consumer_group", "result"}),
		streamErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "stream",
			Name:      "errors_total",
			Help:      "Stream consumer handler or transport errors.",
		}, []string{"consumer_group"}),
		scanJobsFinished: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "asm",
			Subsystem: "scan",
			Name:      "jobs_finished_total",
			Help:      "Scan jobs finished by final status (succeeded or failed).",
		}, []string{"status"}),
		scanDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "asm",
			Subsystem: "scan",
			Name:      "duration_seconds",
			Help:      "End-to-end scan job duration from claim to terminal status.",
			Buckets:   []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120},
		}, []string{"status"}),
	}
	collectors := []prometheus.Collector{
		m.gateDecisions,
		m.gateDuration,
		m.auditFailures,
		m.snapshotsRecorded,
		m.retentionRuns,
		m.retentionDeleted,
		m.graphBudgetRejections,
		m.outboxPublished,
		m.outboxRelayErrors,
		m.streamEventsConsumed,
		m.streamErrors,
		m.scanJobsFinished,
		m.scanDuration,
	}
	for _, collector := range collectors {
		if err := reg.Register(collector); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// Registry returns the Prometheus registry backing this Metrics.
func (m *Metrics) Registry() *prometheus.Registry {
	if m == nil {
		return nil
	}
	return m.registry
}

// Handler returns the Prometheus scrape handler for this Metrics registry.
func (m *Metrics) Handler() http.Handler {
	if m == nil {
		return promhttp.HandlerFor(prometheus.NewRegistry(), promhttp.HandlerOpts{})
	}
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func labelValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// ScopeDecision records one final Gate decision and its latency.
func (m *Metrics) ScopeDecision(outcome, reason string, duration time.Duration) {
	if m == nil || m.gateDecisions == nil {
		return
	}
	outcome = labelValue(outcome, "other")
	reason = labelValue(reason, "unknown")
	if duration < 0 {
		duration = 0
	}
	m.gateDecisions.WithLabelValues(outcome, reason).Inc()
	m.gateDuration.WithLabelValues(outcome).Observe(duration.Seconds())
}

// AuditFailure records a failed durable audit write (either an allow blocked
// fail-closed or a deny whose audit record could not be persisted).
func (m *Metrics) AuditFailure() {
	if m == nil || m.auditFailures == nil {
		return
	}
	m.auditFailures.Inc()
}

// SnapshotRecorded records a stored snapshot observation. Deduplicated
// observations count under result="deduplicated".
func (m *Metrics) SnapshotRecorded(deduplicated bool) {
	if m == nil || m.snapshotsRecorded == nil {
		return
	}
	result := "new"
	if deduplicated {
		result = "deduplicated"
	}
	m.snapshotsRecorded.WithLabelValues(result).Inc()
}

// RetentionRun records one retention run and the number of deleted snapshots.
func (m *Metrics) RetentionRun(status string, deleted int64) {
	if m == nil || m.retentionRuns == nil {
		return
	}
	m.retentionRuns.WithLabelValues(labelValue(status, "unknown")).Inc()
	if deleted > 0 {
		m.retentionDeleted.Add(float64(deleted))
	}
}

// GraphBudgetRejected records a graph write rejected by budget checks.
func (m *Metrics) GraphBudgetRejected(operation string) {
	if m == nil || m.graphBudgetRejections == nil {
		return
	}
	m.graphBudgetRejections.WithLabelValues(labelValue(operation, "other")).Inc()
}

// OutboxPublished records count successfully published outbox events.
func (m *Metrics) OutboxPublished(count int) {
	if m == nil || m.outboxPublished == nil || count <= 0 {
		return
	}
	m.outboxPublished.Add(float64(count))
}

// OutboxRelayError records a failed relay operation.
func (m *Metrics) OutboxRelayError() {
	if m == nil || m.outboxRelayErrors == nil {
		return
	}
	m.outboxRelayErrors.Inc()
}

// StreamEventConsumed records a processed or dead-lettered stream event.
func (m *Metrics) StreamEventConsumed(group string, deadLettered bool) {
	if m == nil || m.streamEventsConsumed == nil {
		return
	}
	result := "processed"
	if deadLettered {
		result = "dead_lettered"
	}
	m.streamEventsConsumed.WithLabelValues(labelValue(group, "unknown"), result).Inc()
}

// ScanFinished records one scan job reaching a terminal status. Job duration
// is measured from claim to completion. Callers pass status "succeeded" or
// "failed".
func (m *Metrics) ScanFinished(status string, duration time.Duration) {
	if m == nil || m.scanJobsFinished == nil || m.scanDuration == nil {
		return
	}
	status = labelValue(status, "unknown")
	if duration < 0 {
		duration = 0
	}
	m.scanJobsFinished.WithLabelValues(status).Inc()
	m.scanDuration.WithLabelValues(status).Observe(duration.Seconds())
}

// StreamEventError records a stream handler or transport error.
func (m *Metrics) StreamEventError(group string) {
	if m == nil || m.streamErrors == nil {
		return
	}
	m.streamErrors.WithLabelValues(labelValue(group, "unknown")).Inc()
}
