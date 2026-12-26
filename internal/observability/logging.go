// Package observability provides structured JSON logging with redaction and
// trace correlation, Prometheus metrics, and OpenTelemetry tracing setup.
package observability

import (
	"context"
	"io"
	"log/slog"
	"strings"

	"go.opentelemetry.io/otel/trace"
)

// RedactedValue replaces values of sensitive log attributes.
const RedactedValue = "[REDACTED]"

var sensitiveFragments = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"api_key",
	"apikey",
	"api-key",
	"access_key",
	"accesskey",
	"access-key",
	"private_key",
	"privatekey",
	"private-key",
	"session_key",
	"authorization",
	"cookie",
	"credential",
	"bearer",
	"pwd",
	"dsn",
}

// IsSensitiveKey reports whether key names a credential, secret or token.
// Matching is case-insensitive and matches common separators and suffixes
// (for example "db_password", "x-api-key", "Set-Cookie", "authToken").
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, fragment := range sensitiveFragments {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}

// LoggerOptions configures NewLogger. The zero value logs at Info level as
// compact newline-delimited JSON without source locations.
type LoggerOptions struct {
	Level     slog.Level
	AddSource bool
}

// NewLogger returns a slog.Logger that writes one JSON object per line to w.
// Every attribute is passed through sensitive-key redaction, and records
// logged with a context carrying a valid OpenTelemetry span include top-level
// trace_id and span_id fields.
func NewLogger(w io.Writer, opts LoggerOptions) *slog.Logger {
	if w == nil {
		w = io.Discard
	}
	inner := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:     opts.Level,
		AddSource: opts.AddSource,
	})
	return slog.New(&redactingHandler{next: inner})
}

type redactingHandler struct {
	next       slog.Handler
	nested     bool
	hasTraceID bool
	hasSpanID  bool
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	child := &redactingHandler{
		nested:     h.nested,
		hasTraceID: h.hasTraceID,
		hasSpanID:  h.hasSpanID,
	}
	for i, attr := range attrs {
		redacted[i] = redactAttr(attr)
		if !h.nested {
			switch attr.Key {
			case "trace_id":
				child.hasTraceID = true
			case "span_id":
				child.hasSpanID = true
			}
		}
	}
	child.next = h.next.WithAttrs(redacted)
	return child
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{
		next:       h.next.WithGroup(name),
		nested:     true,
		hasTraceID: h.hasTraceID,
		hasSpanID:  h.hasSpanID,
	}
}

func (h *redactingHandler) Handle(ctx context.Context, record slog.Record) error {
	cloned := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	hasTraceID := h.hasTraceID
	hasSpanID := h.hasSpanID
	record.Attrs(func(attr slog.Attr) bool {
		if !h.nested {
			switch attr.Key {
			case "trace_id":
				hasTraceID = true
			case "span_id":
				hasSpanID = true
			}
		}
		cloned.AddAttrs(redactAttr(attr))
		return true
	})
	if spanContext := trace.SpanContextFromContext(ctx); spanContext.IsValid() {
		if !hasTraceID {
			cloned.AddAttrs(slog.String("trace_id", spanContext.TraceID().String()))
		}
		if !hasSpanID {
			cloned.AddAttrs(slog.String("span_id", spanContext.SpanID().String()))
		}
	}
	return h.next.Handle(ctx, cloned)
}

func redactAttr(attr slog.Attr) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if IsSensitiveKey(attr.Key) {
		return slog.String(attr.Key, RedactedValue)
	}
	if attr.Value.Kind() == slog.KindGroup {
		children := attr.Value.Group()
		redacted := make([]slog.Attr, len(children))
		for i, child := range children {
			redacted[i] = redactAttr(child)
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(redacted...)}
	}
	return attr
}

// TraceFields returns the OpenTelemetry trace_id and span_id for ctx, or
// empty strings when ctx carries no valid span. It is useful for adding
// correlation fields to non-slog loggers or audit records.
func TraceFields(ctx context.Context) (traceID, spanID string) {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return "", ""
	}
	return sc.TraceID().String(), sc.SpanID().String()
}
