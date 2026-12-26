package observability

import (
	"context"
	"io"
	"os"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// TracingOptions configures NewTracerProvider. The zero value uses an stdout
// exporter, a 5s batch span processor and the service name "scopewatch".
type TracingOptions struct {
	ServiceName    string
	ServiceVersion string
	// Exporter, when non-nil, overrides the default stdouttrace exporter.
	Exporter sdktrace.SpanExporter
	// Writer receives stdouttrace output when Exporter is nil (default os.Stdout).
	Writer io.Writer
	// Sampler defaults to ParentBased(AlwaysSample()).
	Sampler sdktrace.Sampler
	// Sync uses a synchronous span processor instead of a batch processor.
	// It is useful for tests and short-lived CLIs where Shutdown may not be
	// called promptly.
	Sync bool
}

// NewStdoutExporter returns an OTel span exporter that writes newline JSON
// spans to w (default os.Stdout).
func NewStdoutExporter(w io.Writer) (sdktrace.SpanExporter, error) {
	if w == nil {
		w = os.Stdout
	}
	return stdouttrace.New(stdouttrace.WithWriter(w))
}

// NewTracerProvider builds an OTel SDK TracerProvider. Callers own the
// returned provider and must call Shutdown to flush spans.
func NewTracerProvider(_ context.Context, opts TracingOptions) (*sdktrace.TracerProvider, error) {
	exporter := opts.Exporter
	if exporter == nil {
		var err error
		exporter, err = NewStdoutExporter(opts.Writer)
		if err != nil {
			return nil, err
		}
	}
	name := opts.ServiceName
	if name == "" {
		name = "scopewatch"
	}
	attrs := []attribute.KeyValue{attribute.String("service.name", name)}
	if opts.ServiceVersion != "" {
		attrs = append(attrs, attribute.String("service.version", opts.ServiceVersion))
	}
	res := resource.NewSchemaless(attrs...)
	sampler := opts.Sampler
	if sampler == nil {
		sampler = sdktrace.ParentBased(sdktrace.AlwaysSample())
	}
	tpOpts := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	}
	if opts.Sync {
		tpOpts = append(tpOpts, sdktrace.WithSyncer(exporter))
	} else {
		tpOpts = append(tpOpts, sdktrace.WithBatcher(exporter))
	}
	return sdktrace.NewTracerProvider(tpOpts...), nil
}
