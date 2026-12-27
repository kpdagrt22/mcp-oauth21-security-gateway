// Package observability provides OpenTelemetry tracing, structured log
// correlation, and bounded-low-cardinality Prometheus metrics for the gateway.
package observability

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// Telemetry bundles metrics, tracing, and logging helpers. All methods are
// nil-safe so callers and tests can omit instrumentation.
type Telemetry struct {
	Metrics *Metrics
	Tracer  trace.Tracer
	Logger  *slog.Logger

	server string // see ForServer
}

// NewTelemetry constructs a Telemetry bundle.
func NewTelemetry(metrics *Metrics, tracer trace.Tracer, logger *slog.Logger) *Telemetry {
	return &Telemetry{Metrics: metrics, Tracer: tracer, Logger: logger}
}

// ForServer returns the instrumentation for one MCP server. The name must come from the
// settings, because it is a label of metrics.
func (t *Telemetry) ForServer(name string) *Telemetry {
	if t == nil {
		return nil
	}
	forServer := *t
	forServer.server = name
	t.Metrics.startServer(name)
	return &forServer
}

// Start begins a span when tracing is configured; otherwise it returns the
// existing span from ctx (a no-op span when none is active).
func (t *Telemetry) Start(ctx context.Context, name string, kind trace.SpanKind, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	if t == nil || t.Tracer == nil {
		return ctx, trace.SpanFromContext(ctx)
	}
	options := []trace.SpanStartOption{trace.WithSpanKind(kind)}
	if len(attrs) > 0 {
		options = append(options, trace.WithAttributes(attrs...))
	}
	return t.Tracer.Start(ctx, name, options...)
}

// ObserveHTTP records the request count and duration with bounded labels.
func (t *Telemetry) ObserveHTTP(method, route string, status int, duration time.Duration) {
	if t == nil {
		return
	}
	t.Metrics.ObserveHTTP(method, route, status, duration)
}

// OAuthEvent increments the bounded OAuth event counter.
func (t *Telemetry) OAuthEvent(event string) {
	if t == nil {
		return
	}
	t.Metrics.OAuthEvent(event)
}

// OAuthRejected increments the bounded OAuth rejection counter.
func (t *Telemetry) OAuthRejected(reason string) {
	if t == nil {
		return
	}
	t.Metrics.OAuthRejected(reason)
}

// MCPDecision increments the bounded MCP decision counter.
func (t *Telemetry) MCPDecision(decision string) {
	if t == nil {
		return
	}
	t.Metrics.MCPDecision(t.server, decision)
}

// AuditOperation increments the bounded audit operation counter.
func (t *Telemetry) AuditOperation(operation, outcome string) {
	if t == nil {
		return
	}
	t.Metrics.AuditOperation(operation, outcome)
}

// ToolsNotApproved sets the bounded gauge of tools that differ from their approval.
func (t *Telemetry) ToolsNotApproved(change string, count int) {
	if t == nil {
		return
	}
	t.Metrics.ToolsNotApproved(t.server, change, count)
}

// TrialMode sets the gauge that shows whether forbidden calls go through.
func (t *Telemetry) TrialMode(on bool) {
	if t == nil {
		return
	}
	t.Metrics.TrialMode(t.server, on)
}

// ExtractTraceContext extracts W3C trace context from HTTP headers.
func ExtractTraceContext(ctx context.Context, headers http.Header) context.Context {
	return w3cPropagator.Extract(ctx, propagationHeaderCarrier(headers))
}

// InjectTraceContext injects W3C trace context into outgoing HTTP headers.
func InjectTraceContext(ctx context.Context, headers http.Header) {
	w3cPropagator.Inject(ctx, propagationHeaderCarrier(headers))
}

// propagationHeaderCarrier adapts http.Header to the OTel TextMapCarrier
// interface without importing propagation in every caller.
type propagationHeaderCarrier http.Header

func (c propagationHeaderCarrier) Get(key string) string {
	return http.Header(c).Get(key)
}

func (c propagationHeaderCarrier) Set(key, value string) {
	http.Header(c).Set(key, value)
}

func (c propagationHeaderCarrier) Keys() []string {
	keys := make([]string, 0, len(c))
	for key := range c {
		keys = append(keys, key)
	}
	return keys
}
