package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestNewTracerProviderLocalAndMemoryExporter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	provider, err := NewTracerProvider(ctx, TracingConfig{ServiceName: "gateway-test", Environment: "test"})
	if err != nil {
		t.Fatalf("NewTracerProvider(local) error = %v", err)
	}
	ctx, span := NewTracer(provider, "test").Start(ctx, "local-span")
	spanContext := span.SpanContext()
	if !spanContext.IsValid() || spanContext.TraceID().String() == "" || spanContext.SpanID().String() == "" {
		t.Fatalf("local span context invalid: %+v", spanContext)
	}
	span.End()
	if err := provider.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}

	exporter := tracetest.NewInMemoryExporter()
	provider, err = NewTracerProvider(ctx, TracingConfig{ServiceName: "gateway-test"}, WithSpanExporter(exporter))
	if err != nil {
		t.Fatalf("NewTracerProvider(in-memory) error = %v", err)
	}
	tracer := NewTracer(provider, "test")
	parentCtx, parent := tracer.Start(ctx, "parent")
	_, child := tracer.Start(parentCtx, "child")
	child.End()
	parent.End()
	if err := provider.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	spans := exporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("exported spans = %d, want 2", len(spans))
	}
	var parentID trace.SpanID
	for _, recorded := range spans {
		if recorded.Name == "parent" {
			parentID = recorded.SpanContext.SpanID()
		}
	}
	if !parentID.IsValid() {
		t.Fatal("parent span not exported")
	}
	foundChild := false
	for _, recorded := range spans {
		if recorded.Name == "child" {
			foundChild = true
			if recorded.Parent.SpanID() != parentID {
				t.Errorf("child parent span ID = %s, want %s", recorded.Parent.SpanID(), parentID)
			}
		}
	}
	if !foundChild {
		t.Fatal("child span not exported")
	}
	if err := provider.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown(in-memory) error = %v", err)
	}
}

func TestSetupTracingAndW3CPropagation(t *testing.T) {
	previousProvider := otel.GetTracerProvider()
	previousPropagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(previousProvider)
		otel.SetTextMapPropagator(previousPropagator)
	})

	provider, err := SetupTracing(context.Background(), TracingConfig{ServiceName: "gateway-test", Environment: "test"})
	if err != nil {
		t.Fatalf("SetupTracing() error = %v", err)
	}
	defer func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown() error = %v", err)
		}
	}()

	headers := http.Header{}
	headers.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	ctx := ExtractTraceContext(context.Background(), headers)
	extracted := trace.SpanContextFromContext(ctx)
	if extracted.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("extracted trace ID = %s", extracted.TraceID())
	}
	if extracted.SpanID().String() != "00f067aa0ba902b7" || !extracted.IsRemote() {
		t.Fatalf("extracted span context = %+v", extracted)
	}

	_, span := otel.Tracer("test").Start(ctx, "server-span")
	outgoing := http.Header{}
	InjectTraceContext(spanContextWithSpan(ctx, span), outgoing)
	span.End()
	traceparent := outgoing.Get("traceparent")
	if !strings.Contains(traceparent, "4bf92f3577b34da6a3ce929d0e0e4736") {
		t.Fatalf("outgoing traceparent = %q, want propagated trace ID", traceparent)
	}
	if !strings.Contains(traceparent, span.SpanContext().SpanID().String()) {
		t.Fatalf("outgoing traceparent = %q, want current span ID %s", traceparent, span.SpanContext().SpanID())
	}
}

func spanContextWithSpan(ctx context.Context, span trace.Span) context.Context {
	return trace.ContextWithSpan(ctx, span)
}

func TestOTLPHTTPExporterPathAndEndpointValidation(t *testing.T) {
	t.Parallel()
	var receivedPath, receivedMethod, receivedContentType string
	var receivedBody []byte
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedMethod = r.Method
		receivedContentType = r.Header.Get("Content-Type")
		receivedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	ctx := context.Background()
	provider, err := NewTracerProvider(ctx, TracingConfig{Endpoint: collector.URL, ServiceName: "gateway-otlp"})
	if err != nil {
		t.Fatalf("NewTracerProvider(OTLP) error = %v", err)
	}
	_, span := NewTracer(provider, "test").Start(ctx, "exported-span")
	span.End()
	if err := provider.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	if receivedMethod != http.MethodPost || receivedPath != "/v1/traces" {
		t.Errorf("collector received %s %s, want POST /v1/traces", receivedMethod, receivedPath)
	}
	if len(receivedBody) == 0 || receivedContentType == "" {
		t.Errorf("collector body/content-type empty: len=%d content-type=%q", len(receivedBody), receivedContentType)
	}
	if err := provider.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}

	for _, endpoint := range []string{"ftp://collector:4318", "http://", "http://collector:4318/#frag"} {
		if _, err := NewTracerProvider(ctx, TracingConfig{Endpoint: endpoint}); err == nil {
			t.Errorf("NewTracerProvider(endpoint=%q) error = nil, want error", endpoint)
		}
	}
	customPath, err := otlpTracesEndpoint("https://collector.example/otlp")
	if err != nil || customPath != "https://collector.example/otlp/v1/traces" {
		t.Errorf("otlpTracesEndpoint(custom) = %q, %v", customPath, err)
	}
	alreadyPath, err := otlpTracesEndpoint("https://collector.example/custom/v1/traces")
	if err != nil || alreadyPath != "https://collector.example/custom/v1/traces" {
		t.Errorf("otlpTracesEndpoint(existing path) = %q, %v", alreadyPath, err)
	}
}

func TestNewTracerNilProvider(t *testing.T) {
	t.Parallel()
	tracer := NewTracer(nil, "test")
	_, span := tracer.Start(context.Background(), "noop")
	if span.SpanContext().IsValid() {
		t.Fatal("noop provider returned valid span context")
	}
	span.End()
}
