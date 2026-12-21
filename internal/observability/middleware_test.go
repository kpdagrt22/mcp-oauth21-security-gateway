package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestHTTPMiddlewareTraceMetricsAndLogCorrelation(t *testing.T) {
	t.Parallel()
	exporter := tracetest.NewInMemoryExporter()
	provider, err := NewTracerProvider(context.Background(), TracingConfig{ServiceName: "middleware-test"}, WithSpanExporter(exporter))
	if err != nil {
		t.Fatalf("NewTracerProvider() error = %v", err)
	}
	var logBuffer bytes.Buffer
	logger := slog.New(NewContextHandler(slog.NewJSONHandler(&logBuffer, nil)))
	metrics := NewMetrics()
	telemetry := NewTelemetry(metrics, NewTracer(provider, "middleware-test"), logger)

	var handlerSpan trace.SpanContext
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerSpan = trace.SpanContextFromContext(r.Context())
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"created"}`))
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp?token=secret-query-value", strings.NewReader(`{"secret":"body"}`))
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.Header.Set("Authorization", "Bearer super-secret-token")
	rec := httptest.NewRecorder()
	telemetry.HTTPMiddleware(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	if handlerSpan.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Errorf("handler trace ID = %s, want incoming trace ID", handlerSpan.TraceID())
	}
	if handlerSpan.SpanID().String() == "00f067aa0ba902b7" {
		t.Error("handler reused remote parent span ID instead of creating child span")
	}
	if err := provider.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	spans := exporter.GetSpans()
	if len(spans) == 0 {
		t.Fatal("no HTTP span exported")
	}
	exported := spans[len(spans)-1]
	if exported.Name != "HTTP POST mcp" || exported.Parent.SpanID().String() != "00f067aa0ba902b7" {
		t.Errorf("exported span = name:%q parent:%s", exported.Name, exported.Parent.SpanID())
	}

	metricsBody := gatherMetrics(t, metrics)
	if !strings.Contains(metricsBody, `gateway_http_requests_total{method="POST",route="mcp",status_class="2xx"} 1`) {
		t.Errorf("metrics missing request series:\n%s", metricsBody)
	}
	if !strings.Contains(metricsBody, `gateway_http_request_duration_seconds_count{method="POST",route="mcp"} 1`) {
		t.Errorf("metrics missing duration series:\n%s", metricsBody)
	}
	if strings.Contains(metricsBody, "secret-query-value") {
		t.Error("metrics leaked query value")
	}

	line := strings.TrimSpace(logBuffer.String())
	var accessLog map[string]any
	if err := json.Unmarshal([]byte(line), &accessLog); err != nil {
		t.Fatalf("decode access log: %v; raw=%q", err, line)
	}
	if accessLog["trace_id"] != handlerSpan.TraceID().String() || accessLog["span_id"] != handlerSpan.SpanID().String() {
		t.Errorf("access log trace fields = %v/%v, want %s/%s", accessLog["trace_id"], accessLog["span_id"], handlerSpan.TraceID(), handlerSpan.SpanID())
	}
	if accessLog["route"] != "mcp" || accessLog["method"] != "POST" || accessLog["status"] != float64(http.StatusCreated) {
		t.Errorf("access log fields = %v", accessLog)
	}
	for _, sensitive := range []string{"secret-query-value", "super-secret-token", `{"secret":"body"}`} {
		if strings.Contains(line, sensitive) {
			t.Errorf("access log leaked sensitive value %q: %s", sensitive, line)
		}
	}
}

func TestHTTPMiddlewareErrorStatusAndDefaultWrite(t *testing.T) {
	t.Parallel()
	metrics := NewMetrics()
	telemetry := NewTelemetry(metrics, nil, nil)
	rec := httptest.NewRecorder()
	telemetry.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("default Write status = %d, want 200", rec.Code)
	}
	body := gatherMetrics(t, metrics)
	if !strings.Contains(body, `gateway_http_requests_total{method="GET",route="healthz",status_class="2xx"} 1`) {
		t.Errorf("metrics missing default-write GET healthz:\n%s", body)
	}

	rec = httptest.NewRecorder()
	telemetry.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "failed", http.StatusInternalServerError)
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/unknown/path", nil))
	body = gatherMetrics(t, metrics)
	if !strings.Contains(body, `gateway_http_requests_total{method="GET",route="unmatched",status_class="5xx"} 1`) {
		t.Errorf("metrics missing 500 unmatched series:\n%s", body)
	}

	var nilTelemetry *Telemetry
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rec = httptest.NewRecorder()
	nilTelemetry.HTTPMiddleware(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNoContent {
		t.Errorf("nil telemetry middleware status = %d, want 204", rec.Code)
	}
}

func TestStatusRecorderAndRouteLabels(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	recorder := &statusRecorder{ResponseWriter: rec}
	recorder.WriteHeader(http.StatusTeapot)
	recorder.WriteHeader(http.StatusOK)
	if recorder.status != http.StatusTeapot {
		t.Errorf("first WriteHeader not preserved: %d", recorder.status)
	}
	if recorder.Unwrap() != rec {
		t.Error("Unwrap() did not return underlying ResponseWriter")
	}
	if routeLabel("/metrics") != "unmatched" {
		t.Errorf("public route label for /metrics = %q, want unmatched", routeLabel("/metrics"))
	}
	if routeLabel("/oauth/authorize") != "oauth_authorize" {
		t.Errorf("route label authorize = %q", routeLabel("/oauth/authorize"))
	}
}
