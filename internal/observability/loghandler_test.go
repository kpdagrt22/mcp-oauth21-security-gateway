package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestContextHandlerAddsTraceAndSpanIDs(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	base := slog.NewJSONHandler(&buffer, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(NewContextHandler(base))

	provider, err := NewTracerProvider(context.Background(), TracingConfig{ServiceName: "log-test"})
	if err != nil {
		t.Fatalf("NewTracerProvider() error = %v", err)
	}
	defer func() { _ = provider.Shutdown(context.Background()) }()
	tracer := NewTracer(provider, "log-test")

	ctx, span := tracer.Start(context.Background(), "log-span")
	spanCtx := span.SpanContext()
	logger.InfoContext(ctx, "inside span", "component", "test")
	span.End()
	logger.Info("outside span")

	lines := strings.Split(strings.TrimSpace(buffer.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines = %d, want 2: %q", len(lines), buffer.String())
	}
	var inside map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &inside); err != nil {
		t.Fatalf("decode inside log: %v", err)
	}
	if inside["trace_id"] != spanCtx.TraceID().String() || inside["span_id"] != spanCtx.SpanID().String() {
		t.Errorf("inside log trace fields = %v/%v, want %s/%s", inside["trace_id"], inside["span_id"], spanCtx.TraceID(), spanCtx.SpanID())
	}
	if inside["msg"] != "inside span" || inside["component"] != "test" {
		t.Errorf("inside log = %v", inside)
	}

	var outside map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &outside); err != nil {
		t.Fatalf("decode outside log: %v", err)
	}
	if _, exists := outside["trace_id"]; exists {
		t.Errorf("outside span log unexpectedly contains trace_id: %v", outside)
	}
}

func TestContextHandlerWithAttrsAndGroups(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	logger := slog.New(NewContextHandler(slog.NewJSONHandler(&buffer, nil))).With("service", "gateway").WithGroup("request")
	provider, err := NewTracerProvider(context.Background(), TracingConfig{})
	if err != nil {
		t.Fatalf("NewTracerProvider() error = %v", err)
	}
	ctx, span := NewTracer(provider, "test").Start(context.Background(), "span")
	logger.InfoContext(ctx, "grouped", "status", 200)
	span.End()

	var payload map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buffer.Bytes()), &payload); err != nil {
		t.Fatalf("decode log: %v", err)
	}
	if payload["service"] != "gateway" {
		t.Errorf("service attr = %v", payload["service"])
	}
	requestGroup, ok := payload["request"].(map[string]any)
	if !ok {
		t.Fatalf("group missing from log: %s", buffer.String())
	}
	if _, ok := requestGroup["trace_id"]; !ok {
		t.Error("grouped log missing trace_id inside active group")
	}
	if _, ok := requestGroup["span_id"]; !ok {
		t.Error("grouped log missing span_id inside active group")
	}
	if requestGroup["status"] != float64(200) {
		t.Errorf("grouped log missing grouped attr: %s", buffer.String())
	}
	if NewContextHandler(nil) != nil {
		t.Error("NewContextHandler(nil) should return nil")
	}
	if !logger.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("Enabled(INFO) = false")
	}
}
