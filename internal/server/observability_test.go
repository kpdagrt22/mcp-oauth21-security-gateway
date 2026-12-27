package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func (e *mcpTestEnv) metricsText(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	e.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", rec.Code)
	}
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	return string(body)
}

func TestMCPTraceparentPropagationSpansAndMetrics(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, nil)
	token := env.token(t, nil)
	body := toolCallBody(t, 9, "tickets.read", map[string]any{
		"tenant":   "acme-dev",
		"customer": map[string]any{"email": "alice@example.com"},
	})

	const incomingTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const incomingParentID = "00f067aa0ba902b7"

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("traceparent", "00-"+incomingTraceID+"-"+incomingParentID+"-01")
	rec := httptest.NewRecorder()
	env.server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}

	calls := env.upstream.all()
	if len(calls) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(calls))
	}
	parts := strings.Split(calls[0].traceparent, "-")
	if len(parts) != 4 {
		t.Fatalf("upstream traceparent = %q, want 4 parts", calls[0].traceparent)
	}
	if parts[1] != incomingTraceID {
		t.Errorf("upstream trace ID = %q, want %q", parts[1], incomingTraceID)
	}
	if parts[2] == incomingParentID || len(parts[2]) != 16 {
		t.Errorf("upstream span ID = %q, want new child span ID", parts[2])
	}

	if err := env.tracerProvider.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	byName := make(map[string]tracetest.SpanStub)
	for _, span := range env.exporter.GetSpans() {
		byName[span.Name] = span
	}
	for _, name := range []string{
		"HTTP POST mcp",
		"auth.verify",
		"mcp.dispatch",
		"policy.authorize",
		"mcp.upstream.request",
		"audit.record",
		"audit.encrypt",
		"audit.persist",
	} {
		span, ok := byName[name]
		if !ok {
			t.Errorf("exported span %q missing; got %v", name, spanNames(byName))
			continue
		}
		if span.SpanContext.TraceID().String() != incomingTraceID {
			t.Errorf("span %q trace ID = %s, want %s", name, span.SpanContext.TraceID(), incomingTraceID)
		}
	}
	assertParent(t, byName, "HTTP POST mcp", incomingParentID)
	assertParentSpan(t, byName, "auth.verify", "HTTP POST mcp")
	assertParentSpan(t, byName, "mcp.dispatch", "auth.verify")
	assertParentSpan(t, byName, "mcp.upstream.request", "mcp.dispatch")
	assertParentSpan(t, byName, "audit.record", "mcp.upstream.request")
	assertParentSpan(t, byName, "audit.encrypt", "audit.record")
	assertParentSpan(t, byName, "audit.persist", "audit.record")
	assertParentSpan(t, byName, "policy.authorize", "mcp.dispatch")

	metricsBody := env.metricsText(t)
	for _, expected := range []string{
		`gateway_mcp_decisions_total{decision="allow",server=""} 1`,
		`gateway_http_requests_total{method="POST",route="mcp",status_class="2xx"} 1`,
		`gateway_http_request_duration_seconds_count{method="POST",route="mcp"} 1`,
		`gateway_audit_operations_total{operation="encrypt",outcome="success"} 1`,
		`gateway_audit_operations_total{operation="persist",outcome="success"} 1`,
	} {
		if !strings.Contains(metricsBody, expected) {
			t.Errorf("metrics missing %q:\n%s", expected, metricsBody)
		}
	}
	for _, sensitive := range []string{token, "alice@example.com", "support-triage"} {
		if strings.Contains(metricsBody, sensitive) {
			t.Errorf("metrics leaked sensitive/unbounded value %q", sensitive)
		}
	}
}

func spanNames(spans map[string]tracetest.SpanStub) []string {
	names := make([]string, 0, len(spans))
	for name := range spans {
		names = append(names, name)
	}
	return names
}

func assertParent(t *testing.T, spans map[string]tracetest.SpanStub, child, parentSpanID string) {
	t.Helper()
	span, ok := spans[child]
	if !ok {
		t.Fatalf("span %q not found", child)
	}
	if span.Parent.SpanID().String() != parentSpanID {
		t.Errorf("span %q parent = %s, want %s", child, span.Parent.SpanID(), parentSpanID)
	}
}

func assertParentSpan(t *testing.T, spans map[string]tracetest.SpanStub, child, parentName string) {
	t.Helper()
	parent, ok := spans[parentName]
	if !ok {
		t.Fatalf("parent span %q not found", parentName)
	}
	assertParent(t, spans, child, parent.SpanContext.SpanID().String())
}

func TestMCPDecisionMetrics(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, nil)
	token := env.token(t, nil)

	if rec := env.post(t, token, `{"jsonrpc":`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid request status = %d, want 400", rec.Code)
	}
	if rec := env.post(t, token, rpcBody(t, 1, "admin/exec", nil)); rec.Code != http.StatusForbidden {
		t.Fatalf("method denied status = %d, want 403", rec.Code)
	}
	if rec := env.post(t, token, toolCallBody(t, 2, "tickets.update", map[string]any{"tenant": "acme-dev", "priority": "critical"})); rec.Code != http.StatusForbidden {
		t.Fatalf("policy deny status = %d, want 403", rec.Code)
	}
	if rec := env.post(t, token, rpcBody(t, 3, "ping", nil)); rec.Code != http.StatusOK {
		t.Fatalf("allowed ping status = %d, want 200", rec.Code)
	}

	metricsBody := env.metricsText(t)
	for _, decision := range []string{"allow", "deny", "method_denied", "invalid_request"} {
		want := `gateway_mcp_decisions_total{decision="` + decision + `",server=""} 1`
		if !strings.Contains(metricsBody, want) {
			t.Errorf("metrics missing %q:\n%s", want, metricsBody)
		}
	}
	if strings.Contains(metricsBody, token) || strings.Contains(metricsBody, "support-triage") {
		t.Error("metrics contain bearer token or agent ID")
	}
}

func TestMCPUpstreamErrorMetric(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
		w.WriteHeader(http.StatusBadGateway)
	})
	rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	body := env.metricsText(t)
	if !strings.Contains(body, `gateway_mcp_decisions_total{decision="upstream_error",server=""} 1`) {
		t.Errorf("metrics missing upstream_error:\n%s", body)
	}
}
