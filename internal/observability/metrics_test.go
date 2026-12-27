package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func gatherMetrics(t *testing.T, metrics *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metrics.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics handler status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "text/plain") {
		t.Errorf("metrics Content-Type = %q, want text/plain", got)
	}
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read metrics body: %v", err)
	}
	return string(body)
}

// Without a value from before, an alert cannot see the first event.
func TestCountersExistBeforeTheFirstEvent(t *testing.T) {
	t.Parallel()
	metrics := NewMetrics()
	NewTelemetry(metrics, nil, nil).ForServer("")
	body := gatherMetrics(t, metrics)
	for _, expected := range []string{
		`gateway_oauth_events_total{event="refresh_reuse_detected"} 0`,
		`gateway_oauth_events_total{event="rejected"} 0`,
		`gateway_oauth_rejections_total{reason="access_denied"} 0`,
		`gateway_oauth_rejections_total{reason="invalid_grant"} 0`,
		`gateway_mcp_decisions_total{decision="deny",server=""} 0`,
		`gateway_mcp_decisions_total{decision="rate_limited",server=""} 0`,
		`gateway_audit_operations_total{operation="encrypt",outcome="error"} 0`,
		`gateway_audit_operations_total{operation="persist",outcome="error"} 0`,
	} {
		if !strings.Contains(body, expected+"\n") {
			t.Errorf("missing after the start: %s", expected)
		}
	}
	if strings.Contains(body, `="other"`) {
		t.Error("a counter for unexpected values exists before there is one")
	}
}

func TestMetricsBoundedLabelsAndSeries(t *testing.T) {
	t.Parallel()
	metrics := NewMetrics()

	metrics.ObserveHTTP(http.MethodGet, "healthz", http.StatusOK, 12*time.Millisecond)
	metrics.ObserveHTTP(http.MethodPost, "mcp", http.StatusAccepted, 100*time.Millisecond)
	metrics.ObserveHTTP("TRACE", "sk-raw-token-route", 301, time.Millisecond)
	metrics.ObserveHTTP(http.MethodGet, "unmatched", http.StatusNotFound, time.Millisecond)
	metrics.ObserveHTTP(http.MethodPost, "oauth_token", http.StatusServiceUnavailable, time.Millisecond)
	metrics.ObserveHTTP(http.MethodGet, "metrics", 999, time.Millisecond)

	for _, event := range []string{"authorize", "token_issued", "refresh_rotated", "refresh_reuse_detected", "revoked", "rejected"} {
		metrics.OAuthEvent(event)
	}
	metrics.OAuthEvent("raw-token-event")
	metrics.OAuthRejected("invalid_grant")
	metrics.OAuthRejected("bob@example.com")
	for _, decision := range []string{"allow", "deny", "method_denied", "rate_limited", "would_deny", "invalid_request", "upstream_error"} {
		metrics.MCPDecision("", decision)
	}
	metrics.MCPDecision("", "agent-123")
	metrics.AuditOperation("encrypt", "success")
	metrics.AuditOperation("persist", "error")
	metrics.AuditOperation("raw-operation", "raw-outcome")

	body := gatherMetrics(t, metrics)
	for _, expected := range []string{
		`gateway_http_requests_total{method="GET",route="healthz",status_class="2xx"} 1`,
		`gateway_http_requests_total{method="POST",route="mcp",status_class="2xx"} 1`,
		`gateway_http_requests_total{method="OTHER",route="unmatched",status_class="3xx"} 1`,
		`gateway_http_requests_total{method="GET",route="unmatched",status_class="4xx"} 1`,
		`gateway_http_requests_total{method="POST",route="oauth_token",status_class="5xx"} 1`,
		`gateway_http_requests_total{method="GET",route="unmatched",status_class="other"} 1`,
		`gateway_http_request_duration_seconds_count{method="GET",route="healthz"} 1`,
		`gateway_oauth_events_total{event="authorize"} 1`,
		`gateway_oauth_events_total{event="token_issued"} 1`,
		`gateway_oauth_events_total{event="refresh_rotated"} 1`,
		`gateway_oauth_events_total{event="refresh_reuse_detected"} 1`,
		`gateway_oauth_events_total{event="revoked"} 1`,
		`gateway_oauth_events_total{event="rejected"} 1`,
		`gateway_oauth_events_total{event="other"} 1`,
		`gateway_oauth_rejections_total{reason="invalid_grant"} 1`,
		`gateway_oauth_rejections_total{reason="other"} 1`,
		`gateway_mcp_decisions_total{decision="allow",server=""} 1`,
		`gateway_mcp_decisions_total{decision="deny",server=""} 1`,
		`gateway_mcp_decisions_total{decision="method_denied",server=""} 1`,
		`gateway_mcp_decisions_total{decision="rate_limited",server=""} 1`,
		`gateway_mcp_decisions_total{decision="would_deny",server=""} 1`,
		`gateway_mcp_decisions_total{decision="invalid_request",server=""} 1`,
		`gateway_mcp_decisions_total{decision="upstream_error",server=""} 1`,
		`gateway_mcp_decisions_total{decision="other",server=""} 1`,
		`gateway_audit_operations_total{operation="encrypt",outcome="success"} 1`,
		`gateway_audit_operations_total{operation="persist",outcome="error"} 1`,
		`gateway_audit_operations_total{operation="other",outcome="other"} 1`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("metrics body missing %q", expected)
		}
	}
	for _, forbidden := range []string{"sk-raw-token-route", "raw-token-event", "bob@example.com", "agent-123", "raw-operation", "raw-outcome"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics body contains unbounded/raw label value %q", forbidden)
		}
	}
	if metrics.Registry() == nil {
		t.Error("Registry() = nil")
	}
}

func TestMetricsConcurrentIncrements(t *testing.T) {
	t.Parallel()
	metrics := NewMetrics()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			metrics.ObserveHTTP(http.MethodPost, "mcp", http.StatusOK, time.Millisecond)
			metrics.MCPDecision("", "allow")
			metrics.AuditOperation("persist", "success")
		}()
	}
	wg.Wait()
	body := gatherMetrics(t, metrics)
	for _, expected := range []string{
		`gateway_http_requests_total{method="POST",route="mcp",status_class="2xx"} 100`,
		`gateway_mcp_decisions_total{decision="allow",server=""} 100`,
		`gateway_audit_operations_total{operation="persist",outcome="success"} 100`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("metrics body missing %q", expected)
		}
	}
}

func TestMetricsNilSafety(t *testing.T) {
	t.Parallel()
	var metrics *Metrics
	metrics.ObserveHTTP("GET", "healthz", 200, time.Millisecond)
	metrics.OAuthEvent("authorize")
	metrics.OAuthRejected("invalid_grant")
	metrics.MCPDecision("", "allow")
	metrics.AuditOperation("encrypt", "success")
	if metrics.Registry() != nil {
		t.Error("nil Metrics.Registry() should be nil")
	}

	var telemetry *Telemetry
	telemetry.ObserveHTTP("GET", "healthz", 200, time.Millisecond)
	telemetry.OAuthEvent("authorize")
	telemetry.OAuthRejected("invalid_grant")
	telemetry.MCPDecision("allow")
	telemetry.AuditOperation("encrypt", "success")
	if ctx, span := telemetry.Start(context.TODO(), "name", 0); ctx == nil || span == nil {
		t.Error("nil telemetry Start did not return context and no-op span")
	}
}
