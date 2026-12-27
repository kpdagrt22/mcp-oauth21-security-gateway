package policy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
)

func newPolicyTelemetry(t *testing.T) (*observability.Telemetry, *observability.Metrics, *tracetest.InMemoryExporter, func()) {
	t.Helper()
	exporter := tracetest.NewInMemoryExporter()
	provider, err := observability.NewTracerProvider(context.Background(),
		observability.TracingConfig{ServiceName: "policy-test"},
		observability.WithSpanExporter(exporter),
	)
	if err != nil {
		t.Fatalf("NewTracerProvider() error = %v", err)
	}
	metrics := observability.NewMetrics()
	telemetry := observability.NewTelemetry(metrics, observability.NewTracer(provider, "policy-test"), nil)
	flush := func() {
		if flushErr := provider.ForceFlush(context.Background()); flushErr != nil {
			t.Errorf("ForceFlush() error = %v", flushErr)
		}
	}
	t.Cleanup(func() {
		if shutdownErr := provider.Shutdown(context.Background()); shutdownErr != nil {
			t.Logf("tracer provider shutdown error: %v", shutdownErr)
		}
	})
	return telemetry, metrics, exporter, flush
}

func policyMetricsText(t *testing.T, metrics *observability.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	return string(body)
}

func TestPolicyAuthorizeTelemetry(t *testing.T) {
	t.Parallel()
	telemetry, _, exporter, flush := newPolicyTelemetry(t)
	p := loadExamplePolicy(t).WithTelemetry(telemetry)

	allowed := p.AuthorizeWithContext(context.Background(), "support-triage",
		[]string{"mcp:tools:read", "mcp:tools:call"}, "tickets.read",
		map[string]any{"tenant": "acme-dev", "customer": map[string]any{"email": "alice@example.com"}},
	)
	if !allowed.Allowed {
		t.Fatalf("allowed decision = %+v", allowed)
	}
	denied := p.AuthorizeWithContext(context.Background(), "support-triage",
		[]string{"mcp:tools:read", "mcp:tools:call"}, "tickets.update",
		map[string]any{"tenant": "acme-dev", "priority": "critical"},
	)
	if denied.Allowed {
		t.Fatalf("denied decision = %+v", denied)
	}
	flush()

	seenAllow, seenDeny := false, false
	for _, span := range exporter.GetSpans() {
		if span.Name != "policy.authorize" {
			continue
		}
		decision, reason := "", ""
		for _, attr := range span.Attributes {
			switch attr.Key {
			case attribute.Key("policy.decision"):
				decision = attr.Value.AsString()
			case attribute.Key("policy.reason"):
				reason = attr.Value.AsString()
			}
		}
		if decision == "allow" && reason == "allowed" {
			seenAllow = true
		}
		if decision == "deny" && reason == "explicit_deny" {
			seenDeny = true
		}
		for _, attr := range span.Attributes {
			value := attr.Value.String()
			if strings.Contains(value, "alice@example.com") || strings.Contains(value, "support-triage") {
				t.Errorf("policy span leaked sensitive/high-cardinality value: %s=%s", attr.Key, value)
			}
		}
	}
	if !seenAllow || !seenDeny {
		t.Errorf("policy spans allow=%v deny=%v, want both", seenAllow, seenDeny)
	}
}

func TestAuthenticatorTelemetryMetricsAndSpans(t *testing.T) {
	t.Parallel()
	telemetry, metrics, exporter, flush := newPolicyTelemetry(t)
	auth, jwtManager, _, now := newTestAuthenticator(t)
	auth.WithTelemetry(telemetry)
	token, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}

	validReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	validReq.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, validReq)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid auth status = %d, want 204", rec.Code)
	}

	rec = httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", rec.Code)
	}
	flush()

	body := policyMetricsText(t, metrics)
	if !strings.Contains(body, `gateway_mcp_decisions_total{decision="deny",server=""} 1`) {
		t.Errorf("auth failure did not increment deny metric:\n%s", body)
	}
	if strings.Contains(body, token) || strings.Contains(body, "support-triage") {
		t.Error("policy metrics leaked token or agent ID")
	}
	allowedSpan, deniedSpan := false, false
	for _, span := range exporter.GetSpans() {
		if span.Name != "auth.verify" {
			continue
		}
		for _, attr := range span.Attributes {
			if attr.Key == attribute.Key("auth.outcome") {
				if attr.Value.AsString() == "allowed" {
					allowedSpan = true
				}
				if attr.Value.AsString() == "denied" {
					deniedSpan = true
				}
			}
		}
	}
	if !allowedSpan || !deniedSpan {
		t.Errorf("auth spans allowed=%v denied=%v, want both", allowedSpan, deniedSpan)
	}
}
