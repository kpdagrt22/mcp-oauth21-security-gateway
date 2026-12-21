package audit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

type auditTestObs struct {
	recorder *Recorder
	metrics  *observability.Metrics
	exporter *tracetest.InMemoryExporter
	provider *sdktrace.TracerProvider
}

func newAuditObs(t *testing.T, auditStore store.AuditStore, wrapper envelope.KeyWrapper) auditTestObs {
	t.Helper()
	exporter := tracetest.NewInMemoryExporter()
	provider, err := observability.NewTracerProvider(context.Background(),
		observability.TracingConfig{ServiceName: "audit-test"},
		observability.WithSpanExporter(exporter),
	)
	if err != nil {
		t.Fatalf("NewTracerProvider() error = %v", err)
	}
	t.Cleanup(func() {
		if shutdownErr := provider.Shutdown(context.Background()); shutdownErr != nil {
			t.Logf("tracer provider shutdown error: %v", shutdownErr)
		}
	})
	metrics := observability.NewMetrics()
	telemetry := observability.NewTelemetry(metrics, observability.NewTracer(provider, "audit-test"), nil)
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	recorder, err := NewRecorder(auditStore, encryptor, WithTelemetry(telemetry))
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	return auditTestObs{recorder: recorder, metrics: metrics, exporter: exporter, provider: provider}
}

func auditMetricsText(t *testing.T, metrics *observability.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	return string(body)
}

func TestAuditTelemetrySuccessAndFailureOutcomes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	successObs := newAuditObs(t, memory.New(), mustWrapper(t))
	if err := successObs.recorder.Record(ctx, "mcp.tool.completed", "support-triage", map[string]any{"tool": "tickets.read"}); err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	body := auditMetricsText(t, successObs.metrics)
	for _, expected := range []string{
		`gateway_audit_operations_total{operation="encrypt",outcome="success"} 1`,
		`gateway_audit_operations_total{operation="persist",outcome="success"} 1`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("metrics missing %q:\n%s", expected, body)
		}
	}
	if err := successObs.provider.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	names := map[string]int{}
	for _, span := range successObs.exporter.GetSpans() {
		names[span.Name]++
	}
	for _, want := range []string{"audit.record", "audit.encrypt", "audit.persist"} {
		if names[want] == 0 {
			t.Errorf("missing audit span %q in %v", want, names)
		}
	}

	failObs := newAuditObs(t, &failingAuditStore{}, mustWrapper(t))
	if err := failObs.recorder.Record(ctx, "event", "agent", map[string]any{"ok": true}); err == nil {
		t.Fatal("Record(failing store) error = nil, want error")
	}
	failingBody := auditMetricsText(t, failObs.metrics)
	if !strings.Contains(failingBody, `gateway_audit_operations_total{operation="encrypt",outcome="success"} 1`) ||
		!strings.Contains(failingBody, `gateway_audit_operations_total{operation="persist",outcome="error"} 1`) {
		t.Errorf("failing persist metrics:\n%s", failingBody)
	}

	encryptFailObs := newAuditObs(t, memory.New(), failingWrapper{})
	if err := encryptFailObs.recorder.Record(ctx, "event", "agent", map[string]any{"ok": true}); err == nil {
		t.Fatal("Record(encrypt failure) error = nil, want error")
	}
	encryptFailBody := auditMetricsText(t, encryptFailObs.metrics)
	if !strings.Contains(encryptFailBody, `gateway_audit_operations_total{operation="encrypt",outcome="error"} 1`) {
		t.Errorf("encrypt failure metrics:\n%s", encryptFailBody)
	}
}

type failingWrapper struct{}

func (failingWrapper) KeyID() string { return "failing-key" }
func (failingWrapper) WrapDEK(context.Context, []byte, string, string) ([]byte, error) {
	return nil, errors.New("wrap failed")
}
func (failingWrapper) UnwrapDEK(context.Context, []byte, string, string) ([]byte, error) {
	return nil, errors.New("unwrap failed")
}
