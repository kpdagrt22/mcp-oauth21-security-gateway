package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
)

func TestMetricsServerIsolatedAndGraceful(t *testing.T) {
	t.Parallel()
	metrics := observability.NewMetrics()
	metrics.MCPDecision("", "allow")

	public := New(config.Defaults(), discardLogger(), Dependencies{})
	pubRec := httptest.NewRecorder()
	public.Handler().ServeHTTP(pubRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if pubRec.Code != http.StatusNotFound {
		t.Fatalf("public /metrics status = %d, want 404 (metrics must not be on public listener)", pubRec.Code)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	cfg := config.Defaults()
	metricsSrv := NewMetricsServer(cfg, metrics.Handler(), discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- metricsSrv.Serve(ctx, listener)
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+listener.Addr().String()+"/metrics", nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("metrics client.Do() error = %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("metrics body read/close error = %v / %v", readErr, closeErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), `gateway_mcp_decisions_total{decision="allow",server=""} 1`) {
		t.Errorf("metrics body missing decision series: %s", body)
	}

	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+listener.Addr().String()+"/healthz", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("metrics unknown route request error = %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close unknown route body: %v", err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("metrics server unknown route status = %d, want 404", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("MetricsServer.Serve() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for metrics server shutdown")
	}
}

func TestMetricsServerValidationAndFallback(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.MetricsAddr = "127.0.0.1:0"
	srv := NewMetricsServer(cfg, nil, discardLogger())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("nil metrics handler status = %d, want 503", rec.Code)
	}
	if err := srv.Serve(context.Background(), nil); err == nil {
		t.Error("Serve(nil listener) error = nil, want error")
	}

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	t.Cleanup(func() { _ = occupied.Close() })
	cfg.MetricsAddr = occupied.Addr().String()
	busy := NewMetricsServer(cfg, nil, discardLogger())
	if err := busy.ListenAndServe(context.Background()); err == nil || !strings.Contains(err.Error(), "metrics address") {
		t.Errorf("ListenAndServe(busy) error = %v, want bind error", err)
	}
}
