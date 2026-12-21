package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNewConfiguresHTTPServer(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.HTTPAddr = "127.0.0.1:18080"
	cfg.ShutdownTimeout = 7 * time.Second
	cfg.HTTP = config.HTTPConfig{
		ReadHeaderTimeout: 1 * time.Second,
		ReadTimeout:       2 * time.Second,
		WriteTimeout:      3 * time.Second,
		IdleTimeout:       4 * time.Second,
	}

	srv := New(cfg, discardLogger(), Dependencies{})

	if srv.httpServer.Addr != cfg.HTTPAddr {
		t.Errorf("http.Server.Addr = %q, want %q", srv.httpServer.Addr, cfg.HTTPAddr)
	}
	if srv.httpServer.ReadHeaderTimeout != cfg.HTTP.ReadHeaderTimeout {
		t.Errorf("ReadHeaderTimeout = %s, want %s", srv.httpServer.ReadHeaderTimeout, cfg.HTTP.ReadHeaderTimeout)
	}
	if srv.httpServer.ReadTimeout != cfg.HTTP.ReadTimeout {
		t.Errorf("ReadTimeout = %s, want %s", srv.httpServer.ReadTimeout, cfg.HTTP.ReadTimeout)
	}
	if srv.httpServer.WriteTimeout != cfg.HTTP.WriteTimeout {
		t.Errorf("WriteTimeout = %s, want %s", srv.httpServer.WriteTimeout, cfg.HTTP.WriteTimeout)
	}
	if srv.httpServer.IdleTimeout != cfg.HTTP.IdleTimeout {
		t.Errorf("IdleTimeout = %s, want %s", srv.httpServer.IdleTimeout, cfg.HTTP.IdleTimeout)
	}
	if srv.shutdownTimeout != cfg.ShutdownTimeout {
		t.Errorf("shutdownTimeout = %s, want %s", srv.shutdownTimeout, cfg.ShutdownTimeout)
	}
	if srv.httpServer.ErrorLog == nil {
		t.Error("http.Server.ErrorLog = nil, want logger-backed error log")
	}
	if srv.Handler() == nil {
		t.Error("Handler() = nil, want configured mux")
	}
}

func TestOperationalEndpoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		method         string
		path           string
		wantCode       int
		wantStatusBody string
		wantAllow      string
	}{
		{
			name:           "healthz returns ok",
			method:         http.MethodGet,
			path:           "/healthz",
			wantCode:       http.StatusOK,
			wantStatusBody: "ok",
		},
		{
			name:           "readyz returns ready",
			method:         http.MethodGet,
			path:           "/readyz",
			wantCode:       http.StatusOK,
			wantStatusBody: "ready",
		},
		{
			name:      "healthz rejects POST",
			method:    http.MethodPost,
			path:      "/healthz",
			wantCode:  http.StatusMethodNotAllowed,
			wantAllow: "GET",
		},
		{
			name:      "readyz rejects POST",
			method:    http.MethodPost,
			path:      "/readyz",
			wantCode:  http.StatusMethodNotAllowed,
			wantAllow: "GET",
		},
		{
			name:     "unknown route returns not found",
			method:   http.MethodGet,
			path:     "/unknown",
			wantCode: http.StatusNotFound,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			srv := New(config.Defaults(), discardLogger(), Dependencies{})
			req := httptest.NewRequest(test.method, test.path, nil)
			rec := httptest.NewRecorder()

			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != test.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, test.wantCode)
			}
			if test.wantAllow != "" && !strings.Contains(rec.Header().Get("Allow"), test.wantAllow) {
				t.Errorf("Allow header = %q, want it to contain %q", rec.Header().Get("Allow"), test.wantAllow)
			}
			if test.wantStatusBody == "" {
				return
			}

			if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Errorf("Content-Type = %q, want application/json; charset=utf-8", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}

			var payload statusPayload
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("json.Unmarshal() error = %v; body = %q", err, rec.Body.String())
			}
			if payload.Status != test.wantStatusBody {
				t.Errorf("status payload = %q, want %q", payload.Status, test.wantStatusBody)
			}
		})
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}

	url := "http://" + listener.Addr().String() + "/healthz"
	srv := New(config.Defaults(), discardLogger(), Dependencies{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, listener)
	}()

	client := &http.Client{Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do() error = %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		t.Fatalf("io.ReadAll() error = %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("response body Close() error = %v", closeErr)
	}

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d; body = %q", resp.StatusCode, http.StatusOK, body)
	}
	if !strings.Contains(string(body), `"status":"ok"`) {
		t.Errorf("body = %q, want health status ok", body)
	}

	cancel()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve() error = %v, want nil after graceful shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown")
	}
}

func TestServeRejectsNilListener(t *testing.T) {
	t.Parallel()

	srv := New(config.Defaults(), discardLogger(), Dependencies{})
	if err := srv.Serve(context.Background(), nil); err == nil {
		t.Fatal("Serve() error = nil, want error for nil listener")
	}
}

type pingStore struct {
	store.Store
	err error
}

func (p *pingStore) Ping(context.Context) error {
	return p.err
}

func TestReadinessChecksStore(t *testing.T) {
	t.Parallel()

	srv := New(config.Defaults(), discardLogger(), Dependencies{Store: &pingStore{}})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ready status = %d, want 200", rec.Code)
	}
	var ready readinessPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &ready); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if ready.Status != "ready" || ready.Checks["store"] != "ok" {
		t.Fatalf("ready payload = %+v", ready)
	}

	down := New(config.Defaults(), discardLogger(), Dependencies{Store: &pingStore{err: errors.New("db down")}})
	rec = httptest.NewRecorder()
	down.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("not-ready status = %d, want 503", rec.Code)
	}
	ready = readinessPayload{}
	if err := json.Unmarshal(rec.Body.Bytes(), &ready); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if ready.Status != "not_ready" || ready.Checks["store"] != "unavailable" {
		t.Fatalf("not-ready payload = %+v", ready)
	}
}

func TestListenAndServeReportsBindError(t *testing.T) {
	t.Parallel()

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	t.Cleanup(func() {
		if closeErr := occupied.Close(); closeErr != nil {
			t.Errorf("occupied listener Close() error = %v", closeErr)
		}
	})

	cfg := config.Defaults()
	cfg.HTTPAddr = occupied.Addr().String()
	srv := New(cfg, discardLogger(), Dependencies{})

	err = srv.ListenAndServe(context.Background())
	if err == nil {
		t.Fatal("ListenAndServe() error = nil, want bind error for occupied address")
	}
	if !strings.Contains(err.Error(), "listen on") {
		t.Fatalf("ListenAndServe() error = %q, want it to describe listen failure", err)
	}
}
