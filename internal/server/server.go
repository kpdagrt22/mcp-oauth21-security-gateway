// Package server provides the HTTP server, routes, and liveness/readiness
// handlers for the gateway.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/tools"
)

type statusPayload struct {
	Status string `json:"status"`
}

type readinessPayload struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}

// Dependencies groups collaborators injected into the HTTP server.
type Dependencies struct {
	OAuth          *oauth.Handler
	Policy         *policy.Policy
	Auth           *policy.Authenticator
	Decoder        *guardrails.JSONRPCDecoder
	Limiter        *guardrails.Limiter
	Redactor       *guardrails.Redactor
	Audit          *audit.Recorder
	Store          store.Store
	UpstreamURL    *url.URL
	UpstreamClient *http.Client
	Telemetry      *observability.Telemetry
	// ApprovedTools turns on the check of the upstream's tools. It needs a
	// ToolClient, or every call is refused.
	ApprovedTools *tools.Approved
	ToolClient    *tools.Client
	// SessionKeys are for the IDs of MCP sessions. The first one signs, the others are
	// only accepted. Without a key, the gateway uses a random one, and clients have to
	// start a new session if they reach another gateway.
	SessionKeys [][]byte
}

// Server owns the HTTP server lifecycle and its handlers.
type Server struct {
	httpServer      *http.Server
	logger          *slog.Logger
	shutdownTimeout time.Duration
	deps            Dependencies

	trialMode bool // calls that the policy forbids go through and are recorded

	toolCheck        *toolCheck
	toolCheckTimeout time.Duration
	sessions         sessionSigner
}

// New builds a Server with hardened HTTP timeouts and configured routes.
func New(cfg config.Config, logger *slog.Logger, deps Dependencies) *Server {
	if logger == nil {
		logger = slog.Default()
	}

	srv := &Server{
		logger:          logger,
		shutdownTimeout: cfg.ShutdownTimeout,
		deps:            deps,
		trialMode:       cfg.TrialMode,
		toolCheck:       newToolCheck(),
		// The part of the time for an answer that the call itself cannot use.
		toolCheckTimeout: cfg.HTTP.WriteTimeout - cfg.UpstreamTimeout,
		sessions:         deps.SessionKeys,
	}
	if len(srv.sessions) == 0 {
		key := make([]byte, sha256.Size)
		_, _ = rand.Read(key) // never fails
		srv.sessions = sessionSigner{key}
	}

	deps.Telemetry.TrialMode(cfg.TrialMode)
	if cfg.TrialMode {
		logger.Warn("TRIAL MODE: the policy does not protect anything yet; calls that it forbids go through and are recorded as mcp.tool.would_deny")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", srv.handleHealthz)
	mux.HandleFunc("GET /readyz", srv.handleReadyz)
	if deps.OAuth != nil {
		deps.OAuth.Register(mux)
	}
	if mcpDependenciesReady(deps) {
		mux.Handle("POST /mcp", srv.requireOwnOrigin(cfg.Audience, deps.Auth.Require(http.HandlerFunc(srv.handleMCP))))
	} else {
		mux.HandleFunc("POST /mcp", srv.handleMCPUnavailable)
	}

	var handler http.Handler = mux
	if deps.Telemetry != nil {
		handler = deps.Telemetry.HTTPMiddleware(mux)
	}

	srv.httpServer = &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	return srv
}

func mcpDependenciesReady(deps Dependencies) bool {
	return deps.Policy != nil && deps.Auth != nil && deps.Decoder != nil &&
		deps.Limiter != nil && deps.Redactor != nil && deps.Audit != nil
}

// Handler returns the HTTP handler chain, primarily for tests and embedding.
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// ListenAndServe binds the configured address and serves until ctx is canceled
// or the HTTP server fails.
func (s *Server) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", s.httpServer.Addr, err)
	}
	return s.Serve(ctx, listener)
}

// Serve serves HTTP on listener and performs a graceful shutdown when ctx is
// canceled. If the shutdown deadline is exceeded, active connections are closed.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if listener == nil {
		return errors.New("listener must not be nil")
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- s.httpServer.Serve(listener)
	}()

	s.logger.Info("HTTP server listening", "address", listener.Addr().String())

	select {
	case err := <-serveErr:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve HTTP: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info("shutting down HTTP server", "timeout", s.shutdownTimeout.String())

	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
	defer cancel()

	if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
		if closeErr := s.httpServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
			s.logger.Error("force-closing HTTP server failed", "error", closeErr)
		}
		return fmt.Errorf("shutdown HTTP server: %w", err)
	}

	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve HTTP during shutdown: %w", err)
	}

	s.logger.Info("HTTP server stopped")
	return nil
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, statusPayload{Status: "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		s.writeJSON(w, http.StatusOK, readinessPayload{Status: "ready"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.deps.Store.Ping(ctx); err != nil {
		s.logger.WarnContext(r.Context(), "readiness check failed", "component", "store")
		s.writeJSON(w, http.StatusServiceUnavailable, readinessPayload{
			Status: "not_ready",
			Checks: map[string]string{"store": "unavailable"},
		})
		return
	}
	s.writeJSON(w, http.StatusOK, readinessPayload{
		Status: "ready",
		Checks: map[string]string{"store": "ok"},
	})
}

func (s *Server) handleMCPUnavailable(w http.ResponseWriter, _ *http.Request) {
	problem.WriteStatus(w, http.StatusServiceUnavailable, "mcp_unavailable", "Service Unavailable", "The MCP proxy is not configured.")
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(payload); err != nil {
		s.logger.Warn("failed to write JSON response", "error", err)
	}
}

// MetricsServer serves Prometheus metrics on a dedicated internal listener.
type MetricsServer struct {
	httpServer      *http.Server
	logger          *slog.Logger
	shutdownTimeout time.Duration
}

// NewMetricsServer builds a dedicated metrics HTTP server exposing only
// GET /metrics.
func NewMetricsServer(cfg config.Config, handler http.Handler, logger *slog.Logger) *MetricsServer {
	if logger == nil {
		logger = slog.Default()
	}
	mux := http.NewServeMux()
	if handler != nil {
		mux.Handle("GET /metrics", handler)
	} else {
		mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
			problem.WriteStatus(w, http.StatusServiceUnavailable, "metrics_unavailable", "Service Unavailable", "Metrics are not configured.")
		})
	}
	return &MetricsServer{
		logger:          logger,
		shutdownTimeout: cfg.ShutdownTimeout,
		httpServer: &http.Server{
			Addr:              cfg.MetricsAddr,
			Handler:           mux,
			ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
			ReadTimeout:       cfg.HTTP.ReadTimeout,
			WriteTimeout:      cfg.HTTP.WriteTimeout,
			IdleTimeout:       cfg.HTTP.IdleTimeout,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
		},
	}
}

// Handler returns the metrics listener handler.
func (s *MetricsServer) Handler() http.Handler {
	return s.httpServer.Handler
}

// ListenAndServe binds GATEWAY_METRICS_ADDR and serves until ctx is canceled.
func (s *MetricsServer) ListenAndServe(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("listen on metrics address %q: %w", s.httpServer.Addr, err)
	}
	return s.Serve(ctx, listener)
}

// Serve serves metrics on listener with graceful shutdown.
func (s *MetricsServer) Serve(ctx context.Context, listener net.Listener) error {
	if listener == nil {
		return errors.New("metrics listener must not be nil")
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- s.httpServer.Serve(listener)
	}()
	s.logger.InfoContext(ctx, "metrics HTTP server listening", "address", listener.Addr().String())

	select {
	case err := <-serveErr:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve metrics HTTP: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info("shutting down metrics HTTP server", "timeout", s.shutdownTimeout.String())
	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
	defer cancel()
	if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
		if closeErr := s.httpServer.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
			s.logger.Error("force-closing metrics HTTP server failed", "error", closeErr)
		}
		return fmt.Errorf("shutdown metrics HTTP server: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve metrics HTTP during shutdown: %w", err)
	}
	s.logger.Info("metrics HTTP server stopped")
	return nil
}
