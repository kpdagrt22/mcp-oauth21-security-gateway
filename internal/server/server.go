// Package server provides the HTTP server, routes, and liveness/readiness
// handlers for the gateway.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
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
	MCPServers     []MCPServer
	Decoder        *guardrails.JSONRPCDecoder
	Limiter        *guardrails.Limiter
	Redactor       *guardrails.Redactor
	Audit          *audit.Recorder
	Store          store.Store
	UpstreamClient *http.Client
	Telemetry      *observability.Telemetry
	// SessionKeys are for the IDs of MCP sessions. The first one signs, the others are
	// only accepted. Without a key, the gateway uses a random one, and clients have to
	// start a new session if they reach another gateway.
	SessionKeys [][]byte
}

// MCPServer is an MCP server behind the gateway, with everything that applies only to it.
type MCPServer struct {
	// Name is the last part of its address at the gateway. It is empty if the gateway
	// has only one.
	Name string
	// Address is what clients call, and the audience of the tokens.
	Address string
	Policy  *policy.Policy
	Auth    *policy.Authenticator
	// URL is where the gateway reaches the server.
	URL *url.URL
	// ApprovedTools turns on the check of the server's tools. It needs a
	// ToolClient, or every call is refused.
	ApprovedTools *tools.Approved
	ToolClient    *tools.Client
	// TrialMode lets calls through that the policy forbids, and records them.
	TrialMode bool
	// RequireDPoP requires DPoP-bound tokens for this MCP server.
	RequireDPoP bool
	// RequireMTLS requires certificate-bound tokens for this MCP server.
	RequireMTLS bool
}

// Server owns the HTTP server lifecycle and its handlers.
type Server struct {
	httpServer      *http.Server
	logger          *slog.Logger
	shutdownTimeout time.Duration
	deps            Dependencies
	proxies         []*proxy
	tlsCertFile     string
	tlsKeyFile      string
	tlsClientCAFile string
}

// proxy handles the requests for one MCP server. Proxies have no lock or queue in common,
// so a server that is slow or down does not hold up the others.
type proxy struct {
	MCPServer
	deps   Dependencies
	logger *slog.Logger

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
		tlsCertFile:     cfg.TLSCertFile,
		tlsKeyFile:      cfg.TLSKeyFile,
		tlsClientCAFile: cfg.TLSClientCAFile,
	}
	sessions := sessionSigner(deps.SessionKeys)
	if len(sessions) == 0 {
		key := make([]byte, sha256.Size)
		_, _ = rand.Read(key) // never fails
		sessions = sessionSigner{key}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", srv.handleHealthz)
	mux.HandleFunc("GET /readyz", srv.handleReadyz)
	if deps.OAuth != nil {
		deps.OAuth.Register(mux)
	}
	if !mcpDependenciesReady(deps) {
		mux.HandleFunc("POST /mcp", srv.handleMCPUnavailable)
	} else {
		for _, mcpServer := range deps.MCPServers {
			path := "/mcp"
			if mcpServer.Name != "" {
				path += "/" + mcpServer.Name
			}
			p := newProxy(cfg, logger, deps, mcpServer, sessions)
			srv.proxies = append(srv.proxies, p)
			mux.Handle("POST "+path, p.requireOwnOrigin(p.Auth.Require(http.HandlerFunc(p.handleMCP))))
		}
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

func newProxy(cfg config.Config, logger *slog.Logger, deps Dependencies, mcpServer MCPServer, sessions sessionSigner) *proxy {
	if mcpServer.Name != "" {
		logger = logger.With("server", mcpServer.Name)
	}
	if mcpServer.TrialMode {
		logger.Warn("TRIAL MODE: the policy does not protect anything yet; calls that it forbids go through and are recorded as mcp.tool.would_deny")
	}
	deps.Telemetry = deps.Telemetry.ForServer(mcpServer.Name)
	deps.Telemetry.TrialMode(mcpServer.TrialMode)
	return &proxy{
		MCPServer: mcpServer,
		deps:      deps,
		logger:    logger,
		toolCheck: newToolCheck(),
		// The part of the time for an answer that the call itself cannot use.
		toolCheckTimeout: cfg.HTTP.WriteTimeout - cfg.UpstreamTimeout,
		sessions:         sessions,
	}
}

func mcpDependenciesReady(deps Dependencies) bool {
	for _, mcpServer := range deps.MCPServers {
		if mcpServer.Policy == nil || mcpServer.Auth == nil {
			return false
		}
	}
	return len(deps.MCPServers) > 0 && deps.Decoder != nil && deps.Limiter != nil && deps.Redactor != nil && deps.Audit != nil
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
	if s.tlsCertFile != "" {
		tlsListener, tlsErr := s.tlsListener(listener)
		if tlsErr != nil {
			_ = listener.Close()
			return tlsErr
		}
		listener = tlsListener
	}
	return s.Serve(ctx, listener)
}

func (s *Server) tlsListener(listener net.Listener) (net.Listener, error) {
	cert, err := tls.LoadX509KeyPair(s.tlsCertFile, s.tlsKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate and key: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if s.tlsClientCAFile != "" {
		pem, readErr := os.ReadFile(s.tlsClientCAFile) //nolint:gosec // The operator chooses the path.
		if readErr != nil {
			return nil, fmt.Errorf("read TLS client CA file: %w", readErr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("TLS client CA file contains no valid certificates")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return tls.NewListener(listener, cfg), nil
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
