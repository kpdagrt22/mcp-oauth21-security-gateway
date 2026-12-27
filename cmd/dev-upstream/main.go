// Command dev-upstream runs a loopback-only mock MCP HTTP server for local
// end-to-end demos. It is not intended for production use.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultAddr     = "127.0.0.1:9000"
	readHeaderLimit = 5 * time.Second
	readLimit       = 10 * time.Second
	writeLimit      = 10 * time.Second
	idleLimit       = 30 * time.Second
)

// padding makes the results as long as those of a real tool, for the load test.
var padding = strings.Repeat(" The customer cannot sign in since the update.", envInt("DEV_UPSTREAM_PADDING"))

func envInt(name string) int {
	number, _ := strconv.Atoi(os.Getenv(name))
	return max(number, 0)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("dev upstream exited with error", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	addr := strings.TrimSpace(os.Getenv("DEV_UPSTREAM_ADDR"))
	if addr == "" {
		addr = defaultAddr
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp", handleRPC)
	mux.HandleFunc("POST /", handleRPC)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: readHeaderLimit,
		ReadTimeout:       readLimit,
		WriteTimeout:      writeLimit,
		IdleTimeout:       idleLimit,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	defer func() { _ = listener.Close() }()

	logger.Info("development MCP upstream listening", "address", listener.Addr().String())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case err := <-serveErr:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()
		return fmt.Errorf("shutdown dev upstream: %w", err)
	}
	return nil
}

func handleRPC(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var request rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.JSONRPC != "2.0" || strings.TrimSpace(request.Method) == "" {
		http.Error(w, "invalid JSON-RPC request", http.StatusBadRequest)
		return
	}
	if len(request.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	result := resultFor(request.Method, request.Params)
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, request.ID, result)
}

func resultFor(method string, params json.RawMessage) string {
	switch method {
	case "initialize":
		return `{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"dev-mcp-upstream","version":"0.1.0"}}`
	case "ping":
		return `{}`
	case "tools/list":
		return `{"tools":[{"name":"tickets.read","description":"Development mock tool","inputSchema":{"type":"object"}},{"name":"tickets.update","description":"Development mock tool","inputSchema":{"type":"object"}}]}`
	case "tools/call":
		var call struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(params, &call)
		name := call.Name
		if name == "" {
			name = "unknown"
		}
		textJSON, _ := json.Marshal("dev mock executed " + name + padding)
		return fmt.Sprintf(`{"content":[{"type":"text","text":%s}]}`, textJSON)
	default:
		return `{"ok":true}`
	}
}
