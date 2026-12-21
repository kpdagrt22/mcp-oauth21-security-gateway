package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
)

var allowedLifecycleMethods = map[string]struct{}{
	"initialize":                {},
	"notifications/initialized": {},
	"ping":                      {},
	"tools/list":                {},
}

// NewUpstreamHTTPClient builds the HTTP client used to call the configured MCP
// upstream. HTTPS upstreams require TLS 1.2 or newer; plain http URLs remain
// supported for local development and httptest servers.
func NewUpstreamHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          50,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	principal, ok := policy.PrincipalFromContext(r.Context())
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-gateway", error="invalid_token"`)
		problem.WriteStatus(w, http.StatusUnauthorized, "invalid_token", "Unauthorized", "A valid bound-agent bearer token is required.")
		return
	}

	request, err := s.deps.Decoder.DecodeRequest(w, r)
	if err != nil {
		if errors.Is(err, guardrails.ErrBodyTooLarge) {
			problem.WriteStatus(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", "The request body exceeds the configured limit.")
			return
		}
		problem.WriteStatus(w, http.StatusBadRequest, "invalid_jsonrpc", "Bad Request", "The request body is not a valid JSON-RPC 2.0 request.")
		return
	}

	if request.Method == "tools/call" {
		s.handleToolCall(w, r, request, principal)
		return
	}
	if _, allowed := allowedLifecycleMethods[request.Method]; allowed {
		s.forwardMCP(w, r, request, principal, "", nil)
		return
	}

	s.recordAuditBestEffort(r.Context(), "mcp.method.denied", principal.Agent.ID, map[string]any{
		"method":  request.Method,
		"outcome": "denied",
		"reason":  "method_not_allowlisted",
		"params":  s.deps.Redactor.Scrub(request.Params),
	})
	problem.WriteStatus(w, http.StatusForbidden, "method_denied", "Forbidden", "The JSON-RPC method is not allowlisted.")
}

func (s *Server) handleToolCall(w http.ResponseWriter, r *http.Request, request *guardrails.RPCRequest, principal policy.Principal) {
	toolName, arguments, err := request.ToolCall()
	if err != nil {
		problem.WriteStatus(w, http.StatusBadRequest, "invalid_jsonrpc", "Bad Request", "tools/call requires a non-empty params.name and object params.arguments.")
		return
	}

	decision := s.deps.Policy.Authorize(principal.Agent.ID, principal.Claims.Scopes(), toolName, arguments)
	if !decision.Allowed {
		s.recordAuditBestEffort(r.Context(), "mcp.tool.denied", principal.Agent.ID, map[string]any{
			"method":    request.Method,
			"tool":      toolName,
			"outcome":   "denied",
			"reason":    decision.Reason,
			"rule_id":   decision.RuleID,
			"arguments": s.redactedArguments(toolName, arguments),
		})
		problem.WriteStatus(w, http.StatusForbidden, "tool_denied", "Forbidden", "The requested tool call is not permitted by policy.")
		return
	}

	toolPolicy, ok := s.deps.Policy.Tool(toolName)
	if !ok {
		problem.WriteStatus(w, http.StatusForbidden, "tool_denied", "Forbidden", "The requested tool call is not permitted by policy.")
		return
	}
	if toolPolicy.RateLimit != nil {
		key := guardrails.RateLimitKey(toolPolicy.RateLimit.Scope, principal.Agent.ID, toolName)
		allowed, retryAfter := s.deps.Limiter.Allow(key, toolPolicy.RateLimit.Requests, toolPolicy.RateLimit.WindowSeconds)
		if !allowed {
			retrySeconds := int(retryAfter / time.Second)
			if retrySeconds < 1 {
				retrySeconds = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retrySeconds))
			s.recordAuditBestEffort(r.Context(), "mcp.tool.rate_limited", principal.Agent.ID, map[string]any{
				"method":              request.Method,
				"tool":                toolName,
				"outcome":             "rate_limited",
				"retry_after_seconds": retrySeconds,
				"arguments":           s.redactedArguments(toolName, arguments),
			})
			problem.WriteStatus(w, http.StatusTooManyRequests, "rate_limited", "Too Many Requests", "The per-tool rate limit has been exceeded.")
			return
		}
	}

	s.forwardMCP(w, r, request, principal, toolName, arguments)
}

func (s *Server) forwardMCP(w http.ResponseWriter, r *http.Request, request *guardrails.RPCRequest, principal policy.Principal, toolName string, arguments map[string]any) {
	if s.deps.UpstreamURL == nil || s.deps.UpstreamClient == nil {
		problem.WriteStatus(w, http.StatusServiceUnavailable, "upstream_unavailable", "Service Unavailable", "No upstream MCP server is configured.")
		return
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.deps.UpstreamURL.String(), bytes.NewReader(request.Raw))
	if err != nil {
		problem.WriteStatus(w, http.StatusInternalServerError, "upstream_request_failed", "Internal Server Error", "The upstream request could not be created.")
		return
	}
	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("Accept", "application/json")

	// The upstream URL is operator configuration validated at startup, never
	// user-controlled input; the request body is the only forwarded request data.
	resp, err := s.deps.UpstreamClient.Do(upstreamReq) //nolint:gosec // G704 false positive: URL is trusted validated GATEWAY_UPSTREAM_MCP_URL config.
	if err != nil {
		status := http.StatusBadGateway
		code := "upstream_error"
		title := "Bad Gateway"
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
			code = "upstream_timeout"
			title = "Gateway Timeout"
		}
		s.logger.Warn("upstream MCP request failed", "agent_id", principal.Agent.ID, "method", request.Method, "error", err)
		s.recordAuditBestEffort(r.Context(), "mcp.upstream.error", principal.Agent.ID, map[string]any{
			"method":  request.Method,
			"tool":    toolName,
			"outcome": "upstream_error",
			"request": s.requestTrace(request, toolName, arguments),
		})
		problem.WriteStatus(w, status, code, title, "The upstream MCP server could not be reached.")
		return
	}

	limit := s.deps.Decoder.MaxBytes()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	closeErr := resp.Body.Close()
	if readErr != nil {
		s.logger.Warn("failed to read upstream MCP response", "agent_id", principal.Agent.ID, "error", readErr)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an unreadable response.")
		return
	}
	if closeErr != nil {
		s.logger.Warn("failed to close upstream MCP response body", "agent_id", principal.Agent.ID, "error", closeErr)
	}
	if int64(len(body)) > limit {
		problem.WriteStatus(w, http.StatusBadGateway, "upstream_response_too_large", "Bad Gateway", "The upstream MCP response exceeds the configured limit.")
		return
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		s.recordAuditBestEffort(r.Context(), "mcp.upstream.error", principal.Agent.ID, map[string]any{
			"method":          request.Method,
			"tool":            toolName,
			"outcome":         "upstream_error",
			"upstream_status": resp.StatusCode,
			"request":         s.requestTrace(request, toolName, arguments),
		})
		problem.WriteStatus(w, http.StatusBadGateway, "upstream_error", "Bad Gateway", "The upstream MCP server returned an error.")
		return
	}

	if request.IsNotification() {
		eventType := "mcp.lifecycle.accepted"
		if toolName != "" {
			eventType = "mcp.tool.accepted"
		}
		if err := s.deps.Audit.Record(r.Context(), eventType, principal.Agent.ID, map[string]any{
			"method":   request.Method,
			"tool":     toolName,
			"outcome":  "accepted",
			"status":   http.StatusAccepted,
			"request":  s.requestTrace(request, toolName, arguments),
			"response": nil,
		}); err != nil {
			s.logger.Error("failed to persist audit event", "event_type", eventType, "error", err)
			problem.WriteStatus(w, http.StatusInternalServerError, "audit_failed", "Internal Server Error", "The request could not be audited.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if err := guardrails.ValidateRPCResponse(body, request.ID); err != nil {
		s.logger.Warn("upstream returned invalid JSON-RPC response", "agent_id", principal.Agent.ID, "error", err)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid JSON-RPC response.")
		return
	}
	responseValue, err := guardrails.DecodeJSONValue(body)
	if err != nil {
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid JSON-RPC response.")
		return
	}

	eventType := "mcp.lifecycle.completed"
	if toolName != "" {
		eventType = "mcp.tool.completed"
	}
	if err := s.deps.Audit.Record(r.Context(), eventType, principal.Agent.ID, map[string]any{
		"method":   request.Method,
		"tool":     toolName,
		"outcome":  "allowed",
		"status":   http.StatusOK,
		"request":  s.requestTrace(request, toolName, arguments),
		"response": s.deps.Redactor.Scrub(responseValue),
	}); err != nil {
		s.logger.Error("failed to persist audit event", "event_type", eventType, "error", err)
		problem.WriteStatus(w, http.StatusInternalServerError, "audit_failed", "Internal Server Error", "The request could not be audited.")
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err != nil {
		s.logger.Warn("failed to write upstream response", "agent_id", principal.Agent.ID, "error", err)
	}
}

func (s *Server) requestTrace(request *guardrails.RPCRequest, toolName string, arguments map[string]any) map[string]any {
	trace := map[string]any{
		"method": request.Method,
	}
	if len(request.ID) > 0 {
		if idValue, err := guardrails.DecodeJSONValue(request.ID); err == nil {
			trace["id"] = idValue
		}
	}
	if toolName != "" {
		trace["tool"] = toolName
		trace["arguments"] = s.redactedArguments(toolName, arguments)
	} else {
		trace["params"] = s.deps.Redactor.Scrub(request.Params)
	}
	return trace
}

func (s *Server) redactedArguments(toolName string, arguments map[string]any) map[string]any {
	rules := make([]guardrails.RedactionRule, 0)
	if tool, ok := s.deps.Policy.Tool(toolName); ok {
		for _, rule := range tool.Redaction {
			rules = append(rules, guardrails.RedactionRule{Argument: rule.Argument, Strategy: rule.Strategy})
		}
	}
	return s.deps.Redactor.RedactArguments(arguments, rules)
}

func (s *Server) recordAuditBestEffort(ctx context.Context, eventType, agentID string, trace map[string]any) {
	if err := s.deps.Audit.Record(ctx, eventType, agentID, trace); err != nil {
		s.logger.Error("failed to record security audit event", "event_type", eventType, "error", err)
	}
}
