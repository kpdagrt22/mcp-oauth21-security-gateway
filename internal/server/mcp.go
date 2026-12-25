package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
)

var allowedLifecycleMethods = map[string]struct{}{
	"initialize":                {},
	"notifications/cancelled":   {},
	"notifications/initialized": {},
	"ping":                      {},
	"server/discover":           {},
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
		s.deps.Telemetry.MCPDecision("deny")
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-gateway", error="invalid_token"`)
		problem.WriteStatus(w, http.StatusUnauthorized, "invalid_token", "Unauthorized", "A valid bound-agent bearer token is required.")
		return
	}

	ctx, span := s.deps.Telemetry.Start(r.Context(), "mcp.dispatch", trace.SpanKindInternal)
	defer span.End()
	r = r.WithContext(ctx)

	request, err := s.deps.Decoder.DecodeRequest(w, r)
	if err != nil {
		s.deps.Telemetry.MCPDecision("invalid_request")
		span.SetAttributes(attribute.String("mcp.outcome", "invalid_request"))
		if errors.Is(err, guardrails.ErrBodyTooLarge) {
			problem.WriteStatus(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Payload Too Large", "The request body exceeds the configured limit.")
			return
		}
		problem.WriteStatus(w, http.StatusBadRequest, "invalid_jsonrpc", "Bad Request", "The request body is not a valid JSON-RPC 2.0 request.")
		return
	}
	span.SetAttributes(attribute.String("mcp.method", methodLabel(request.Method)))

	if request.Method == "tools/call" {
		s.handleToolCall(w, r, request, principal)
		return
	}
	if _, allowed := allowedLifecycleMethods[request.Method]; allowed {
		s.deps.Telemetry.MCPDecision("allow")
		span.SetAttributes(attribute.String("mcp.outcome", "allow"))
		s.forwardMCP(w, r, request, principal, "", nil)
		return
	}

	s.deps.Telemetry.MCPDecision("method_denied")
	span.SetAttributes(attribute.String("mcp.outcome", "method_denied"))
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
		s.deps.Telemetry.MCPDecision("invalid_request")
		problem.WriteStatus(w, http.StatusBadRequest, "invalid_jsonrpc", "Bad Request", "tools/call requires a non-empty params.name and object params.arguments.")
		return
	}

	decision := s.deps.Policy.AuthorizeWithContext(r.Context(), principal.Agent.ID, principal.Claims.Scopes(), toolName, arguments)
	if !decision.Allowed {
		s.deps.Telemetry.MCPDecision("deny")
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
		s.deps.Telemetry.MCPDecision("deny")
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
			s.deps.Telemetry.MCPDecision("rate_limited")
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

	s.deps.Telemetry.MCPDecision("allow")
	s.forwardMCP(w, r, request, principal, toolName, arguments)
}

func (s *Server) forwardMCP(w http.ResponseWriter, r *http.Request, request *guardrails.RPCRequest, principal policy.Principal, toolName string, arguments map[string]any) {
	if s.deps.UpstreamURL == nil || s.deps.UpstreamClient == nil {
		s.deps.Telemetry.MCPDecision("upstream_error")
		problem.WriteStatus(w, http.StatusServiceUnavailable, "upstream_unavailable", "Service Unavailable", "No upstream MCP server is configured.")
		return
	}

	headers, err := forwardedHeaders(r, request, toolName)
	if err != nil {
		s.deps.Telemetry.MCPDecision("invalid_request")
		writeRPCError(w, http.StatusBadRequest, request.ID, rpcHeaderMismatch, "Header mismatch: "+err.Error())
		return
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.deps.UpstreamURL.String(), bytes.NewReader(request.Raw))
	if err != nil {
		s.deps.Telemetry.MCPDecision("upstream_error")
		problem.WriteStatus(w, http.StatusInternalServerError, "upstream_request_failed", "Internal Server Error", "The upstream request could not be created.")
		return
	}
	upstreamReq.Header = headers
	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("Accept", "application/json, text/event-stream")

	ctx, span := s.deps.Telemetry.Start(r.Context(), "mcp.upstream.request", trace.SpanKindClient,
		attribute.String("server.address", s.deps.UpstreamURL.Hostname()),
		attribute.String("url.scheme", s.deps.UpstreamURL.Scheme),
		attribute.String("http.request.method", http.MethodPost),
	)
	outcome := "success"
	statusCode := 0
	defer func() {
		span.SetAttributes(attribute.String("mcp.upstream.outcome", outcome))
		if statusCode != 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", statusCode))
		}
		if outcome != "success" {
			span.SetStatus(codes.Error, outcome)
		}
		span.End()
	}()

	upstreamReq = upstreamReq.WithContext(ctx)
	observability.InjectTraceContext(ctx, upstreamReq.Header)

	// The upstream URL is operator configuration validated at startup, never
	// user-controlled input. Only the request body and the MCP headers are forwarded.
	resp, err := s.deps.UpstreamClient.Do(upstreamReq) //nolint:gosec // G704 false positive: URL is trusted validated GATEWAY_UPSTREAM_MCP_URL config.
	if err != nil {
		status := http.StatusBadGateway
		code := "upstream_error"
		title := "Bad Gateway"
		outcome = "error"
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
			code = "upstream_timeout"
			title = "Gateway Timeout"
			outcome = "timeout"
		}
		s.deps.Telemetry.MCPDecision("upstream_error")
		s.logger.WarnContext(ctx, "upstream MCP request failed", "agent_id", principal.Agent.ID, "method", request.Method, "error", err)
		s.recordAuditBestEffort(ctx, "mcp.upstream.error", principal.Agent.ID, map[string]any{
			"method":  request.Method,
			"tool":    toolName,
			"outcome": "upstream_error",
			"request": s.requestTrace(request, toolName, arguments),
		})
		problem.WriteStatus(w, status, code, title, "The upstream MCP server could not be reached.")
		return
	}
	statusCode = resp.StatusCode

	limit := s.deps.Decoder.MaxBytes()
	body, readErr := readUpstreamBody(resp, request, limit)
	closeErr := resp.Body.Close()
	if errors.Is(readErr, guardrails.ErrResponseTooLarge) {
		outcome = "response_too_large"
		s.deps.Telemetry.MCPDecision("upstream_error")
		problem.WriteStatus(w, http.StatusBadGateway, "upstream_response_too_large", "Bad Gateway", "The upstream MCP response exceeds the configured limit.")
		return
	}
	if readErr != nil {
		outcome = "read_error"
		s.deps.Telemetry.MCPDecision("upstream_error")
		s.logger.WarnContext(ctx, "failed to read upstream MCP response", "agent_id", principal.Agent.ID, "error", readErr)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an unreadable response.")
		return
	}
	if closeErr != nil {
		s.logger.WarnContext(ctx, "failed to close upstream MCP response body", "agent_id", principal.Agent.ID, "error", closeErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		outcome = "http_error"
		s.deps.Telemetry.MCPDecision("upstream_error")
		s.recordAuditBestEffort(ctx, "mcp.upstream.error", principal.Agent.ID, map[string]any{
			"method":          request.Method,
			"tool":            toolName,
			"outcome":         "upstream_error",
			"upstream_status": resp.StatusCode,
			"request":         s.requestTrace(request, toolName, arguments),
		})
		// Clients need these two to negotiate a version, notice an unsupported
		// method and replace an expired session.
		if (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound) && guardrails.IsRPCError(body, request.ID) {
			writeRPCBody(w, resp.StatusCode, body)
			return
		}
		problem.WriteStatus(w, http.StatusBadGateway, "upstream_error", "Bad Gateway", "The upstream MCP server returned an error.")
		return
	}

	if request.IsNotification() {
		eventType := "mcp.lifecycle.accepted"
		if toolName != "" {
			eventType = "mcp.tool.accepted"
		}
		if err := s.deps.Audit.Record(ctx, eventType, principal.Agent.ID, map[string]any{
			"method":   request.Method,
			"tool":     toolName,
			"outcome":  "accepted",
			"status":   http.StatusAccepted,
			"request":  s.requestTrace(request, toolName, arguments),
			"response": nil,
		}); err != nil {
			outcome = "audit_failed"
			s.logger.ErrorContext(ctx, "failed to persist audit event", "event_type", eventType, "error", err)
			problem.WriteStatus(w, http.StatusInternalServerError, "audit_failed", "Internal Server Error", "The request could not be audited.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if err := guardrails.ValidateRPCResponse(body, request.ID); err != nil {
		outcome = "invalid_response"
		s.deps.Telemetry.MCPDecision("upstream_error")
		s.logger.WarnContext(ctx, "upstream returned invalid JSON-RPC response", "agent_id", principal.Agent.ID, "error", err)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid JSON-RPC response.")
		return
	}
	if request.Method == "tools/list" {
		body, err = filterToolList(body, func(tool string) bool {
			return s.deps.Policy.MayCall(principal.Agent.ID, principal.Claims.Scopes(), tool)
		})
		if err != nil {
			outcome = "invalid_response"
			s.deps.Telemetry.MCPDecision("upstream_error")
			s.logger.WarnContext(ctx, "upstream returned an invalid tool list", "agent_id", principal.Agent.ID, "error", err)
			problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid tool list.")
			return
		}
	}
	responseValue, err := guardrails.DecodeJSONValue(body)
	if err != nil {
		outcome = "invalid_response"
		s.deps.Telemetry.MCPDecision("upstream_error")
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid JSON-RPC response.")
		return
	}

	eventType := "mcp.lifecycle.completed"
	if toolName != "" {
		eventType = "mcp.tool.completed"
	}
	if err := s.deps.Audit.Record(ctx, eventType, principal.Agent.ID, map[string]any{
		"method":   request.Method,
		"tool":     toolName,
		"outcome":  "allowed",
		"status":   http.StatusOK,
		"request":  s.requestTrace(request, toolName, arguments),
		"response": s.deps.Redactor.Scrub(responseValue),
	}); err != nil {
		outcome = "audit_failed"
		s.logger.ErrorContext(ctx, "failed to persist audit event", "event_type", eventType, "error", err)
		problem.WriteStatus(w, http.StatusInternalServerError, "audit_failed", "Internal Server Error", "The request could not be audited.")
		return
	}

	if sessionID := resp.Header.Get(headerSessionID); sessionID != "" {
		w.Header().Set(headerSessionID, sessionID)
	}
	writeRPCBody(w, http.StatusOK, body)
}

// readUpstreamBody returns the JSON body of a response. For an event stream,
// that is the message that answers the request.
func readUpstreamBody(resp *http.Response, request *guardrails.RPCRequest, limit int64) ([]byte, error) {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err == nil && mediaType == "text/event-stream" && !request.IsNotification() {
		return guardrails.ReadSSEResponse(resp.Body, request.ID, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, guardrails.ErrResponseTooLarge
	}
	return body, nil
}

func methodLabel(method string) string {
	if _, ok := allowedLifecycleMethods[method]; ok {
		return method
	}
	if method == "tools/call" {
		return "tools/call"
	}
	return "other"
}

func (s *Server) requestTrace(request *guardrails.RPCRequest, toolName string, arguments map[string]any) map[string]any {
	traceData := map[string]any{
		"method": request.Method,
	}
	if len(request.ID) > 0 {
		if idValue, err := guardrails.DecodeJSONValue(request.ID); err == nil {
			traceData["id"] = idValue
		}
	}
	if toolName != "" {
		traceData["tool"] = toolName
		traceData["arguments"] = s.redactedArguments(toolName, arguments)
	} else {
		traceData["params"] = s.deps.Redactor.Scrub(request.Params)
	}
	return traceData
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

func (s *Server) recordAuditBestEffort(ctx context.Context, eventType, agentID string, traceData map[string]any) {
	if err := s.deps.Audit.Record(ctx, eventType, agentID, traceData); err != nil {
		s.logger.ErrorContext(ctx, "failed to record security audit event", "event_type", eventType, "error", err)
	}
}
