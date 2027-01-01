package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
		ForceAttemptHTTP2: true,
		// Calls at the same time above this number need a new connection each.
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   100,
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

func (s *proxy) handleMCP(w http.ResponseWriter, r *http.Request) {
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
	s.recordBestEffort(r.Context(), "mcp.method.denied", principal, map[string]any{
		"method":  request.Method,
		"outcome": "denied",
		"reason":  "method_not_allowlisted",
		"params":  s.deps.Redactor.Scrub(request.Params),
	})
	problem.WriteStatus(w, http.StatusForbidden, "method_denied", "Forbidden", "The JSON-RPC method is not allowlisted.")
}

func (s *proxy) handleToolCall(w http.ResponseWriter, r *http.Request, request *guardrails.RPCRequest, principal policy.Principal) {
	toolName, arguments, err := request.ToolCall()
	if err != nil {
		s.deps.Telemetry.MCPDecision("invalid_request")
		problem.WriteStatus(w, http.StatusBadRequest, "invalid_jsonrpc", "Bad Request", "tools/call requires a non-empty params.name and object params.arguments.")
		return
	}

	forbidden := s.checkPolicy(r.Context(), principal, toolName, arguments)
	if forbidden != nil {
		s.recordRefusal(r.Context(), forbidden, request, principal, toolName, arguments)
		if !s.TrialMode {
			forbidden.write(w)
			return
		}
	}

	if s.ApprovedTools != nil && !s.requireApprovedTool(w, r, request, principal, toolName, arguments) {
		return
	}

	if forbidden == nil {
		s.deps.Telemetry.MCPDecision("allow")
	}
	s.forwardMCP(w, r, request, principal, toolName, arguments)
}

// refusal says why the policy forbids a call.
type refusal struct {
	reason     string
	ruleID     string
	retryAfter int // seconds, only for a rate limit
}

// checkPolicy returns nil if the policy allows the call.
func (s *proxy) checkPolicy(ctx context.Context, principal policy.Principal, toolName string, arguments map[string]any) *refusal {
	decision := s.Policy.AuthorizeWithContext(ctx, principal.Agent.ID, principal.Claims.Scopes(), toolName, arguments)
	toolPolicy, ok := s.Policy.Tool(toolName)
	if !decision.Allowed || !ok {
		return &refusal{reason: decision.Reason, ruleID: decision.RuleID}
	}
	if toolPolicy.RateLimit == nil {
		return nil
	}
	key := guardrails.RateLimitKey(s.Address, toolPolicy.RateLimit.Scope, principal.Agent.ID, toolName)
	allowed, retryAfter := s.deps.Limiter.Allow(ctx, key, toolPolicy.RateLimit.Requests, toolPolicy.RateLimit.WindowSeconds)
	if allowed {
		return nil
	}
	return &refusal{reason: "rate_limited", retryAfter: max(1, int(retryAfter/time.Second))}
}

// recordRefusal counts and records a call that the policy forbids. In trial
// mode the call goes through all the same, so the record gets its own type.
func (s *proxy) recordRefusal(ctx context.Context, forbidden *refusal, request *guardrails.RPCRequest, principal policy.Principal, toolName string, arguments map[string]any) {
	eventType, outcome, decision := "mcp.tool.denied", "denied", "deny"
	if forbidden.retryAfter > 0 {
		eventType, outcome, decision = "mcp.tool.rate_limited", "rate_limited", "rate_limited"
	}
	if s.TrialMode {
		eventType, outcome, decision = "mcp.tool.would_deny", "would_deny", "would_deny"
	}
	s.deps.Telemetry.MCPDecision(decision)
	record := map[string]any{
		"method":    request.Method,
		"tool":      toolName,
		"outcome":   outcome,
		"reason":    forbidden.reason,
		"rule_id":   forbidden.ruleID,
		"arguments": s.redactedArguments(toolName, arguments),
	}
	if forbidden.retryAfter > 0 {
		record["retry_after_seconds"] = forbidden.retryAfter
	}
	s.recordBestEffort(ctx, eventType, principal, record)
}

func (f *refusal) write(w http.ResponseWriter) {
	if f.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(f.retryAfter))
		problem.WriteStatus(w, http.StatusTooManyRequests, "rate_limited", "Too Many Requests", "The per-tool rate limit has been exceeded.")
		return
	}
	problem.WriteStatus(w, http.StatusForbidden, "tool_denied", "Forbidden", "The requested tool call is not permitted by policy.")
}

func (s *proxy) forwardMCP(w http.ResponseWriter, r *http.Request, request *guardrails.RPCRequest, principal policy.Principal, toolName string, arguments map[string]any) {
	if s.URL == nil || s.deps.UpstreamClient == nil {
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
	if signed := headers.Get(headerSessionID); signed != "" {
		id, ok := s.sessions.open(signed, principal.Claims.SessionID)
		if !ok {
			s.deps.Telemetry.MCPDecision("invalid_request")
			s.recordBestEffort(r.Context(), "mcp.session.refused", principal, map[string]any{
				"method":  request.Method,
				"tool":    toolName,
				"outcome": "denied",
				"reason":  "not_started_by_this_sign_in",
			})
			// This status tells clients to start a new session.
			writeRPCError(w, http.StatusNotFound, request.ID, rpcSessionNotFound, "Session not found")
			return
		}
		headers.Set(headerSessionID, id)
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.URL.String(), bytes.NewReader(request.Raw))
	if err != nil {
		s.deps.Telemetry.MCPDecision("upstream_error")
		problem.WriteStatus(w, http.StatusInternalServerError, "upstream_request_failed", "Internal Server Error", "The upstream request could not be created.")
		return
	}
	upstreamReq.Header = headers
	upstreamReq.Header.Set("Content-Type", "application/json")
	upstreamReq.Header.Set("Accept", "application/json, text/event-stream")

	ctx, span := s.deps.Telemetry.Start(r.Context(), "mcp.upstream.request", trace.SpanKindClient,
		attribute.String("server.address", s.URL.Hostname()),
		attribute.String("url.scheme", s.URL.Scheme),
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

	// The server may have done the work before something went wrong, so each
	// failure is recorded.
	recordFailure := func(reason string) {
		outcome = reason
		s.deps.Telemetry.MCPDecision("upstream_error")
		record := map[string]any{
			"method":  request.Method,
			"tool":    toolName,
			"outcome": "upstream_error",
			"reason":  reason,
			"request": s.requestTrace(request, toolName, arguments),
		}
		if statusCode != 0 {
			record["upstream_status"] = statusCode
		}
		s.recordBestEffort(ctx, "mcp.upstream.error", principal, record)
	}

	upstreamReq = upstreamReq.WithContext(ctx)
	observability.InjectTraceContext(ctx, upstreamReq.Header)

	// The upstream URL is operator configuration validated at startup, never
	// user-controlled input. Only the request body and the MCP headers are forwarded.
	resp, err := s.deps.UpstreamClient.Do(upstreamReq) //nolint:gosec // G704 false positive: URL is trusted validated GATEWAY_UPSTREAM_MCP_URL config.
	if err != nil {
		status := http.StatusBadGateway
		code := "upstream_error"
		title := "Bad Gateway"
		reason := "error"
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
			code = "upstream_timeout"
			title = "Gateway Timeout"
			reason = "timeout"
		}
		s.logger.WarnContext(ctx, "upstream MCP request failed", "agent_id", principal.Agent.ID, "method", request.Method, "error", err)
		recordFailure(reason)
		problem.WriteStatus(w, status, code, title, "The upstream MCP server could not be reached.")
		return
	}
	statusCode = resp.StatusCode

	limit := s.deps.Decoder.MaxBytes()
	body, readErr := guardrails.ReadRPCResponse(resp, request.ID, limit)
	closeErr := resp.Body.Close()
	if errors.Is(readErr, guardrails.ErrResponseTooLarge) {
		recordFailure("response_too_large")
		problem.WriteStatus(w, http.StatusBadGateway, "upstream_response_too_large", "Bad Gateway", "The upstream MCP response exceeds the configured limit.")
		return
	}
	if readErr != nil {
		recordFailure("read_error")
		s.logger.WarnContext(ctx, "failed to read upstream MCP response", "agent_id", principal.Agent.ID, "error", readErr)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an unreadable response.")
		return
	}
	if closeErr != nil {
		s.logger.WarnContext(ctx, "failed to close upstream MCP response body", "agent_id", principal.Agent.ID, "error", closeErr)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		recordFailure("http_error")
		// Clients need these two to negotiate a version, notice an unsupported
		// method and replace an expired session.
		if (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound) && guardrails.IsRPCError(body, request.ID) {
			if body, err = s.hideFields(toolName, body, map[string]any{}); err == nil {
				writeRPCBody(w, resp.StatusCode, body)
				return
			}
		}
		problem.WriteStatus(w, http.StatusBadGateway, "upstream_error", "Bad Gateway", "The upstream MCP server returned an error.")
		return
	}

	if request.IsNotification() {
		eventType := "mcp.lifecycle.accepted"
		if toolName != "" {
			eventType = "mcp.tool.accepted"
		}
		if err := s.record(ctx, eventType, principal, map[string]any{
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
		recordFailure("invalid_response")
		s.logger.WarnContext(ctx, "upstream returned invalid JSON-RPC response", "agent_id", principal.Agent.ID, "error", err)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid JSON-RPC response.")
		return
	}
	if request.Method == "tools/list" {
		body, err = filterToolList(body, func(offered []json.RawMessage) ([]json.RawMessage, error) {
			return s.visibleTools(ctx, principal, offered)
		})
		if err != nil {
			recordFailure("invalid_response")
			s.logger.WarnContext(ctx, "upstream returned an invalid tool list", "agent_id", principal.Agent.ID, "error", err)
			problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid tool list.")
			return
		}
	}
	if s.ApprovedTools != nil && (request.Method == "initialize" || request.Method == "server/discover") {
		if body, err = s.approveInstructions(ctx, principal, body); err != nil {
			recordFailure("invalid_response")
			s.logger.WarnContext(ctx, "upstream returned an invalid answer to a client that connects", "agent_id", principal.Agent.ID, "error", err)
			problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid result.")
			return
		}
	}
	record := map[string]any{"outcome": "allowed"}
	if body, err = s.hideFields(toolName, body, record); err != nil {
		recordFailure("invalid_response")
		s.logger.WarnContext(ctx, "the policy hides fields of a result that the gateway cannot read", "agent_id", principal.Agent.ID, "tool", toolName, "error", err)
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid result.")
		return
	}
	responseValue, err := guardrails.DecodeJSONValue(body)
	if err != nil {
		recordFailure("invalid_response")
		problem.WriteStatus(w, http.StatusBadGateway, "invalid_upstream_response", "Bad Gateway", "The upstream MCP server returned an invalid JSON-RPC response.")
		return
	}

	eventType := "mcp.lifecycle.completed"
	if toolName != "" {
		eventType = "mcp.tool.completed"
	}
	record["method"], record["tool"], record["status"] = request.Method, toolName, http.StatusOK
	record["request"] = s.requestTrace(request, toolName, arguments)
	record["response"] = s.deps.Redactor.Scrub(responseValue)
	if err := s.record(ctx, eventType, principal, record); err != nil {
		outcome = "audit_failed"
		s.logger.ErrorContext(ctx, "failed to persist audit event", "event_type", eventType, "error", err)
		problem.WriteStatus(w, http.StatusInternalServerError, "audit_failed", "Internal Server Error", "The request could not be audited.")
		return
	}

	if sessionID := resp.Header.Get(headerSessionID); sessionID != "" {
		w.Header().Set(headerSessionID, s.sessions.sign(sessionID, principal.Claims.SessionID))
	}
	writeRPCBody(w, http.StatusOK, body)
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

func (s *proxy) requestTrace(request *guardrails.RPCRequest, toolName string, arguments map[string]any) map[string]any {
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

func (s *proxy) redactedArguments(toolName string, arguments map[string]any) map[string]any {
	rules := make([]guardrails.RedactionRule, 0)
	if tool, ok := s.Policy.Tool(toolName); ok {
		for _, rule := range tool.Redaction {
			rules = append(rules, guardrails.RedactionRule{Argument: rule.Argument, Strategy: rule.Strategy})
		}
	}
	return s.deps.Redactor.RedactArguments(arguments, rules)
}

// hideFields takes the fields out of the result of a tool that the policy hides, and
// adds to the audit record what it did. In trial mode, it only says what it would do.
func (s *proxy) hideFields(toolName string, body []byte, record map[string]any) ([]byte, error) {
	tool, _ := s.Policy.Tool(toolName)
	if len(tool.HideInResult) == 0 {
		return body, nil
	}
	rules := make([]guardrails.HideRule, 0, len(tool.HideInResult))
	for _, rule := range tool.HideInResult {
		rules = append(rules, guardrails.HideRule{Field: rule.Field, Strategy: rule.Strategy})
	}
	filtered, hidden, err := s.deps.Redactor.HideInResponse(body, rules)
	if s.TrialMode {
		record["would_hide_fields"] = hidden.Fields
		if hidden.Withheld != "" || err != nil {
			record["would_withhold"] = cmp.Or(hidden.Withheld, "result_invalid")
		}
		return body, nil
	}
	if err != nil {
		return nil, err
	}
	record["hidden_fields"] = hidden.Fields
	if hidden.Withheld != "" {
		record["outcome"], record["reason"] = "withheld", hidden.Withheld
	}
	return filtered, nil
}

// record adds the session to an audit record, so that somebody who looks into an
// incident finds everything that the session did.
func (s *proxy) record(ctx context.Context, eventType string, principal policy.Principal, traceData map[string]any) error {
	traceData["client_id"] = principal.Claims.ClientID
	traceData["session_id"] = principal.Claims.SessionID
	if s.Name != "" {
		traceData["server"] = s.Name
	}
	if registration := principal.Registration; registration != nil {
		traceData["agent_status"] = string(registration.Status)
		traceData["agent_version"] = registration.Version
		traceData["agent_image_digest"] = registration.ImageDigest
		traceData["agent_owner"] = registration.Owner
		traceData["agent_environment"] = registration.Environment
		traceData["agent_attestation"] = principal.Attestation
	}
	return s.deps.Audit.Record(ctx, eventType, principal.Agent.ID, traceData)
}

func (s *proxy) recordBestEffort(ctx context.Context, eventType string, principal policy.Principal, traceData map[string]any) {
	if err := s.record(ctx, eventType, principal, traceData); err != nil {
		s.logger.ErrorContext(ctx, "failed to record security audit event", "event_type", eventType, "error", err)
	}
}
