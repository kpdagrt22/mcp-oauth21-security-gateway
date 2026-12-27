package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

const (
	mcpTestIssuer   = "https://gateway.example.test"
	mcpTestAudience = "https://gateway.example.test/mcp"
)

type capturedUpstreamRequest struct {
	authorization string
	contentType   string
	traceparent   string
	header        http.Header
	body          string
}

type upstreamCapture struct {
	mu       sync.Mutex
	requests []capturedUpstreamRequest
}

func (c *upstreamCapture) add(r *http.Request, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests = append(c.requests, capturedUpstreamRequest{
		authorization: r.Header.Get("Authorization"),
		contentType:   r.Header.Get("Content-Type"),
		traceparent:   r.Header.Get("traceparent"),
		header:        r.Header.Clone(),
		body:          string(body),
	})
}

func (c *upstreamCapture) all() []capturedUpstreamRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]capturedUpstreamRequest, len(c.requests))
	copy(out, c.requests)
	return out
}

type captureStore struct {
	*memory.Store
	mu         sync.Mutex
	events     []store.AuditEvent
	failAppend bool
}

func (s *captureStore) AppendAuditEvents(ctx context.Context, events ...store.AuditEvent) error {
	s.mu.Lock()
	fail := s.failAppend
	for _, event := range events {
		if fail {
			break
		}
		copied := event
		copied.WrappedDEK = append([]byte(nil), event.WrappedDEK...)
		copied.Nonce = append([]byte(nil), event.Nonce...)
		copied.Ciphertext = append([]byte(nil), event.Ciphertext...)
		s.events = append(s.events, copied)
	}
	s.mu.Unlock()
	if fail {
		return errors.New("audit append failed")
	}
	return s.Store.AppendAuditEvents(ctx, events...)
}

func (s *captureStore) setFailAppend(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failAppend = fail
}

func (s *captureStore) auditEvents() []store.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.AuditEvent, len(s.events))
	copy(out, s.events)
	return out
}

type mcpTestEnv struct {
	server         *Server
	store          *captureStore
	audit          *audit.Recorder
	jwt            *oauth.JWTManager
	policy         *policy.Policy
	limiter        *guardrails.Limiter
	metrics        *observability.Metrics
	telemetry      *observability.Telemetry
	exporter       *tracetest.InMemoryExporter
	tracerProvider *sdktrace.TracerProvider
	now            time.Time
	upstream       *upstreamCapture
	upstreamURL    *url.URL
}

func defaultUpstreamResponse(w http.ResponseWriter, body []byte) {
	var request struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(request.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"ok"}]}}`, request.ID)
}

func newMCPTestEnv(t *testing.T, policyJSON []byte, maxBytes int64, upstreamHandler func(http.ResponseWriter, []byte)) *mcpTestEnv {
	t.Helper()
	pol, err := policy.LoadFile("../../configs/policy.example.json")
	if policyJSON != nil {
		pol, err = policy.Load(policyJSON)
	}
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}

	exporter := tracetest.NewInMemoryExporter()
	tracerProvider, err := observability.NewTracerProvider(context.Background(),
		observability.TracingConfig{ServiceName: "gateway-test", Environment: "test"},
		observability.WithSpanExporter(exporter),
	)
	if err != nil {
		t.Fatalf("NewTracerProvider() error = %v", err)
	}
	t.Cleanup(func() {
		if shutdownErr := tracerProvider.Shutdown(context.Background()); shutdownErr != nil {
			t.Logf("tracer provider shutdown error: %v", shutdownErr)
		}
	})
	metrics := observability.NewMetrics()
	telemetry := observability.NewTelemetry(metrics, observability.NewTracer(tracerProvider, "gateway-test"), discardLogger())
	pol.WithTelemetry(telemetry)

	capture := &upstreamCapture{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		capture.add(r, body)
		if upstreamHandler != nil {
			upstreamHandler(w, body)
			return
		}
		defaultUpstreamResponse(w, body)
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("url.Parse(upstream) error = %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	seed := bytes.Repeat([]byte{0x61}, ed25519.SeedSize)
	jwtManager, err := oauth.NewJWTManager(mcpTestIssuer, seed)
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}

	authedStore := &captureStore{Store: memory.New()}
	if err := authedStore.CreateRefreshToken(context.Background(), store.RefreshToken{
		TokenHash: bytes.Repeat([]byte{0x64}, 32),
		FamilyID:  "family-1",
		ClientID:  "support-triage-client",
		AgentID:   "support-triage",
		Subject:   "agent:support-triage",
		Audience:  mcpTestAudience,
		Scopes:    []string{"mcp:tools:read", "mcp:tools:call"},
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateRefreshToken() error = %v", err)
	}

	keyWrapper, err := envelope.NewAESGCMKeyWrapper("test-key", bytes.Repeat([]byte{0x62}, envelope.DEKSize))
	if err != nil {
		t.Fatalf("NewAESGCMKeyWrapper() error = %v", err)
	}
	encryptor, err := envelope.NewEncryptor(keyWrapper)
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	recorder, err := audit.NewRecorder(authedStore, encryptor, audit.WithTelemetry(telemetry))
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	redactor, err := guardrails.NewRedactor(bytes.Repeat([]byte{0x63}, 32))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	decoder, err := guardrails.NewJSONRPCDecoder(maxBytes)
	if err != nil {
		t.Fatalf("NewJSONRPCDecoder() error = %v", err)
	}
	limiter := guardrails.NewLimiter(nil, discardLogger())
	authenticator, err := policy.NewAuthenticator(pol, jwtManager, authedStore, mcpTestAudience)
	if err != nil {
		t.Fatalf("NewAuthenticator() error = %v", err)
	}
	authenticator.WithTelemetry(telemetry)

	deps := Dependencies{
		MCPServers:     []MCPServer{{Address: mcpTestAudience, Policy: pol, Auth: authenticator, URL: upstreamURL}},
		Decoder:        decoder,
		Limiter:        limiter,
		Redactor:       redactor,
		Audit:          recorder,
		Store:          authedStore,
		UpstreamClient: NewUpstreamHTTPClient(2 * time.Second),
		Telemetry:      telemetry,
	}
	return &mcpTestEnv{
		server:         New(config.Defaults(), discardLogger(), deps),
		store:          authedStore,
		audit:          recorder,
		jwt:            jwtManager,
		policy:         pol,
		limiter:        limiter,
		metrics:        metrics,
		telemetry:      telemetry,
		exporter:       exporter,
		tracerProvider: tracerProvider,
		now:            now,
		upstream:       capture,
		upstreamURL:    upstreamURL,
	}
}

// proxy returns the one of the only MCP server.
func (e *mcpTestEnv) proxy() *proxy { return e.server.proxies[0] }

func (e *mcpTestEnv) token(t *testing.T, mutate func(*oauth.Claims)) string {
	t.Helper()
	claims := oauth.Claims{
		Issuer:    mcpTestIssuer,
		Subject:   "agent:support-triage",
		Audience:  mcpTestAudience,
		ExpiresAt: e.now.Add(10 * time.Minute).Unix(),
		IssuedAt:  e.now.Unix(),
		JWTID:     "jti-1",
		Scope:     "mcp:tools:read mcp:tools:call",
		AgentID:   "support-triage",
		SessionID: "family-1",
		ClientID:  "support-triage-client",
	}
	if mutate != nil {
		mutate(&claims)
	}
	signed, err := e.jwt.SignAccessToken(claims)
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}
	return signed
}

func (e *mcpTestEnv) post(t *testing.T, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.server.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *mcpTestEnv) decryptedEvents(t *testing.T) []map[string]any {
	t.Helper()
	stored := e.store.auditEvents()
	out := make([]map[string]any, 0, len(stored))
	for _, event := range stored {
		plaintext, err := e.audit.Decrypt(context.Background(), event)
		if err != nil {
			t.Fatalf("audit.Decrypt() error = %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(plaintext, &payload); err != nil {
			t.Fatalf("json.Unmarshal(audit plaintext) error = %v", err)
		}
		out = append(out, payload)
	}
	return out
}

func (e *mcpTestEnv) eventsByType(t *testing.T, eventType string) []map[string]any {
	t.Helper()
	var matching []map[string]any
	for _, payload := range e.decryptedEvents(t) {
		if payload["event_type"] == eventType {
			matching = append(matching, payload)
		}
	}
	return matching
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return string(data)
}

func rpcBody(t *testing.T, id any, method string, params any) string {
	t.Helper()
	payload := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		payload["id"] = id
	}
	if params != nil {
		payload["params"] = params
	}
	return mustJSON(t, payload)
}

func toolCallBody(t *testing.T, id any, tool string, args map[string]any) string {
	t.Helper()
	return rpcBody(t, id, "tools/call", map[string]any{"name": tool, "arguments": args})
}

func decodeProblemBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json; body=%q", got, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode Problem: %v; body=%q", err, rec.Body.String())
	}
	return payload
}

func TestNewUpstreamHTTPClientEnforcesTLS12(t *testing.T) {
	t.Parallel()
	client := NewUpstreamHTTPClient(3 * time.Second)
	if client.Timeout != 3*time.Second {
		t.Errorf("Timeout = %s, want 3s", client.Timeout)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport type = %T, want *http.Transport", client.Transport)
	}
	if transport.TLSClientConfig == nil {
		t.Fatal("TLSClientConfig = nil, want MinVersion TLS 1.2")
	}
	if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS MinVersion = %x, want TLS 1.2 (%x)", transport.TLSClientConfig.MinVersion, tls.VersionTLS12)
	}
	if transport.TLSClientConfig.InsecureSkipVerify {
		t.Error("InsecureSkipVerify = true, want false")
	}
	req, err := http.NewRequest(http.MethodPost, mcpTestAudience, nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	if err := client.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("CheckRedirect() error = %v, want http.ErrUseLastResponse", err)
	}
}

func TestMCPLifecycleMethodsAllowed(t *testing.T) {
	t.Parallel()

	methods := []struct {
		method       string
		params       any
		withID       bool
		wantStatus   int
		wantAuditKey string
	}{
		{method: "initialize", params: map[string]any{"clientInfo": map[string]any{"email": "alice@example.com"}}, withID: true, wantStatus: http.StatusOK, wantAuditKey: "mcp.lifecycle.completed"},
		{method: "ping", withID: true, wantStatus: http.StatusOK, wantAuditKey: "mcp.lifecycle.completed"},
		{method: "tools/list", withID: true, wantStatus: http.StatusOK, wantAuditKey: "mcp.lifecycle.completed"},
		{method: "notifications/initialized", withID: false, wantStatus: http.StatusAccepted, wantAuditKey: "mcp.lifecycle.accepted"},
	}

	for _, test := range methods {
		t.Run(test.method, func(t *testing.T) {
			t.Parallel()
			env := newMCPTestEnv(t, nil, 4096, nil)
			token := env.token(t, nil)
			var id any
			if test.withID {
				id = "req-1"
			}
			body := rpcBody(t, id, test.method, test.params)
			rec := env.post(t, token, body)

			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, test.wantStatus, rec.Body.String())
			}
			calls := env.upstream.all()
			if len(calls) != 1 {
				t.Fatalf("upstream calls = %d, want 1", len(calls))
			}
			if calls[0].authorization != "" {
				t.Errorf("upstream received Authorization header %q; client token must not be forwarded", calls[0].authorization)
			}
			if calls[0].body != body || calls[0].contentType != "application/json" {
				t.Errorf("upstream request = %+v", calls[0])
			}
			events := env.eventsByType(t, test.wantAuditKey)
			if len(events) != 1 {
				t.Fatalf("%s audit events = %d, want 1", test.wantAuditKey, len(events))
			}
			trace := events[0]["trace"].(map[string]any)
			if trace["method"] != test.method || trace["outcome"] != "allowed" && trace["outcome"] != "accepted" {
				t.Errorf("audit trace = %+v", trace)
			}
			plaintext := mustJSON(t, events[0])
			if strings.Contains(plaintext, token) {
				t.Error("decrypted audit trace contains bearer token")
			}
			if test.method == "initialize" {
				if strings.Contains(plaintext, "alice@example.com") {
					t.Error("initialize params were not PII-redacted in audit trace")
				}
				requireAuditContains(t, plaintext, "[REDACTED:email]")
			}
		})
	}
}

func TestMCPServesOnlyTools(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, nil)
	token := env.token(t, nil)
	for _, method := range []string{
		"resources/list", "resources/read", "resources/subscribe", "resources/templates/list",
		"prompts/list", "prompts/get", "completion/complete", "logging/setLevel", "Tools/call",
	} {
		if rec := env.post(t, token, rpcBody(t, 1, method, nil)); rec.Code != http.StatusForbidden {
			t.Errorf("%s = %d, want 403", method, rec.Code)
		}
	}
	if calls := env.upstream.all(); len(calls) != 0 {
		t.Errorf("the MCP server got %d refused requests", len(calls))
	}
}

func TestMCPUnknownMethodDeniedAndAudited(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, nil)
	token := env.token(t, nil)
	body := rpcBody(t, 7, "admin/exec", map[string]any{"email": "alice@example.com", "shell": "id"})

	rec := env.post(t, token, body)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	payload := decodeProblemBody(t, rec)
	if payload["error"] != "method_denied" || payload["status"] != float64(http.StatusForbidden) {
		t.Errorf("problem payload = %+v", payload)
	}
	if len(env.upstream.all()) != 0 {
		t.Fatal("unknown JSON-RPC method was forwarded to upstream")
	}

	events := env.eventsByType(t, "mcp.method.denied")
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1 mcp.method.denied event", len(events))
	}
	trace := events[0]["trace"].(map[string]any)
	if trace["method"] != "admin/exec" || trace["outcome"] != "denied" || trace["reason"] != "method_not_allowlisted" {
		t.Errorf("audit trace = %+v", trace)
	}
	params := trace["params"].(map[string]any)
	if params["email"] != "[REDACTED:email]" {
		t.Errorf("audited params not scrubbed: %+v", params)
	}
	plaintext := mustJSON(t, events[0])
	if strings.Contains(plaintext, "alice@example.com") {
		t.Error("decrypted audit trace contains raw email")
	}
	for _, stored := range env.store.auditEvents() {
		if bytes.Contains(stored.Ciphertext, []byte("alice@example.com")) || bytes.Contains(stored.Ciphertext, []byte("admin/exec")) {
			t.Error("stored audit ciphertext contains plaintext request data")
		}
	}
}

func requireAuditContains(t *testing.T, value, needle string) {
	t.Helper()
	if !strings.Contains(value, needle) {
		t.Errorf("value %q does not contain %q", value, needle)
	}
}

func TestMCPToolsCallAllowedRedactsTraceButForwardsOriginal(t *testing.T) {
	t.Parallel()
	upstreamResponse := func(w http.ResponseWriter, body []byte) {
		var request struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.Unmarshal(body, &request)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"Customer alice@example.com +1 415-555-2671 card 4111 1111 1111 1111"}]}}`, request.ID)
	}
	env := newMCPTestEnv(t, nil, 4096, upstreamResponse)
	token := env.token(t, nil)
	arguments := map[string]any{
		"tenant": "acme-dev",
		"customer": map[string]any{
			"email": "alice@example.com",
			"phone": "+1 415-555-2671",
		},
		"internal_notes": "secret note",
		"card":           "4111 1111 1111 1111",
	}
	body := toolCallBody(t, 1, "tickets.read", arguments)

	rec := env.post(t, token, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "alice@example.com") {
		t.Error("upstream response was unexpectedly mutated before returning to client")
	}
	var rpcResponse map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResponse); err != nil || rpcResponse["jsonrpc"] != "2.0" {
		t.Fatalf("invalid JSON-RPC response returned: %q, %v", rec.Body.String(), err)
	}

	calls := env.upstream.all()
	if len(calls) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(calls))
	}
	upstreamBody := calls[0].body
	for _, raw := range []string{"alice@example.com", "secret note", "4111 1111 1111 1111"} {
		if !strings.Contains(upstreamBody, raw) {
			t.Errorf("upstream body was mutated: missing raw %q in %s", raw, upstreamBody)
		}
	}
	if calls[0].authorization != "" {
		t.Errorf("upstream received Authorization header %q", calls[0].authorization)
	}

	events := env.eventsByType(t, "mcp.tool.completed")
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	trace := events[0]["trace"].(map[string]any)
	requestTrace := trace["request"].(map[string]any)
	argumentsTrace := requestTrace["arguments"].(map[string]any)
	customer := argumentsTrace["customer"].(map[string]any)
	if customer["email"] != "****.com" {
		t.Errorf("masked argument email = %v, want ****.com", customer["email"])
	}
	if argumentsTrace["internal_notes"] != nil {
		t.Errorf("removed argument still present: %v", argumentsTrace["internal_notes"])
	}
	if customer["phone"] != "[REDACTED:phone]" {
		t.Errorf("scrubbed argument phone = %v", customer["phone"])
	}
	if argumentsTrace["card"] != "[REDACTED:card]" {
		t.Errorf("scrubbed argument card = %v", argumentsTrace["card"])
	}
	responseTrace := mustJSON(t, trace["response"])
	for _, raw := range []string{"alice@example.com", "415-555-2671", "4111 1111 1111 1111"} {
		if strings.Contains(responseTrace, raw) {
			t.Errorf("response audit trace contains raw PII %q: %s", raw, responseTrace)
		}
	}
	for _, replacement := range []string{"[REDACTED:email]", "[REDACTED:phone]", "[REDACTED:card]"} {
		requireAuditContains(t, responseTrace, replacement)
	}
	plaintext := mustJSON(t, events[0])
	for _, raw := range []string{"alice@example.com", "secret note", "4111 1111 1111 1111", token} {
		if strings.Contains(plaintext, raw) {
			t.Errorf("decrypted audit trace contains raw sensitive value %q", raw)
		}
	}
	for _, stored := range env.store.auditEvents() {
		if bytes.Contains(stored.Ciphertext, []byte("alice@example.com")) || bytes.Contains(stored.Ciphertext, []byte("secret note")) {
			t.Error("stored audit ciphertext contains plaintext PII")
		}
	}
}

func TestMCPToolsCallPolicyDenied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		tool       string
		arguments  map[string]any
		wantReason string
		wantRule   string
	}{
		{
			name: "explicit deny overrides allow",
			tool: "tickets.update",
			arguments: map[string]any{
				"tenant": "acme-dev", "priority": "critical", "customer": map[string]any{"email": "alice@example.com"},
			},
			wantReason: "explicit_deny",
			wantRule:   "deny-critical-priority-for-support",
		},
		{
			name: "unknown tool denied",
			tool: "unknown.tool",
			arguments: map[string]any{
				"email": "bob@example.com",
			},
			wantReason: "tool_not_found",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newMCPTestEnv(t, nil, 4096, nil)
			token := env.token(t, nil)
			rec := env.post(t, token, toolCallBody(t, 2, test.tool, test.arguments))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
			}
			payload := decodeProblemBody(t, rec)
			if payload["error"] != "tool_denied" {
				t.Errorf("problem payload = %+v", payload)
			}
			if len(env.upstream.all()) != 0 {
				t.Fatal("denied tool call reached upstream")
			}
			events := env.eventsByType(t, "mcp.tool.denied")
			if len(events) != 1 {
				t.Fatalf("denied audit events = %d, want 1", len(events))
			}
			trace := events[0]["trace"].(map[string]any)
			if trace["reason"] != test.wantReason || trace["tool"] != test.tool || trace["outcome"] != "denied" {
				t.Errorf("audit trace = %+v", trace)
			}
			if test.wantRule != "" && trace["rule_id"] != test.wantRule {
				t.Errorf("audit rule_id = %v, want %q", trace["rule_id"], test.wantRule)
			}
			plaintext := mustJSON(t, events[0])
			if strings.Contains(plaintext, "alice@example.com") || strings.Contains(plaintext, "bob@example.com") {
				t.Error("denied audit trace contains raw argument PII")
			}
		})
	}
}

func TestMCPToolRateLimit(t *testing.T) {
	t.Parallel()
	policyJSON := []byte(`{
		"version": "1.0",
		"agents": [{
			"id": "support-triage",
			"subject": "agent:support-triage",
			"scopes": ["mcp:tools:read", "mcp:tools:call"],
			"roles": ["support-agent"]
		}],
		"tools": {
			"tickets.read": {
				"requiredScopes": ["mcp:tools:read"],
				"rules": [{"id": "allow-support", "effect": "allow", "roles": ["support-agent"]}],
				"rateLimit": {"requests": 1, "windowSeconds": 60, "scope": "agent"}
			}
		}
	}`)
	env := newMCPTestEnv(t, policyJSON, 4096, nil)
	token := env.token(t, nil)
	body := toolCallBody(t, 3, "tickets.read", map[string]any{"tenant": "acme-dev"})

	first := env.post(t, token, body)
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200; body=%q", first.Code, first.Body.String())
	}
	second := env.post(t, token, body)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429; body=%q", second.Code, second.Body.String())
	}
	payload := decodeProblemBody(t, second)
	if payload["error"] != "rate_limited" {
		t.Errorf("problem payload = %+v", payload)
	}
	retryAfter, err := strconv.Atoi(second.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 {
		t.Errorf("Retry-After = %q, want integer >= 1", second.Header().Get("Retry-After"))
	}
	if len(env.upstream.all()) != 1 {
		t.Fatalf("upstream calls = %d, want 1 (second call must be rate limited)", len(env.upstream.all()))
	}
	events := env.eventsByType(t, "mcp.tool.rate_limited")
	if len(events) != 1 {
		t.Fatalf("rate limit audit events = %d, want 1", len(events))
	}
	trace := events[0]["trace"].(map[string]any)
	if trace["outcome"] != "rate_limited" || trace["tool"] != "tickets.read" {
		t.Errorf("rate limit trace = %+v", trace)
	}
	if _, ok := trace["retry_after_seconds"].(float64); !ok {
		t.Errorf("retry_after_seconds missing or wrong type: %+v", trace["retry_after_seconds"])
	}
	if metricsBody := env.metricsText(t); !strings.Contains(metricsBody, `gateway_mcp_decisions_total{decision="rate_limited",server=""} 1`) {
		t.Errorf("metrics missing rate_limited decision:\n%s", metricsBody)
	}
}

func TestMCPBodyLimitAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("oversized request", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 256, nil)
		token := env.token(t, nil)
		body := rpcBody(t, 1, "ping", map[string]any{"pad": strings.Repeat("x", 400)})
		rec := env.post(t, token, body)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body=%q", rec.Code, rec.Body.String())
		}
		payload := decodeProblemBody(t, rec)
		if payload["error"] != "payload_too_large" {
			t.Errorf("problem payload = %+v", payload)
		}
		if len(env.upstream.all()) != 0 {
			t.Fatal("oversized body forwarded to upstream")
		}
	})

	invalidBodies := []struct {
		name string
		body string
	}{
		{name: "malformed JSON", body: `{"jsonrpc":`},
		{name: "wrong jsonrpc version", body: `{"jsonrpc":"1.0","id":1,"method":"ping"}`},
		{name: "unknown top-level field", body: `{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}`},
		{name: "null id", body: `{"jsonrpc":"2.0","id":null,"method":"ping"}`},
		{name: "tools call missing name", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`},
		{name: "tools call non-object arguments", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":[]}}`},
	}
	for _, test := range invalidBodies {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newMCPTestEnv(t, nil, 4096, nil)
			token := env.token(t, nil)
			rec := env.post(t, token, test.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%q", rec.Code, rec.Body.String())
			}
			payload := decodeProblemBody(t, rec)
			if payload["error"] != "invalid_jsonrpc" {
				t.Errorf("problem payload = %+v", payload)
			}
			if len(env.upstream.all()) != 0 {
				t.Fatal("invalid JSON-RPC request forwarded to upstream")
			}
		})
	}
}

func TestMCPAuthenticationRequired(t *testing.T) {
	t.Parallel()

	t.Run("missing bearer token", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, nil)
		rec := env.post(t, "", rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%q", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Error("WWW-Authenticate header missing")
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "invalid_token" {
			t.Errorf("problem payload = %+v", payload)
		}
		if len(env.upstream.all()) != 0 {
			t.Fatal("unauthenticated request reached upstream")
		}
	})

	t.Run("wrong audience", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, nil)
		token := env.token(t, func(claims *oauth.Claims) { claims.Audience = "https://other.example/mcp" })
		rec := env.post(t, token, rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%q", rec.Code, rec.Body.String())
		}
		if len(env.upstream.all()) != 0 {
			t.Fatal("wrong-audience token reached upstream")
		}
	})

	t.Run("revoked family", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, nil)
		token := env.token(t, nil)
		if err := env.store.RevokeTokenFamily(context.Background(), "family-1", env.now); err != nil {
			t.Fatalf("RevokeTokenFamily() error = %v", err)
		}
		rec := env.post(t, token, rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%q", rec.Code, rec.Body.String())
		}
		if len(env.upstream.all()) != 0 {
			t.Fatal("token from revoked family reached upstream")
		}
	})
}

func TestMCPUpstreamFailuresAndAuditFailures(t *testing.T) {
	t.Parallel()

	t.Run("upstream not configured", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, nil)
		env.proxy().URL = nil
		rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body=%q", rec.Code, rec.Body.String())
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "upstream_unavailable" {
			t.Errorf("problem payload = %+v", payload)
		}
	})

	t.Run("invalid JSON-RPC response", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":999,"result":{}}`))
		})
		rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%q", rec.Code, rec.Body.String())
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "invalid_upstream_response" {
			t.Errorf("problem payload = %+v", payload)
		}
	})

	t.Run("upstream HTTP error", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%q", rec.Code, rec.Body.String())
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "upstream_error" {
			t.Errorf("problem payload = %+v", payload)
		}
		if len(env.eventsByType(t, "mcp.upstream.error")) != 1 {
			t.Error("upstream error was not audited")
		}
	})

	t.Run("upstream response too large", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 256, func(w http.ResponseWriter, body []byte) {
			var request struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(body, &request)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"text":"%s"}}`, request.ID, strings.Repeat("x", 300))
		})
		rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("upstream timeout", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
			time.Sleep(150 * time.Millisecond)
			defaultUpstreamResponse(w, []byte(`{"id":1}`))
		})
		env.proxy().deps.UpstreamClient.Timeout = 30 * time.Millisecond
		rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusGatewayTimeout {
			t.Fatalf("status = %d, want 504; body=%q", rec.Code, rec.Body.String())
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "upstream_timeout" {
			t.Errorf("problem payload = %+v", payload)
		}
	})

	t.Run("audit persistence failure fails closed", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, nil)
		env.store.setFailAppend(true)
		rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "ping", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%q", rec.Code, rec.Body.String())
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "audit_failed" {
			t.Errorf("problem payload = %+v", payload)
		}
		if len(env.upstream.all()) != 1 {
			t.Errorf("upstream calls = %d, want 1", len(env.upstream.all()))
		}
	})

	t.Run("notification accepted", func(t *testing.T) {
		t.Parallel()
		env := newMCPTestEnv(t, nil, 4096, nil)
		rec := env.post(t, env.token(t, nil), toolCallBody(t, nil, "tickets.read", map[string]any{"tenant": "acme-dev"}))
		if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
			t.Fatalf("status = %d body=%q, want 202 empty body", rec.Code, rec.Body.String())
		}
		if len(env.eventsByType(t, "mcp.tool.accepted")) != 1 {
			t.Error("tool notification was not audited")
		}
	})

	t.Run("mcp unavailable without dependencies", func(t *testing.T) {
		t.Parallel()
		srv := New(config.Defaults(), discardLogger(), Dependencies{})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
		if payload := decodeProblemBody(t, rec); payload["error"] != "mcp_unavailable" {
			t.Errorf("problem payload = %+v", payload)
		}
	})
}

// The database fails while the MCP server works on the call. The agent gets an error,
// but the refund is done, so the log must have the call.
func TestMCPCallIsInTheLogIfItsRecordIsLost(t *testing.T) {
	t.Parallel()
	var env *mcpTestEnv
	env = newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, body []byte) {
		env.store.setFailAppend(true)
		defaultUpstreamResponse(w, body)
	})
	var log bytes.Buffer
	audit.WithLogger(slog.New(slog.NewJSONHandler(&log, nil)))(env.audit)

	rec := env.post(t, env.token(t, nil), toolCallBody(t, 1, "tickets.read", map[string]any{"tenant": "acme-dev"}))
	if payload := decodeProblemBody(t, rec); rec.Code != http.StatusInternalServerError || payload["error"] != "audit_failed" {
		t.Fatalf("status = %d, problem = %v, want 500 audit_failed", rec.Code, payload)
	}
	var line map[string]any
	if err := json.Unmarshal(log.Bytes(), &line); err != nil {
		t.Fatalf("want one log line, got %q: %v", log.String(), err)
	}
	for field, want := range map[string]any{
		"msg": "audit", "stored": false, "event_type": "mcp.tool.completed", "tool": "tickets.read", "outcome": "allowed",
		"agent_id": "support-triage", "client_id": "support-triage-client", "session_id": "family-1",
	} {
		if line[field] != want {
			t.Errorf("%s = %v, want %v", field, line[field], want)
		}
	}
	if strings.Contains(log.String(), "acme-dev") {
		t.Errorf("the log line contains an argument: %s", log.String())
	}
}

// The MCP server may have done the work already, so the call must be on record.
func TestMCPFailedCallIsRecorded(t *testing.T) {
	t.Parallel()
	answer := func(body string) func(http.ResponseWriter, context.CancelFunc) {
		return func(w http.ResponseWriter, _ context.CancelFunc) { _, _ = io.WriteString(w, body) }
	}
	for name, test := range map[string]struct {
		upstream func(w http.ResponseWriter, hangUp context.CancelFunc)
		reasons  string
	}{
		"the agent hangs up":  {func(_ http.ResponseWriter, hangUp context.CancelFunc) { hangUp() }, "error read_error invalid_response"},
		"no answer":           {func(http.ResponseWriter, context.CancelFunc) { panic(http.ErrAbortHandler) }, "error"},
		"answer is too large": {answer(strings.Repeat("x", 5000)), "response_too_large"},
		"answer is not JSON":  {answer("done"), "invalid_response"},
		"HTTP error":          {func(w http.ResponseWriter, _ context.CancelFunc) { w.WriteHeader(http.StatusInternalServerError) }, "http_error"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, hangUp := context.WithCancel(context.Background())
			defer hangUp()
			env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) { test.upstream(w, hangUp) })
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(toolCallBody(t, 1, "tickets.read", map[string]any{"tenant": "acme-dev"})))
			req.Header.Set("Authorization", "Bearer "+env.token(t, nil))
			env.server.Handler().ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))

			events := env.eventsByType(t, "mcp.upstream.error")
			if len(events) != 1 {
				t.Fatalf("audit records = %v, want one for the failed call", env.decryptedEvents(t))
			}
			trace := events[0]["trace"].(map[string]any)
			if reason, _ := trace["reason"].(string); trace["tool"] != "tickets.read" || !strings.Contains(test.reasons, reason) {
				t.Errorf("record = %v, want tickets.read with reason %s", trace, test.reasons)
			}
		})
	}
}

func TestMCPRedactsListFieldsButForwardsOriginal(t *testing.T) {
	t.Parallel()
	policyJSON := []byte(`{
		"version": "1.0",
		"agents": [{"id":"support-triage","subject":"agent:support-triage","scopes":["mcp:tools:read","mcp:tools:call"],"roles":["support-agent"]}],
		"tools": {"tickets.read": {
			"requiredScopes":["mcp:tools:read"],
			"rules":[{"id":"allow-support","effect":"allow","roles":["support-agent"]}],
			"redaction":[{"argument":"arguments.customers.notes","strategy":"remove"}]
		}}
	}`)
	env := newMCPTestEnv(t, policyJSON, 4096, nil)
	body := toolCallBody(t, 1, "tickets.read", map[string]any{
		"customers": []any{map[string]any{"notes": "internal-note-one", "name": "first"}, []any{map[string]any{"notes": "internal-note-two", "name": "second"}}},
	})
	rec := env.post(t, env.token(t, nil), body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body = %q", rec.Code, rec.Body.String())
	}
	calls := env.upstream.all()
	if len(calls) != 1 || calls[0].body != body {
		t.Fatalf("expected one unchanged upstream request; got %v", calls)
	}
	events := env.eventsByType(t, "mcp.tool.completed")
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	trace := events[0]["trace"].(map[string]any)
	request := trace["request"].(map[string]any)
	arguments := request["arguments"].(map[string]any)
	if got := mustJSON(t, arguments); got != `{"customers":[{"name":"first"},[{"name":"second"}]]}` {
		t.Errorf("audit arguments = %s; want nested note fields removed", got)
	}
}

func TestMCPToolsListShowsOnlyCallableTools(t *testing.T) {
	t.Parallel()

	const list = `{"jsonrpc":"2.0","id":1,"result":{"tools":[` +
		`{"name":"tickets.read","inputSchema":{"type":"object","maximum":12345678901234567890}},` +
		`{"name":"billing.refund","inputSchema":{"type":"object"}},` +
		`{"name":"not.in.policy","inputSchema":{"type":"object"}},` +
		`{"name":"tickets.update","inputSchema":{"type":"object"}}],` +
		`"nextCursor":"page-2","ttlMs":60000,"cacheScope":"public"}}`
	tests := []struct {
		name, contentType, response, scope string
		wantStatus                         int
		want                               string
	}{
		{"json", "application/json", list, "mcp:tools:read mcp:tools:call", http.StatusOK,
			`{"id":1,"jsonrpc":"2.0","result":{"cacheScope":"private","nextCursor":"page-2","tools":[` +
				`{"name":"tickets.read","inputSchema":{"type":"object","maximum":12345678901234567890}},` +
				`{"name":"tickets.update","inputSchema":{"type":"object"}}],"ttlMs":60000}}`},
		{"event stream", "text/event-stream", "data: " + list + "\n\n", "mcp:tools:call", http.StatusOK,
			`{"id":1,"jsonrpc":"2.0","result":{"cacheScope":"private","nextCursor":"page-2","tools":[` +
				`{"name":"tickets.update","inputSchema":{"type":"object"}}],"ttlMs":60000}}`},
		{"nothing left", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"billing.refund"}]}}`,
			"mcp:tools:read", http.StatusOK, `{"id":1,"jsonrpc":"2.0","result":{"tools":[]}}`},
		{"error", "application/json", `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"broken"}}`,
			"mcp:tools:read", http.StatusOK, `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"broken"}}`},
		{"tools is not a list", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"tools":{"name":"billing.refund"}}}`,
			"mcp:tools:read", http.StatusBadGateway, ""},
		{"tool without an object", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"tools":["billing.refund"]}}`,
			"mcp:tools:read", http.StatusBadGateway, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
				w.Header().Set("Content-Type", test.contentType)
				_, _ = io.WriteString(w, test.response)
			})
			token := env.token(t, func(claims *oauth.Claims) { claims.Scope = test.scope })
			rec := env.post(t, token, rpcBody(t, 1, "tools/list", nil))
			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, test.wantStatus, rec.Body.String())
			}
			if test.want != "" && rec.Body.String() != test.want {
				t.Errorf("body = %s\nwant   %s", rec.Body.String(), test.want)
			}
			if strings.Contains(rec.Body.String(), "billing.refund") {
				t.Error("the response names a tool that the agent may not call")
			}
		})
	}
}
