package oauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

const (
	testClientID   = "support-triage-client"
	testRedirect   = "https://client.example.test/callback?existing=1"
	testIssuer     = "https://gateway.example.test"
	testAudience   = "https://gateway.example.test/mcp"
	testAgentID    = "support-triage"
	testAgentSub   = "agent:support-triage"
	testVerifier   = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testSeedByte   = byte(0x5a)
	testTTLCode    = 5 * time.Minute
	testTTLAccess  = 15 * time.Minute
	testTTLRefresh = 24 * time.Hour
)

type testCatalog struct {
	mu      sync.RWMutex
	entries map[string]agentEntry
}

type agentEntry struct {
	subject string
	scopes  []string
}

func newTestCatalog() *testCatalog {
	return &testCatalog{entries: map[string]agentEntry{
		testAgentID: {subject: testAgentSub, scopes: []string{"mcp:tools:read", "mcp:tools:call"}},
	}}
}

func (c *testCatalog) AgentForToken(agentID string) (string, []string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[agentID]
	if !ok {
		return "", nil, false
	}
	scopes := make([]string, len(entry.scopes))
	copy(scopes, entry.scopes)
	return entry.subject, scopes, true
}

func (c *testCatalog) set(agentID, subject string, scopes []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[agentID] = agentEntry{subject: subject, scopes: scopes}
}

func (c *testCatalog) remove(agentID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, agentID)
}

type auditEvent struct {
	eventType string
	agentID   string
	trace     any
}

type recordingAuditor struct {
	mu     sync.Mutex
	events []auditEvent
	err    error
}

func (a *recordingAuditor) Record(_ context.Context, eventType, agentID string, trace any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, auditEvent{eventType: eventType, agentID: agentID, trace: trace})
	return nil
}

func (a *recordingAuditor) eventsByType(eventType string) []auditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []auditEvent
	for _, event := range a.events {
		if event.eventType == eventType {
			out = append(out, event)
		}
	}
	return out
}

type testEnv struct {
	svc            *Service
	store          *memory.Store
	jwt            *JWTManager
	auditor        *recordingAuditor
	catalog        *testCatalog
	metrics        *observability.Metrics
	exporter       *tracetest.InMemoryExporter
	tracerProvider *sdktrace.TracerProvider
	now            time.Time
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWithClient(t, defaultClient())
}

func newTestEnvWithClient(t *testing.T, client store.Client) *testEnv {
	t.Helper()
	env := &testEnv{
		store:   memory.New(),
		auditor: &recordingAuditor{},
		catalog: newTestCatalog(),
		now:     time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
	}
	jwtManager, err := NewJWTManager(testIssuer, bytes.Repeat([]byte{testSeedByte}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}
	env.jwt = jwtManager
	exporter := tracetest.NewInMemoryExporter()
	tracerProvider, tracerErr := observability.NewTracerProvider(context.Background(),
		observability.TracingConfig{ServiceName: "oauth-test", Environment: "test"},
		observability.WithSpanExporter(exporter),
	)
	if tracerErr != nil {
		t.Fatalf("NewTracerProvider() error = %v", tracerErr)
	}
	t.Cleanup(func() {
		if shutdownErr := tracerProvider.Shutdown(context.Background()); shutdownErr != nil {
			t.Logf("tracer provider shutdown error: %v", shutdownErr)
		}
	})
	env.tracerProvider = tracerProvider
	env.exporter = exporter
	env.metrics = observability.NewMetrics()
	telemetry := observability.NewTelemetry(env.metrics, observability.NewTracer(tracerProvider, "oauth-test"), discardLogger())
	svc, err := NewService(ServiceConfig{
		Issuer:          testIssuer,
		AccessTokenTTL:  testTTLAccess,
		RefreshTokenTTL: testTTLRefresh,
		AuthCodeTTL:     testTTLCode,
	}, ServiceDependencies{
		Store:     env.store,
		Resources: []Resource{{Address: testAudience, Agents: env.catalog}},
		JWT:       jwtManager,
		Approvers: newTestApprovers(t),
		Auditor:   env.auditor,
		Logger:    discardLogger(),
		Telemetry: telemetry,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	svc.now = func() time.Time { return env.now }
	env.svc = svc
	if err := env.store.CreateClient(context.Background(), client); err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	return env
}

func defaultClient() store.Client {
	return store.Client{
		ID:               testClientID,
		Name:             "Support triage client",
		AgentID:          testAgentID,
		RedirectURIs:     []string{testRedirect, "https://client.example.test/other"},
		AllowedAudiences: []string{testAudience},
		AllowedScopes:    []string{"mcp:tools:read", "mcp:tools:call"},
		Enabled:          true,
	}
}

func validAuthorizeRequest() AuthorizeRequest {
	return AuthorizeRequest{
		ResponseType:        "code",
		ClientID:            testClientID,
		RedirectURI:         testRedirect,
		Scope:               "mcp:tools:read mcp:tools:call",
		State:               "state-123",
		CodeChallenge:       S256Challenge(testVerifier),
		CodeChallengeMethod: "S256",
		Resource:            testAudience,
		Username:            testApprover,
		Password:            testApproverPassword,
	}
}

func requireOAuthError(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want OAuthError %q", wantCode)
	}
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) {
		t.Fatalf("error = %T %v, want *OAuthError %q", err, err, wantCode)
	}
	if oauthErr.Code != wantCode {
		t.Fatalf("OAuthError.Code = %q, want %q (description: %s)", oauthErr.Code, wantCode, oauthErr.Description)
	}
}

func mustAuthorize(t *testing.T, env *testEnv, req AuthorizeRequest) AuthorizeResult {
	t.Helper()
	result, err := env.svc.Authorize(context.Background(), req)
	if err != nil {
		t.Fatalf("Authorize() error = %v", err)
	}
	return result
}

func exchangeRequest(code string) TokenRequest {
	return TokenRequest{
		GrantType:    "authorization_code",
		Code:         code,
		RedirectURI:  testRedirect,
		Client:       ClientCredentials{ID: testClientID},
		CodeVerifier: testVerifier,
		Resource:     testAudience,
	}
}

func mustExchange(t *testing.T, env *testEnv, code string) TokenResponse {
	t.Helper()
	response, err := env.svc.Token(context.Background(), exchangeRequest(code))
	if err != nil {
		t.Fatalf("Token(authorization_code) error = %v", err)
	}
	return response
}

func mustIssueTokens(t *testing.T, env *testEnv) TokenResponse {
	t.Helper()
	result := mustAuthorize(t, env, validAuthorizeRequest())
	return mustExchange(t, env, result.Code)
}

func refreshRequest(refreshToken string) TokenRequest {
	return TokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: refreshToken,
		Client:       ClientCredentials{ID: testClientID},
	}
}

func codeFromRedirect(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse redirect URL: %v", err)
	}
	code := parsed.Query().Get("code")
	if code == "" {
		t.Fatalf("redirect URL %q has no code", raw)
	}
	return code
}

type failingAuditor struct{}

func (failingAuditor) Record(context.Context, string, string, any) error {
	return errors.New("audit backend down")
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("random source failed")
}
