package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func TestSessionBelongsToOneSignIn(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, body []byte) {
		w.Header().Set("Mcp-Session-Id", "session.1")
		defaultUpstreamResponse(w, body)
	})
	// Somebody else signs in and approves the same agent.
	if err := env.store.CreateRefreshToken(context.Background(), store.RefreshToken{
		TokenHash: bytes.Repeat([]byte{0x65}, 32), FamilyID: "family-2", ClientID: "support-triage-client",
		AgentID: "support-triage", Subject: "agent:support-triage", Audience: mcpTestAudience,
		Scopes: []string{"mcp:tools:read", "mcp:tools:call"}, CreatedAt: env.now, ExpiresAt: env.now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	mine := env.token(t, nil)
	refreshed := env.token(t, func(c *oauth.Claims) { c.JWTID = "jti-2" })
	other := env.token(t, func(c *oauth.Claims) { c.SessionID = "family-2" })

	newGateway := func(keys ...byte) *Server {
		deps := env.server.deps
		for _, key := range keys {
			deps.SessionKeys = append(deps.SessionKeys, bytes.Repeat([]byte{key}, 32))
		}
		return New(config.Defaults(), discardLogger(), deps)
	}
	send := func(gateway *Server, token, session, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		rec := httptest.NewRecorder()
		gateway.Handler().ServeHTTP(rec, req)
		return rec
	}
	first, second, otherKey := newGateway(1), newGateway(1), newGateway(2)
	replaced := newGateway(2, 1)
	call := toolCallBody(t, 7, "tickets.read", map[string]any{"tenant": "acme-dev"})

	session := send(first, mine, "", rpcBody(t, 1, "initialize", nil)).Header().Get("Mcp-Session-Id")
	if !strings.HasPrefix(session, "session.1.") {
		t.Fatalf("Mcp-Session-Id = %q, want session.1 with a signature", session)
	}
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"the same token":    send(first, mine, session, call),
		"a refreshed token": send(first, refreshed, session, call),
		"another gateway":   send(second, mine, session, call),
	} {
		if rec.Code != http.StatusOK || rec.Header().Get("Mcp-Session-Id") != session {
			t.Errorf("%s: %d, session %q, want 200 and the same session", name, rec.Code, rec.Header().Get("Mcp-Session-Id"))
		}
	}
	// A gateway with a new key accepts the ID, and answers with one from the new key.
	rec := send(replaced, mine, session, call)
	renewed := rec.Header().Get("Mcp-Session-Id")
	if rec.Code != http.StatusOK || !strings.HasPrefix(renewed, "session.1.") || renewed == session {
		t.Errorf("a gateway with a new key: %d, session %q, want 200 and a new signature", rec.Code, renewed)
	}
	if rec := send(otherKey, mine, renewed, call); rec.Code != http.StatusOK {
		t.Errorf("the new session ID without the old key: %d, want 200", rec.Code)
	}
	forwarded := env.upstream.all()
	for _, request := range forwarded[1:] {
		if got := request.header.Get("Mcp-Session-Id"); got != "session.1" {
			t.Errorf("the MCP server got the session %q, want its own ID", got)
		}
	}

	refused := map[string]*httptest.ResponseRecorder{
		"another sign-in":       send(first, other, session, call),
		"a list":                send(first, other, session, rpcBody(t, 7, "tools/list", nil)),
		"ID without signature":  send(first, mine, "session.1", call),
		"nothing but a dot":     send(first, mine, ".", call),
		"ID of another session": send(first, mine, "session.2"+strings.TrimPrefix(session, "session.1"), call),
		"changed signature":     send(first, mine, session+"A", call),
		"another key":           send(otherKey, mine, session, call),
	}
	for name, rec := range refused {
		if want := `{"error":{"code":-32001,"message":"Session not found"},"id":7,"jsonrpc":"2.0"}`; rec.Code != http.StatusNotFound || rec.Body.String() != want {
			t.Errorf("%s: %d %s, want 404 %s", name, rec.Code, rec.Body, want)
		}
	}
	if got := len(env.upstream.all()); got != len(forwarded) {
		t.Errorf("the MCP server got %d refused requests", got-len(forwarded))
	}
	if events := env.eventsByType(t, "mcp.session.refused"); len(events) != len(refused) {
		t.Errorf("%d audit records, want %d", len(events), len(refused))
	}
}

func TestSessionKeyIsRandomByDefault(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, nil)
	first := New(config.Defaults(), discardLogger(), env.server.deps)
	second := New(config.Defaults(), discardLogger(), env.server.deps)
	if first.proxies[0].sessions.sign("a", "b") == second.proxies[0].sessions.sign("a", "b") {
		t.Error("two gateways without a key use the same one")
	}
}
