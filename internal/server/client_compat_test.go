package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func (e *mcpTestEnv) postWith(t *testing.T, body string, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	for name, values := range headers {
		req.Header[http.CanonicalHeaderKey(name)] = values
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token(t, nil))
	rec := httptest.NewRecorder()
	e.server.Handler().ServeHTTP(rec, req)
	return rec
}

func TestMCPEventStreamAndSession(t *testing.T) {
	t.Parallel()

	const response = `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`
	env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Mcp-Session-Id", "session-1")
		_, _ = w.Write([]byte("data:\n\ndata: " + response + "\n\n"))
	})
	body := toolCallBody(t, 1, "tickets.read", map[string]any{"tenant": "acme-dev"})
	session := env.proxy().sessions.sign("session-1", "family-1")
	rec := env.postWith(t, body, http.Header{
		"Mcp-Session-Id":       {session},
		"MCP-Protocol-Version": {"2026-07-28"},
		"Mcp-Method":           {"tools/call"},
		"Mcp-Name":             {"=?base64?dGlja2V0cy5yZWFk?="},
		"Mcp-Param-Tenant":     {"acme-dev"},
		"Cookie":               {"secret=1"},
		"X-Forwarded-For":      {"203.0.113.1"},
	})
	if rec.Code != http.StatusOK || rec.Body.String() != response {
		t.Fatalf("response = %d %q, want 200 %q", rec.Code, rec.Body.String(), response)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Mcp-Session-Id"); got != session {
		t.Errorf("Mcp-Session-Id = %q, want %q", got, session)
	}

	sent := env.upstream.all()[0].header
	for name, want := range map[string]string{
		"Accept":               "application/json, text/event-stream",
		"Mcp-Session-Id":       "session-1",
		"Mcp-Protocol-Version": "2026-07-28",
		"Mcp-Method":           "tools/call",
		"Mcp-Name":             "=?base64?dGlja2V0cy5yZWFk?=",
		"Mcp-Param-Tenant":     "acme-dev",
		"Authorization":        "",
		"Cookie":               "",
		"X-Forwarded-For":      "",
	} {
		if got := sent.Get(name); got != want {
			t.Errorf("upstream %s = %q, want %q", name, got, want)
		}
	}
	if events := env.eventsByType(t, "mcp.tool.completed"); len(events) != 1 {
		t.Errorf("completed audit events = %d, want 1", len(events))
	}
}

// An MCP server written in Go may ignore the letter case, and then uses the last of these.
func TestNamesInOtherLetterCaseAreNotForwarded(t *testing.T) {
	t.Parallel()
	for params, want := range map[string]int{
		`{"name":"tickets.read","arguments":{"tenant":"acme-dev"}}`:                                 http.StatusOK,
		`{"name":"tickets.read","arguments":{"tenant":"acme-dev"},"Name":"refunds.create"}`:         http.StatusBadRequest,
		`{"name":"tickets.read","arguments":{"tenant":"acme-dev"},"Arguments":{"tenant":"other"}}`:  http.StatusBadRequest,
		`{"name":"tickets.read","arguments":{"tenant":"acme-dev","Tenant":"other"}}`:                http.StatusForbidden,
		`{"name":"tickets.read","arguments":{"tenant":"acme-dev","ticket_id":"T-1","Ticket_ID":2}}`: http.StatusOK,
	} {
		env := newMCPTestEnv(t, nil, 4096, nil)
		rec := env.postWith(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}`, nil)
		if rec.Code != want {
			t.Errorf("%s = %d %s, want %d", params, rec.Code, rec.Body.String(), want)
		}
		if got := len(env.upstream.all()); (got == 1) != (want == http.StatusOK) {
			t.Errorf("%s: upstream requests = %d", params, got)
		}
	}
}

func TestMCPHeaderMismatchIsNotForwarded(t *testing.T) {
	t.Parallel()

	tests := map[string]http.Header{
		"method":           {"Mcp-Method": {"tools/list"}},
		"tool":             {"Mcp-Name": {"refunds.create"}},
		"encoded tool":     {"Mcp-Name": {"=?base64?cmVmdW5kcy5jcmVhdGU=?="}},
		"invalid base64":   {"Mcp-Name": {"=?base64?*?="}},
		"repeated name":    {"Mcp-Name": {"tickets.read", "refunds.create"}},
		"repeated param":   {"Mcp-Param-Tenant": {"acme-dev", "other"}},
		"repeated session": {"Mcp-Session-Id": {"a", "b"}},
	}
	for name, headers := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newMCPTestEnv(t, nil, 4096, nil)
			rec := env.postWith(t, toolCallBody(t, 5, "tickets.read", map[string]any{"tenant": "acme-dev"}), headers)
			var payload struct {
				ID    int `json:"id"`
				Error struct {
					Code int `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode %q: %v", rec.Body.String(), err)
			}
			if rec.Code != http.StatusBadRequest || payload.ID != 5 || payload.Error.Code != rpcHeaderMismatch {
				t.Fatalf("response = %d %+v, want 400 with code %d", rec.Code, payload, rpcHeaderMismatch)
			}
			if got := len(env.upstream.all()); got != 0 {
				t.Fatalf("upstream requests = %d, want 0", got)
			}
		})
	}
}

func TestMCPUpstreamProtocolErrors(t *testing.T) {
	t.Parallel()

	const sessionGone = `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Session not found"}}`
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
	}{
		{"session not found", http.StatusNotFound, sessionGone, http.StatusNotFound},
		{"unsupported version", http.StatusBadRequest, `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"Unsupported"}}`, http.StatusBadRequest},
		{"plain 404", http.StatusNotFound, "not found", http.StatusBadGateway},
		{"unauthorized", http.StatusUnauthorized, sessionGone, http.StatusBadGateway},
		{"server error", http.StatusInternalServerError, sessionGone, http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := newMCPTestEnv(t, nil, 4096, func(w http.ResponseWriter, _ []byte) {
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			rec := env.postWith(t, rpcBody(t, 1, "tools/list", nil), nil)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if passed := rec.Body.String() == tt.body; passed != (tt.wantStatus == tt.status) {
				t.Errorf("body = %q", rec.Body.String())
			}
			if events := env.eventsByType(t, "mcp.upstream.error"); len(events) != 1 {
				t.Errorf("upstream error audit events = %d, want 1", len(events))
			}
		})
	}
}

func TestMCPOrigin(t *testing.T) {
	t.Parallel()

	env := newMCPTestEnv(t, nil, 4096, nil)
	for origin, want := range map[string]int{
		strings.TrimSuffix(mcpTestAudience, "/mcp"): http.StatusOK,
		"https://evil.example":                      http.StatusForbidden,
		"null":                                      http.StatusForbidden,
	} {
		rec := env.postWith(t, rpcBody(t, 1, "ping", nil), http.Header{"Origin": {origin}})
		if rec.Code != want {
			t.Errorf("Origin %q: status = %d, want %d", origin, rec.Code, want)
		}
	}
	if got := len(env.upstream.all()); got != 1 {
		t.Errorf("upstream requests = %d, want 1", got)
	}
}

// The upstream server parses the original bytes, so a request that parsers read
// differently must not reach it.
func TestMCPAmbiguousRequestIsNotForwarded(t *testing.T) {
	t.Parallel()

	env := newMCPTestEnv(t, nil, 4096, nil)
	rec := env.postWith(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list","params":{"name":"billing.refund","arguments":{}}}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
	if got := len(env.upstream.all()); got != 0 {
		t.Errorf("upstream requests = %d, want 0", got)
	}
}
