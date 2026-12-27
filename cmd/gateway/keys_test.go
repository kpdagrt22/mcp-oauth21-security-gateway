package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestReplaceKeysWhileGatewaysRun replaces the signing key and the audit key, as the
// docs say. As in a rolling update, the gateways of two steps always run together, and
// a client reaches one or the other.
func TestReplaceKeysWhileGatewaysRun(t *testing.T) {
	key := func(value byte) string {
		return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
	}
	signing1, signing2, audit1, audit2 := key(1), key(2), key(3), key(4)
	steps := []struct {
		name                                         string
		signing, otherSigning, id, audit, otherAudit string
	}{
		{"before", signing1, "", "2025", audit1, ""},
		{"accept the new keys", signing1, signing2, "2025", audit1, "2026=" + audit2},
		{"use the new keys", signing2, signing1, "2026", audit2, "2025=" + audit1},
		{"forget the old signing key", signing2, "", "2026", audit2, "2025=" + audit1},
	}
	configure := func(step int) {
		t.Setenv("GATEWAY_JWT_PRIVATE_KEY", steps[step].signing)
		t.Setenv("GATEWAY_JWT_OTHER_KEYS", steps[step].otherSigning)
		t.Setenv("GATEWAY_TRACE_KEY_ID", steps[step].id)
		t.Setenv("GATEWAY_TRACE_KEK", steps[step].audit)
		t.Setenv("GATEWAY_TRACE_OTHER_KEYS", steps[step].otherAudit)
	}

	configure(0)
	gateway := startTestGatewayWith(t, map[string]string{"GATEWAY_TRACE_KEK": audit1})
	send := func(gateway *testGateway, tokens testTokens, session string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, gateway.url+"/mcp", strings.NewReader(
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"acme-dev"}}}`))
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+tokens.Access)
			if session != "" {
				req.Header.Set("Mcp-Session-Id", session)
			}
		}
		status, header, _ := gateway.send(req, err)
		return status, header.Get("Mcp-Session-Id")
	}
	call := func(gateway *testGateway, tokens testTokens, session string) string {
		t.Helper()
		status, session := send(gateway, tokens, session)
		if status != http.StatusOK {
			t.Fatalf("call = %d, want 200", status)
		}
		return session
	}
	refresh := func(gateway *testGateway, tokens testTokens) testTokens {
		t.Helper()
		status, refreshed := gateway.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}})
		if status != http.StatusOK {
			t.Fatalf("refresh = %d, want 200", status)
		}
		return refreshed
	}
	startNext := func() *testGateway {
		t.Helper()
		address := freeAddress(t)
		next := &testGateway{t: t, url: "http://" + address}
		next.start(address)
		return next
	}

	tokens := gateway.signIn()
	session := call(gateway, tokens, "")
	calls := 1
	for step := 1; step < len(steps); step++ {
		t.Log(steps[step].name)
		configure(step)
		next := startNext()
		for _, issuer := range []*testGateway{gateway, next, gateway} {
			// The token of the last round comes from the other gateway.
			session = call(gateway, tokens, session)
			session = call(next, tokens, session)
			calls += 2
			tokens = refresh(issuer, tokens)
		}
		// Finish with a token and a session ID of the new gateway.
		tokens = refresh(next, tokens)
		session = call(next, tokens, session)
		calls++
		gateway = next
	}

	// If a key was stolen, the gateway must not accept it any longer. Access tokens end
	// at once, but the agent gets a new one without another approval.
	t.Setenv("GATEWAY_JWT_PRIVATE_KEY", key(5))
	gateway = startNext()
	if status, _ := send(gateway, tokens, session); status != http.StatusUnauthorized {
		t.Errorf("call with a token of the stolen key = %d, want 401", status)
	}
	tokens = refresh(gateway, tokens)
	if status, _ := send(gateway, tokens, session); status != http.StatusNotFound {
		t.Errorf("call with a session ID of the stolen key = %d, want 404", status)
	}
	call(gateway, tokens, "")
	calls++

	if out, err := runCommand(auditCommand, "-type", "mcp.tool.completed"); err != nil || strings.Count(out, "\n") != calls {
		t.Errorf("the audit trail has %d calls, %v, want %d", strings.Count(out, "\n"), err, calls)
	}
	if out, err := runCommand(auditCommand, "-verify"); err != nil || !strings.Contains(out, "Keep the older keys: ") {
		t.Errorf("audit -verify = %v\n%s", err, out)
	}
	t.Setenv("GATEWAY_TRACE_OTHER_KEYS", "")
	var stdout, stderr bytes.Buffer
	if err := auditCommand([]string{"-verify"}, &stdout, &stderr); err == nil || !strings.Contains(stderr.String(), `there is no key with the ID "2025"`) {
		t.Errorf("audit -verify without the old key = %v\n%s", err, stderr.String())
	}
}
