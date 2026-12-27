package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/server"
)

// TestCompanyAccess runs two gateways with the same database, and an identity provider.
func TestCompanyAccess(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	provider := httptest.NewServer(mux)
	t.Cleanup(provider.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, provider.URL, provider.URL+"/keys")
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k"}}})
	})

	one := startTestGatewayWith(t, map[string]string{
		"GATEWAY_JWT_PRIVATE_KEY": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), // the same for all gateways
		"GATEWAY_COMPANY_ACCESS": fmt.Sprintf(`{"issuer":%q,"clients":[{"client_id":"editor","secrets_sha256":["%x"]}],
			"people":[{"group":"support","agent":"support-triage"}]}`, provider.URL, sha256.Sum256([]byte("editor-secret"))),
	})
	address := freeAddress(t)
	two := &testGateway{t: t, url: "http://" + address}
	two.start(address)

	number := 0
	statement := func(groups ...string) string {
		number++
		signing, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType("oauth-id-jag+jwt"))
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(map[string]any{
			"iss": provider.URL, "sub": "00u1", "aud": one.url, "client_id": "editor", "jti": fmt.Sprint(number), "resource": one.address(),
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "email": "carol@example.test", "groups": groups,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signing.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	exchange := func(gateway *testGateway, statement string) (int, testTokens) {
		t.Helper()
		status, _, body := gateway.postForm("/oauth/token", url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {statement},
			"client_id": {"editor"}, "client_secret": {"editor-secret"},
		})
		var tokens testTokens
		if err := json.Unmarshal(body, &tokens); err != nil {
			t.Fatal(err)
		}
		return status, tokens
	}

	first := statement("support")
	status, tokens := exchange(one, first)
	if status != http.StatusOK || tokens.Refresh != "" {
		t.Fatalf("token request = %d, %+v", status, tokens)
	}
	if got := one.callTool(tokens); got != http.StatusOK {
		t.Errorf("call = %d, want 200", got)
	}
	if status, _ := exchange(two, first); status != http.StatusBadRequest {
		t.Errorf("the same statement at the other gateway = %d, want 400", status)
	}
	status, again := exchange(one, statement("support"))
	if status != http.StatusOK || sessionOf(t, again) != sessionOf(t, tokens) {
		t.Errorf("a new statement = %d, and the session did not continue", status)
	}
	if status, _ := exchange(one, statement("sales")); status != http.StatusBadRequest {
		t.Errorf("a person who left the group = %d, want 400", status)
	}

	out, err := runCommand(sessionsCommand)
	if err != nil || strings.Count(out, "carol@example.test (company access)") != 1 {
		t.Errorf("sessions = %q, %v", out, err)
	}
	out, err = runCommand(sessionsCommand, "-end", "-client", "editor")
	if err != nil || !strings.Contains(out, "Ended sessions: 1\n") || !strings.Contains(out, "take the access away at the identity provider") {
		t.Errorf("sessions -end = %q, %v", out, err)
	}
	if got := one.callTool(again); got != http.StatusUnauthorized {
		t.Errorf("call after the end = %d, want 401", got)
	}

	// The audit trail names the person, also for the calls, through the session.
	out, err = runCommand(auditCommand, "-type", "oauth.company_access.granted")
	if err != nil || strings.Count(out, `"approver":"carol@example.test"`) != 2 || !strings.Contains(out, `"session_id":"`+sessionOf(t, tokens)+`"`) {
		t.Errorf("audit = %q, %v", out, err)
	}
	out, err = runCommand(auditCommand, "-type", "oauth.company_access.refused")
	if err != nil || strings.Count(out, `"approver":"carol@example.test"`) != 2 || !strings.Contains(out, "used before") || !strings.Contains(out, "no agent for them") {
		t.Errorf("audit = %q, %v", out, err)
	}
}

func TestResolveCompanyAccess(t *testing.T) {
	agents, err := policy.LoadFile("../../configs/policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	settings := func(issuer, agent string) string {
		return fmt.Sprintf(`{"issuer":%q,"clients":[{"client_id":"https://client.example.test/c"}],"people":[{"everyone":true,"agent":%q}]}`, issuer, agent)
	}
	for name, test := range map[string]struct {
		cfg  config.Config
		want string
	}{
		"off":             {config.Config{}, ""},
		"good":            {config.Config{Environment: "production", OAuthIssuer: "https://gateway.example.test", CompanyAccess: settings("https://idp.example.test", "support-triage")}, ""},
		"unknown agent":   {config.Config{CompanyAccess: settings("https://idp.example.test", "nobody")}, `agent "nobody", which is not in the policy`},
		"malformed":       {config.Config{CompanyAccess: "[]"}, "load GATEWAY_COMPANY_ACCESS"},
		"provider: http":  {config.Config{Environment: "production", OAuthIssuer: "https://gateway.example.test", CompanyAccess: settings("http://idp.example.test", "support-triage")}, "must use https"},
		"gateway: http":   {config.Config{Environment: "staging", OAuthIssuer: "http://gateway.example.test", CompanyAccess: settings("https://idp.example.test", "support-triage")}, "must use https"},
		"http on my desk": {config.Config{Environment: "development", OAuthIssuer: "http://localhost:8080", CompanyAccess: settings("http://localhost:5556", "support-triage")}, ""},
	} {
		_, err := resolveCompanyAccess(test.cfg, []server.MCPServer{{Policy: agents}})
		if (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
	}
}
