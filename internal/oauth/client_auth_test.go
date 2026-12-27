package oauth

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// newSigningClient returns a service with a client that signs its requests, like the one
// that Claude uses. It is listed for approvals and for company access.
func newSigningClient(t *testing.T) (*testEnv, *clientHost, *signer, *signer) {
	t.Helper()
	env, host := newListedEnv(t)
	provider, client := newSigner(t), newSigner(t)
	host.document["token_endpoint_auth_method"] = "private_key_jwt"
	host.document["jwks_uri"] = client.URL + "/keys"
	env.setAccess(t, provider, `"clients":[{"client_id":"`+host.id+`"}],"people":`+supportGroup)
	if err := env.svc.clients.Include(env.svc.access.SigningClients()); err != nil {
		t.Fatal(err)
	}
	return env, host, provider, client
}

func (s *signer) clientAssertion(t *testing.T, host *clientHost, now time.Time, changes map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"iss": host.id, "sub": host.id, "aud": testIssuer, "jti": fmt.Sprint("assertion-", statementNumber.Add(1)),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	}
	maps.Copy(claims, changes)
	maps.DeleteFunc(claims, func(_ string, value any) bool { return value == nil })
	return signWith(t, jose.ES256, s.key, s.keyID, "JWT", claims)
}

func TestClientThatSignsItsRequests(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, host, provider, client := newSigningClient(t)
	credentials := func() ClientCredentials {
		return ClientCredentials{ID: host.id, Assertion: client.clientAssertion(t, host, env.now, nil), AssertionType: clientAssertionType}
	}
	statement := func() string {
		return provider.sign(t, provider.statement(env.now, map[string]any{"client_id": host.id}))
	}
	if metadata := env.svc.Metadata(); !slices.Contains(metadata.TokenEndpointAuthMethodsSupported, "private_key_jwt") ||
		slices.Contains(metadata.TokenEndpointAuthMethodsSupported, "client_secret_post") ||
		!slices.Contains(metadata.GrantTypesSupported, grantTypeCompanyAccess) || !slices.Contains(metadata.GrantProfilesSupported, companyAccessProfile) {
		t.Errorf("metadata = %+v", metadata)
	}

	// Company access, with and without client_id
	for _, id := range []string{host.id, ""} {
		req := TokenRequest{GrantType: grantTypeCompanyAccess, Assertion: statement(), Client: credentials()}
		req.Client.ID = id
		if _, claims := env.mustGetAccess(t, req); claims.ClientID != host.id || claims.AgentID != testAgentID {
			t.Errorf("claims = %+v", claims)
		}
	}
	_, err := env.svc.Token(ctx, TokenRequest{GrantType: grantTypeCompanyAccess, Assertion: statement(), Client: ClientCredentials{ID: host.id}})
	requireOAuthError(t, err, "invalid_client")

	// Once the gateway says that it supports this, Claude also uses it after an approval.
	req := listedRequest(host)
	exchange := exchangeRequest(mustAuthorize(t, env, req).Code)
	exchange.Client, exchange.RedirectURI = ClientCredentials{ID: host.id}, req.RedirectURI
	_, err = env.svc.Token(ctx, exchange)
	requireOAuthError(t, err, "invalid_client")
	exchange.Client = credentials()
	issued, err := env.svc.Token(ctx, exchange)
	if err != nil {
		t.Fatalf("Token(authorization_code) error = %v", err)
	}
	_, err = env.svc.Token(ctx, TokenRequest{GrantType: "refresh_token", RefreshToken: issued.RefreshToken, Client: ClientCredentials{ID: host.id}})
	requireOAuthError(t, err, "invalid_client")
	refreshed, err := env.svc.Token(ctx, TokenRequest{GrantType: "refresh_token", RefreshToken: issued.RefreshToken, Client: credentials()})
	if err != nil {
		t.Fatalf("Token(refresh_token) error = %v", err)
	}
	requireOAuthError(t, env.svc.Revoke(ctx, refreshed.RefreshToken, ClientCredentials{ID: host.id}), "invalid_client")
	if err := env.svc.Revoke(ctx, refreshed.RefreshToken, credentials()); err != nil {
		t.Errorf("Revoke() error = %v", err)
	}
	if got := client.requests.Load(); got != 1 {
		t.Errorf("the gateway loaded the keys of the client %d times, want once", got)
	}

	// A new version of the document keeps the keys, unless they have a new address.
	env.now = env.now.Add(minClientDocumentAge)
	env.mustGetAccess(t, TokenRequest{GrantType: grantTypeCompanyAccess, Assertion: statement(), Client: credentials()})
	if got := client.requests.Load(); got != 1 {
		t.Errorf("the gateway loaded the keys of the client %d times, want once", got)
	}
	client = newSigner(t)
	host.document["jwks_uri"] = client.URL + "/other-keys"
	env.now = env.now.Add(minClientDocumentAge)
	env.mustGetAccess(t, TokenRequest{GrantType: grantTypeCompanyAccess, Assertion: statement(), Client: credentials()})
}

func TestClientAssertionIsChecked(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		claims map[string]any
		change func(t *testing.T, credentials *ClientCredentials, host *clientHost, client *signer, now time.Time)
		code   string
		want   string
	}{
		"another client signed it": {claims: map[string]any{"iss": "https://other.example.test/c", "sub": "https://other.example.test/c"}, want: "not from the client in client_id"},
		"somebody else is iss":     {claims: map[string]any{"iss": "https://other.example.test/c"}, want: "iss and sub"},
		"for another server":       {claims: map[string]any{"aud": "https://other.example.test"}, want: "aud must be"},
		"also for another server":  {claims: map[string]any{"aud": []string{testIssuer, "https://other.example.test"}}, want: "aud must be"},
		"for nobody":               {claims: map[string]any{"aud": nil}, want: "aud must be"},
		"expired":                  {claims: map[string]any{"exp": int64(1)}, want: "expired"},
		"valid for years":          {claims: map[string]any{"exp": int64(4e9)}, want: "longer than"},
		"no jti":                   {claims: map[string]any{"jti": nil}, want: "no jti"},
		"another key": {change: func(t *testing.T, credentials *ClientCredentials, host *clientHost, _ *signer, now time.Time) {
			credentials.Assertion = newSigner(t).clientAssertion(t, host, now, nil)
		}, want: errBadSignature.Error()},
		"not a JWT": {change: func(_ *testing.T, credentials *ClientCredentials, _ *clientHost, _ *signer, _ time.Time) {
			credentials.Assertion = "a.b.c"
		}, want: "not a JWT"},
		"wrong type": {change: func(_ *testing.T, credentials *ClientCredentials, _ *clientHost, _ *signer, _ time.Time) {
			credentials.AssertionType = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"
		}, want: "client_assertion_type"},
		"client that is not listed": {change: func(t *testing.T, credentials *ClientCredentials, host *clientHost, client *signer, now time.Time) {
			credentials.ID = ""
			credentials.Assertion = client.clientAssertion(t, host, now, map[string]any{"iss": "https://other.example.test/c", "sub": "https://other.example.test/c"})
		}, want: "not registered"},
		"document without a key": {change: func(_ *testing.T, _ *ClientCredentials, host *clientHost, _ *signer, _ time.Time) {
			host.document["token_endpoint_auth_method"] = "none"
		}, want: "no keys"},
		"website of the client is down": {change: func(_ *testing.T, _ *ClientCredentials, host *clientHost, _ *signer, _ time.Time) {
			host.answer = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
		}, code: codeUnavailable},
		"keys of the client are down": {change: func(_ *testing.T, _ *ClientCredentials, _ *clientHost, client *signer, _ time.Time) {
			client.down.Store(true)
		}, code: codeUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, host, provider, client := newSigningClient(t)
			credentials := ClientCredentials{ID: host.id, Assertion: client.clientAssertion(t, host, env.now, test.claims), AssertionType: clientAssertionType}
			if test.change != nil {
				test.change(t, &credentials, host, client, env.now)
			}
			code := test.code
			if code == "" {
				code = "invalid_client"
			}
			_, err := env.svc.Token(context.Background(), TokenRequest{
				GrantType: grantTypeCompanyAccess, Client: credentials,
				Assertion: provider.sign(t, provider.statement(env.now, map[string]any{"client_id": host.id})),
			})
			requireOAuthError(t, err, code)
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q in it", err, test.want)
			}
		})
	}
}

func TestClientAssertionWorksOnlyOnce(t *testing.T) {
	t.Parallel()
	env, host, provider, client := newSigningClient(t)
	req := func(assertion string) TokenRequest {
		return TokenRequest{
			GrantType: grantTypeCompanyAccess,
			Client:    ClientCredentials{ID: host.id, Assertion: assertion, AssertionType: clientAssertionType},
			Assertion: provider.sign(t, provider.statement(env.now, map[string]any{"client_id": host.id})),
		}
	}
	// Some clients use the address of the token endpoint as aud, as RFC 7523 allowed.
	assertion := client.clientAssertion(t, host, env.now, map[string]any{"aud": testIssuer + "/oauth/token"})
	env.mustGetAccess(t, req(assertion))
	_, err := env.svc.Token(context.Background(), req(assertion))
	requireOAuthError(t, err, "invalid_client")
	if !strings.Contains(err.Error(), "used before") {
		t.Errorf("error = %v", err)
	}
}

func TestClientOnlyForCompanyAccess(t *testing.T) {
	t.Parallel()
	env, host, provider, client := newSigningClient(t)
	env.svc.clients.byID[host.id].agent = ""
	if agents := env.svc.clients.Agents(); len(agents) != 0 {
		t.Errorf("agents = %v", agents)
	}
	_, err := env.svc.PrepareConsent(context.Background(), listedRequest(host))
	requireOAuthError(t, err, "invalid_client")
	if !strings.Contains(err.Error(), "only has company access") {
		t.Errorf("error = %v", err)
	}
	env.mustGetAccess(t, TokenRequest{
		GrantType: grantTypeCompanyAccess, Assertion: provider.sign(t, provider.statement(env.now, map[string]any{"client_id": host.id})),
		Client: ClientCredentials{Assertion: client.clientAssertion(t, host, env.now, nil), AssertionType: clientAssertionType},
	})
	if err := env.svc.clients.Include([]string{"https://client.example.test"}); err == nil {
		t.Error("Include() accepts an address without a path")
	}
}

func TestDocumentOfASigningClient(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ method, keys, want string }{
		"signs":             {"private_key_jwt", "https://client.example.test/keys", ""},
		"signs without key": {"private_key_jwt", "", "no https address in jwks_uri"},
		"keys over http":    {"private_key_jwt", "http://client.example.test/keys", "no https address in jwks_uri"},
		"has a secret":      {"client_secret_basic", "", `sign in with "client_secret_basic"`},
		"does not sign":     {"none", "https://client.example.test/keys", ""},
	} {
		_, err := parseClientDocument("https://client.example.test/c", []byte(`{"client_id":"https://client.example.test/c",
			"redirect_uris":["https://client.example.test/callback"],"token_endpoint_auth_method":"`+test.method+`","jwks_uri":"`+test.keys+`"}`))
		if (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
	}
}
