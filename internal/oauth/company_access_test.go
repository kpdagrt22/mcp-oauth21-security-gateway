package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const (
	testSecret        = "a-secret-that-the-gateway-made"
	testOtherAudience = "https://gateway.example.test/mcp/other"
)

// signer has a key, and publishes the public part of it.
type signer struct {
	*httptest.Server
	key      *ecdsa.PrivateKey
	keyID    string
	requests atomic.Int32 // for the keys
	down     atomic.Bool
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	s := &signer{key: newECKey(t), keyID: "first"}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.down.Load():
			w.WriteHeader(http.StatusServiceUnavailable)
		case r.URL.Path == "/.well-known/openid-configuration":
			// What Claude's issuers publish has nothing else.
			writeTestJSON(w, map[string]any{"issuer": s.URL, "jwks_uri": s.URL + "/keys"})
		default:
			s.requests.Add(1)
			writeTestJSON(w, map[string]any{"keys": []any{
				map[string]any{"kty": "a type from the future", "kid": s.keyID},
				jose.JSONWebKey{Key: s.key.Public(), KeyID: s.keyID, Algorithm: "ES256", Use: "sig"},
			}})
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signWith(t *testing.T, algorithm jose.SignatureAlgorithm, key any, keyID, typ string, claims map[string]any) string {
	t.Helper()
	options := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", keyID)
	signing, err := jose.NewSigner(jose.SigningKey{Algorithm: algorithm, Key: key}, options)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signing.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func (s *signer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return signWith(t, jose.ES256, s.key, s.keyID, companyStatementType, claims)
}

var statementNumber atomic.Int64

// statement is what the provider says about Alice. Values in changes replace the normal
// ones, and nil removes one.
func (s *signer) statement(now time.Time, changes map[string]any) map[string]any {
	claims := map[string]any{
		"iss": s.URL, "sub": "00u1a2b3", "aud": testIssuer, "client_id": "vscode",
		"jti": fmt.Sprint("statement-", statementNumber.Add(1)),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"resource": testAudience, "email": "alice@example.test", "groups": []string{"support"},
	}
	maps.Copy(claims, changes)
	maps.DeleteFunc(claims, func(_ string, value any) bool { return value == nil })
	return claims
}

func secretHash(secret string) string {
	hash := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(hash[:])
}

// newAccessEnv returns a service that trusts the provider. The client "vscode" has a secret.
func newAccessEnv(t *testing.T, people string) (*testEnv, *signer) {
	t.Helper()
	env, provider := newTestEnv(t), newSigner(t)
	env.setAccess(t, provider, `"clients":[{"client_id":"vscode","secrets_sha256":["`+secretHash("an older one")+`","`+secretHash(testSecret)+`"]}],"people":`+people)
	return env, provider
}

func (env *testEnv) setAccess(t *testing.T, provider *signer, settings string) {
	t.Helper()
	access, err := ParseCompanyAccess(`{"issuer":"` + provider.URL + `",` + settings + `}`)
	if err != nil {
		t.Fatalf("ParseCompanyAccess() error = %v", err)
	}
	access.keys.http.Transport = provider.Client().Transport
	access.keys.now = func() time.Time { return env.now }
	env.svc.access = access
}

const supportGroup = `[{"group":"support","agent":"` + testAgentID + `"}]`

func accessRequest(assertion string) TokenRequest {
	return TokenRequest{GrantType: grantTypeCompanyAccess, Assertion: assertion, Client: ClientCredentials{ID: "vscode", Secret: testSecret}}
}

func (env *testEnv) mustGetAccess(t *testing.T, req TokenRequest) (TokenResponse, Claims) {
	t.Helper()
	response, err := env.svc.Token(context.Background(), req)
	if err != nil {
		t.Fatalf("Token() error = %v", err)
	}
	claims, err := env.jwt.ParseAccessToken(response.AccessToken)
	if err != nil {
		t.Fatalf("ParseAccessToken() error = %v", err)
	}
	return response, claims
}

func TestCompanyAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, provider := newAccessEnv(t, supportGroup)
	response, claims := env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, nil))))
	if response.RefreshToken != "" {
		t.Error("the client got a refresh token, so it would not have to ask the provider again")
	}
	if response.Scope != "mcp:tools:read mcp:tools:call" || response.ExpiresIn != int64(testTTLAccess/time.Second) {
		t.Errorf("response = %+v", response)
	}
	if claims.AgentID != testAgentID || claims.Subject != testAgentSub || claims.ClientID != "vscode" || claims.Audience != testAudience {
		t.Errorf("claims = %+v", claims)
	}

	granted := env.auditor.eventsByType("oauth.company_access.granted")
	if len(granted) != 1 || granted[0].agentID != testAgentID {
		t.Fatalf("audit records = %+v", granted)
	}
	record := granted[0].trace.(map[string]any)
	for name, want := range map[string]string{
		"approver": "alice@example.test", "approver_subject": "00u1a2b3", "approver_issuer": provider.URL,
		"client_id": "vscode", "session_id": claims.SessionID, "resource": testAudience,
	} {
		if record[name] != want {
			t.Errorf("audit record: %s = %v, want %s", name, record[name], want)
		}
	}

	// The next statement continues the session, so the MCP server keeps its own.
	env.now = env.now.Add(time.Hour)
	if active, _ := env.store.IsTokenFamilyActive(ctx, claims.SessionID, env.now); active {
		t.Error("the session is still active after its last token expired")
	}
	_, second := env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, nil))))
	if second.SessionID != claims.SessionID {
		t.Error("a new statement about the same person started another session")
	}
	_, bob := env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"sub": "bob"}))))
	if bob.SessionID == claims.SessionID {
		t.Error("two people have the same session")
	}

	// Ending the session ends the token. The next statement starts a new one.
	if err := env.svc.Revoke(ctx, "token-of-somebody", ClientCredentials{ID: "vscode"}); err == nil {
		t.Error("a client without its secret may revoke")
	}
	if err := env.store.RevokeTokenFamily(ctx, second.SessionID, env.now); err != nil {
		t.Fatal(err)
	}
	if active, _ := env.store.IsTokenFamilyActive(ctx, second.SessionID, env.now); active {
		t.Error("the session is active after somebody ended it")
	}
	if _, third := env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, nil)))); third.SessionID == second.SessionID {
		t.Error("a session continued after somebody ended it")
	}
}

// TestCompanyAccessChecksTheStatement has one test for each check that the specification
// asks for. Each case differs from a good request in one point.
func TestCompanyAccessChecksTheStatement(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		claims map[string]any
		sign   func(t *testing.T, provider *signer, claims map[string]any) string
		change func(req *TokenRequest)
		code   string
		want   string // in the description
	}{
		"issuer: another provider": {claims: map[string]any{"iss": "https://attacker.example.test"}, code: "invalid_grant", want: "not from the identity provider"},
		"issuer: only starts the same": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			claims["iss"] = provider.URL + "/issuers/other"
			return provider.sign(t, claims)
		}, code: "invalid_grant", want: "not from the identity provider"},
		"signature: another key": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			return signWith(t, jose.ES256, newECKey(t), provider.keyID, companyStatementType, claims)
		}, code: "invalid_grant", want: errBadSignature.Error()},
		"signature: changed content": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			good := strings.Split(provider.sign(t, claims), ".")
			claims["sub"] = "somebody else"
			return good[0] + "." + strings.Split(provider.sign(t, claims), ".")[1] + "." + good[2]
		}, code: "invalid_grant", want: errBadSignature.Error()},
		"signature: algorithm that is not allowed": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			return signWith(t, jose.PS256, rsaKey, provider.keyID, companyStatementType, claims)
		}, code: "invalid_grant", want: "ES256 or RS256"},
		"signature: public key as a secret": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			public, err := provider.key.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			return signWith(t, jose.HS256, public, provider.keyID, companyStatementType, claims)
		}, code: "invalid_grant", want: "ES256 or RS256"},
		"signature: none": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			return "eyJhbGciOiJub25lIiwidHlwIjoib2F1dGgtaWQtamFnK2p3dCJ9." + strings.Split(provider.sign(t, claims), ".")[1] + "."
		}, code: "invalid_grant", want: "ES256 or RS256"},
		"type: an ID token": {sign: func(t *testing.T, provider *signer, claims map[string]any) string {
			return signWith(t, jose.ES256, provider.key, provider.keyID, "JWT", claims)
		}, code: "invalid_grant", want: "its type"},
		"audience: another server":      {claims: map[string]any{"aud": "https://other.example.test"}, code: "invalid_grant", want: "its audience"},
		"audience: also another":        {claims: map[string]any{"aud": []string{testIssuer, "https://other.example.test"}}, code: "invalid_grant", want: "its audience"},
		"audience: missing":             {claims: map[string]any{"aud": nil}, code: "invalid_grant", want: "its audience"},
		"client: for another":           {claims: map[string]any{"client_id": "claude"}, code: "invalid_grant", want: `for the client "claude"`},
		"client: missing":               {claims: map[string]any{"client_id": nil}, code: "invalid_grant", want: "for the client"},
		"client: no secret":             {change: func(req *TokenRequest) { req.Client.Secret = "" }, code: "invalid_client", want: "client secret"},
		"client: wrong secret":          {change: func(req *TokenRequest) { req.Client.Secret = "guess" }, code: "invalid_client", want: "client secret"},
		"client: hash instead of it":    {change: func(req *TokenRequest) { req.Client.Secret = secretHash(testSecret) }, code: "invalid_client", want: "client secret"},
		"client: unknown":               {change: func(req *TokenRequest) { req.Client.ID = "stranger" }, code: "invalid_client", want: "proves who it is"},
		"client: only for approvals":    {change: func(req *TokenRequest) { req.Client.ID = testClientID }, code: "invalid_client", want: "proves who it is"},
		"lifetime: expired":             {claims: map[string]any{"exp": int64(1)}, code: "invalid_grant", want: "expired"},
		"lifetime: no end":              {claims: map[string]any{"exp": nil}, code: "invalid_grant", want: "when it expires"},
		"lifetime: no start":            {claims: map[string]any{"iat": nil}, code: "invalid_grant", want: "when it was issued"},
		"lifetime: from the future":     {claims: map[string]any{"iat": int64(4e9), "exp": int64(4e9 + 300)}, code: "invalid_grant", want: "not valid yet"},
		"lifetime: too long":            {claims: map[string]any{"exp": int64(4e9)}, code: "invalid_grant", want: "longer than"},
		"once: no ID":                   {claims: map[string]any{"jti": nil}, code: "invalid_grant", want: "no jti"},
		"person: missing":               {claims: map[string]any{"sub": nil}, code: "invalid_grant", want: "who the person is"},
		"person: not in the group":      {claims: map[string]any{"groups": []string{"sales"}}, code: "access_denied", want: "no agent for them"},
		"person: no groups":             {claims: map[string]any{"groups": nil}, code: "access_denied", want: "no agent for them"},
		"tenant: a shared provider":     {claims: map[string]any{"tenant": "another customer"}, code: "invalid_grant", want: "tenant"},
		"key binding: cannot be proven": {claims: map[string]any{"cnf": map[string]any{"jkt": "x"}}, code: "invalid_grant", want: "holder of a key"},
		"resource: another server":      {claims: map[string]any{"resource": "https://other.example.test/mcp"}, code: "invalid_grant", want: "no MCP server with this address"},
		"resource: also another":        {claims: map[string]any{"resource": []string{testAudience, "https://other.example.test/mcp"}}, code: "invalid_grant", want: "no MCP server with this address"},
		"resource: request differs":     {change: func(req *TokenRequest) { req.Resource = "https://other.example.test/mcp" }, code: "invalid_target", want: "not the MCP server in the statement"},
		"scope: nothing in common":      {claims: map[string]any{"scope": "calendar.read"}, code: "invalid_scope"},
		"scope: request wants more":     {claims: map[string]any{"scope": "mcp:tools:read"}, change: func(req *TokenRequest) { req.Scope = "mcp:tools:call" }, code: "invalid_scope"},
		"statement: missing":            {change: func(req *TokenRequest) { req.Assertion = "" }, code: "invalid_request"},
		"statement: not a JWT":          {change: func(req *TokenRequest) { req.Assertion = "a.b.c" }, code: "invalid_grant", want: "not a JWT"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, provider := newAccessEnv(t, supportGroup)
			sign := test.sign
			if sign == nil {
				sign = func(t *testing.T, provider *signer, claims map[string]any) string { return provider.sign(t, claims) }
			}
			req := accessRequest(sign(t, provider, provider.statement(env.now, test.claims)))
			if test.change != nil {
				test.change(&req)
			}
			_, err := env.svc.Token(context.Background(), req)
			requireOAuthError(t, err, test.code)
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q in it", err, test.want)
			}
			if granted := env.auditor.eventsByType("oauth.company_access.granted"); len(granted) > 0 {
				t.Errorf("the audit trail says that access was granted: %+v", granted)
			}
			refused := env.auditor.eventsByType("oauth.company_access.refused")
			if wantRecord := strings.HasPrefix(test.code, "invalid_grant") || test.code == "access_denied"; wantRecord && len(refused) != 1 {
				t.Errorf("refused records = %+v, want one", refused)
			}
			if test.code == "access_denied" && refused[0].trace.(map[string]any)["approver"] != "alice@example.test" {
				t.Errorf("the record does not name the person: %+v", refused[0])
			}

			// The same request without the difference works.
			env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, nil))))
		})
	}
}

func TestStatementWorksOnlyOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, provider := newAccessEnv(t, supportGroup)
	statement := provider.statement(env.now, nil)
	req := accessRequest(provider.sign(t, statement))

	// A request that fails for another reason does not use it up.
	wrongScope := req
	wrongScope.Scope = "admin"
	_, err := env.svc.Token(ctx, wrongScope)
	requireOAuthError(t, err, "invalid_scope")
	env.mustGetAccess(t, req)

	// Until it expires, and for as long as a slow clock would still accept it.
	for _, later := range []time.Duration{0, 5 * time.Minute, 59 * time.Second} {
		env.now = env.now.Add(later)
		_, err = env.svc.Token(ctx, req)
		requireOAuthError(t, err, "invalid_grant")
		if !strings.Contains(err.Error(), "used before") {
			t.Errorf("after %s: error = %v", later, err)
		}
	}
	// Signing it again does not make it another one.
	_, err = env.svc.Token(ctx, accessRequest(provider.sign(t, statement)))
	requireOAuthError(t, err, "invalid_grant")
}

func TestCompanyAccessChoosesTheAgent(t *testing.T) {
	t.Parallel()
	env, provider := newTestEnv(t), newSigner(t)
	env.setAccess(t, provider, `"clients":[{"client_id":"vscode","secrets_sha256":["`+secretHash(testSecret)+`"]},{"client_id":"other","secrets_sha256":["`+secretHash("x")+`"]}],
	"people":[
		{"client_id":"other","group":"support","agent":"operator"},
		{"client_id":"vscode","group":"support","agent":"triage"},
		{"group":"sre","agent":"operator"},
		{"email":"Bob@Example.test","agent":"operator"},
		{"everyone":true,"agent":"reader"}
	]`)
	first, second := newTestCatalog(), newTestCatalog()
	for _, agentID := range []string{"operator", "triage", "reader"} {
		first.set(agentID, "agent:"+agentID, []string{"mcp:tools:read"})
	}
	second.set("reader", "agent:reader", []string{"mcp:tools:read"})
	env.svc.resources = map[string]Resource{
		testAudience:      {Address: testAudience, Agents: first},
		testOtherAudience: {Address: testOtherAudience, Agents: second},
	}

	for name, test := range map[string]struct {
		claims map[string]any
		agent  string
	}{
		"group":                         {map[string]any{"groups": []string{"x", "sre"}}, "operator"},
		"a single group as text":        {map[string]any{"groups": "sre"}, "operator"},
		"the first rule counts":         {map[string]any{"groups": []string{"sre", "support"}}, "triage"},
		"rule for this client":          {nil, "triage"},
		"address":                       {map[string]any{"groups": nil, "email": "bob@example.TEST"}, "operator"},
		"address that nobody checked":   {map[string]any{"groups": nil, "email": "bob@example.test", "email_verified": false}, "reader"},
		"everyone":                      {map[string]any{"groups": nil}, "reader"},
		"group is unknown at this one":  {map[string]any{"groups": []string{"sre"}, "resource": testOtherAudience}, "reader"},
		"several servers, one is asked": {map[string]any{"resource": []string{testAudience, testOtherAudience}}, "triage"},
	} {
		req := accessRequest(provider.sign(t, provider.statement(env.now, test.claims)))
		want := testAudience
		if test.claims["resource"] == testOtherAudience {
			want = testOtherAudience
		}
		if name == "several servers, one is asked" {
			req.Resource = testAudience
		}
		_, claims := env.mustGetAccess(t, req)
		if claims.AgentID != test.agent || claims.Audience != want {
			t.Errorf("%s: agent = %q at %s, want %q at %s", name, claims.AgentID, claims.Audience, test.agent, want)
		}
	}

	// With several servers, somebody has to say which one is meant.
	for name, test := range map[string]struct {
		resource any
		code     string
	}{
		"the statement names none":    {nil, "invalid_grant"},
		"the statement names several": {[]string{testAudience, testOtherAudience}, "invalid_target"},
	} {
		_, err := env.svc.Token(context.Background(), accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"resource": test.resource}))))
		if oauthErrorCode(err) != test.code {
			t.Errorf("%s: error = %v, want %s", name, err, test.code)
		}
	}
}

func TestStatementLimitsTheScopes(t *testing.T) {
	t.Parallel()
	env, provider := newAccessEnv(t, supportGroup)
	for name, test := range map[string]struct {
		stated    any
		requested string
		want      string
	}{
		"nobody says anything":     {nil, "", "mcp:tools:read mcp:tools:call"},
		"the statement allows one": {"mcp:tools:read other", "", "mcp:tools:read"},
		"the request wants less":   {"mcp:tools:read mcp:tools:call", "mcp:tools:call", "mcp:tools:call"},
	} {
		req := accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"scope": test.stated})))
		req.Scope = test.requested
		if response, _ := env.mustGetAccess(t, req); response.Scope != test.want {
			t.Errorf("%s: scope = %q, want %q", name, response.Scope, test.want)
		}
	}
	// An empty list is not the same as none.
	_, err := env.svc.Token(context.Background(), accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"scope": ""}))))
	requireOAuthError(t, err, "invalid_scope")
}

func TestStatementWithoutResourceNeedsASingleServer(t *testing.T) {
	t.Parallel()
	env, provider := newAccessEnv(t, supportGroup)
	if _, claims := env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"resource": nil})))); claims.Audience != testAudience {
		t.Errorf("audience = %q", claims.Audience)
	}
}

func TestSharedProviderNeedsTheTenant(t *testing.T) {
	t.Parallel()
	env, provider := newAccessEnv(t, supportGroup)
	env.setAccess(t, provider, `"tenant":"acme","groups_claim":"roles","clients":[{"client_id":"vscode","secrets_sha256":["`+secretHash(testSecret)+`"]}],"people":`+supportGroup)
	for _, tenant := range []any{nil, "other"} {
		_, err := env.svc.Token(context.Background(), accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"tenant": tenant, "roles": "support"}))))
		requireOAuthError(t, err, "invalid_grant")
	}
	env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, map[string]any{"tenant": "acme", "roles": "support"}))))
}

func TestKeysOfTheProvider(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, provider := newAccessEnv(t, supportGroup)
	get := func() error {
		_, err := env.svc.Token(ctx, accessRequest(provider.sign(t, provider.statement(env.now, nil))))
		return err
	}

	provider.down.Store(true)
	requireOAuthError(t, get(), codeUnavailable)
	provider.down.Store(false)
	env.now = env.now.Add(keyRetry)
	for range 3 {
		if err := get(); err != nil {
			t.Fatalf("Token() error = %v", err)
		}
	}
	if got := provider.requests.Load(); got != 1 {
		t.Errorf("the gateway loaded the keys %d times, want once", got)
	}

	// Wrong signatures do not turn into many requests.
	env.now = env.now.Add(keyRetry)
	for range 5 {
		_, err := env.svc.Token(ctx, accessRequest(signWith(t, jose.ES256, newECKey(t), "unknown", companyStatementType, provider.statement(env.now, nil))))
		requireOAuthError(t, err, "invalid_grant")
	}
	if got := provider.requests.Load(); got != 2 {
		t.Errorf("the gateway loaded the keys %d times, want one more", got)
	}

	// The provider has a new key, and then an outage.
	provider.key, provider.keyID = newECKey(t), "second"
	env.now = env.now.Add(keyRetry)
	if err := get(); err != nil {
		t.Fatalf("Token() with the new key: error = %v", err)
	}
	provider.down.Store(true)
	env.now = env.now.Add(2 * maxKeyAge)
	if err := get(); err != nil {
		t.Errorf("Token() with a known key while the provider is down: error = %v", err)
	}
	provider.down.Store(false)

	// A key that the provider withdrew does not work for more than an hour.
	withdrawn := provider.key
	provider.key, provider.keyID = newECKey(t), "third"
	env.now = env.now.Add(maxKeyAge)
	_, err := env.svc.Token(ctx, accessRequest(signWith(t, jose.ES256, withdrawn, "second", companyStatementType, provider.statement(env.now, nil))))
	requireOAuthError(t, err, "invalid_grant")
}

func TestKeysFromAnotherIssuer(t *testing.T) {
	t.Parallel()
	for want, document := range map[string]map[string]any{
		`the issuer is "https://other.example.test"`: {"issuer": "https://other.example.test", "jwks_uri": "https://other.example.test/keys"},
		"no https address for the keys":              {"jwks_uri": "http://other.example.test/keys"},
		"no public key":                              {},
	} {
		host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			answer := map[string]any{"issuer": "https://" + r.Host}
			if len(document) == 0 {
				answer["jwks_uri"] = "https://" + r.Host + "/keys"
			}
			maps.Copy(answer, document)
			writeTestJSON(w, answer)
		}))
		t.Cleanup(host.Close)
		if _, err := issuerKeys(host.Client(), host.URL, time.Now).load(context.Background(), false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q in it", err, want)
		}
	}
}

func TestStatementWithRSA(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	env, provider := newAccessEnv(t, supportGroup)
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "rsa"}}})
	}))
	t.Cleanup(host.Close)
	env.svc.access.keys.http = host.Client()
	env.svc.access.keys.address = func(context.Context) (string, error) { return host.URL, nil }
	env.mustGetAccess(t, accessRequest(signWith(t, jose.RS256, key, "rsa", companyStatementType, provider.statement(env.now, nil))))
}

func TestCompanyAccessNeedsTheAuditTrail(t *testing.T) {
	t.Parallel()
	env, provider := newAccessEnv(t, supportGroup)
	env.auditor.err = store.ErrNotFound
	if response, err := env.svc.Token(context.Background(), accessRequest(provider.sign(t, provider.statement(env.now, nil)))); err == nil {
		t.Errorf("Token() = %+v without an audit record", response)
	}
}

func TestCompanyAccessIsOffByDefault(t *testing.T) {
	t.Parallel()
	env, provider := newTestEnv(t), newSigner(t)
	_, err := env.svc.Token(context.Background(), accessRequest(provider.sign(t, provider.statement(env.now, nil))))
	requireOAuthError(t, err, "unsupported_grant_type")
	if metadata := env.svc.Metadata(); len(metadata.GrantTypesSupported) != 2 || metadata.GrantProfilesSupported != nil ||
		len(metadata.TokenEndpointAuthMethodsSupported) != 1 || metadata.TokenEndpointAuthAlgsSupported != nil {
		t.Errorf("metadata = %+v", metadata)
	}
}

func TestParseCompanyAccess(t *testing.T) {
	t.Parallel()
	const (
		issuer  = `"issuer":"https://idp.example.test"`
		people  = `"people":[{"group":"g","agent":"a"}]`
		signing = `{"client_id":"https://client.example.test/c"}`
	)
	secret := `{"client_id":"c","secrets_sha256":["` + secretHash("s") + `"]}`
	for name, test := range map[string]struct{ raw, want string }{
		"good":                       {`{` + issuer + `,"clients":[` + secret + `,` + signing + `],` + people + `}`, ""},
		"not an object":              {`[]`, "JSON object"},
		"typing mistake":             {`{` + issuer + `,"client":[],` + people + `}`, "unknown field"},
		"two objects":                {`{` + issuer + `,"clients":[` + secret + `],` + people + `}{}`, "single JSON object"},
		"no issuer":                  {`{"clients":[` + secret + `],` + people + `}`, "issuer"},
		"issuer without scheme":      {`{"issuer":"idp.example.test","clients":[` + secret + `],` + people + `}`, "issuer"},
		"issuer with query":          {`{"issuer":"https://idp.example.test?x=y","clients":[` + secret + `],` + people + `}`, "issuer"},
		"no clients":                 {`{` + issuer + `,` + people + `}`, "clients and people"},
		"no people":                  {`{` + issuer + `,"clients":[` + secret + `]}`, "clients and people"},
		"client without ID":          {`{` + issuer + `,"clients":[{"secrets_sha256":["x"]}],` + people + `}`, "no client_id"},
		"client without secret":      {`{` + issuer + `,"clients":[{"client_id":"c"}],` + people + `}`, "needs secrets_sha256"},
		"client twice":               {`{` + issuer + `,"clients":[` + signing + `,` + signing + `],` + people + `}`, "listed twice"},
		"secret instead of the hash": {`{` + issuer + `,"clients":[{"client_id":"c","secrets_sha256":["hunter2"]}],` + people + `}`, "not the secret"},
		"nobody":                     {`{` + issuer + `,"clients":[` + secret + `],"people":[{"agent":"a"}]}`, "exactly one"},
		"group and everyone":         {`{` + issuer + `,"clients":[` + secret + `],"people":[{"group":"g","everyone":true,"agent":"a"}]}`, "exactly one"},
		"not an address":             {`{` + issuer + `,"clients":[` + secret + `],"people":[{"email":"alice","agent":"a"}]}`, "not an email address"},
		"no agent":                   {`{` + issuer + `,"clients":[` + secret + `],"people":[{"group":"g"}]}`, "agent is required"},
		"client is not in the list":  {`{` + issuer + `,"clients":[` + secret + `],"people":[{"group":"g","agent":"a","client_id":"d"}]}`, "not in clients"},
		"empty groups claim":         {`{` + issuer + `,"groups_claim":"","clients":[` + secret + `],` + people + `}`, "groups_claim"},
	} {
		access, err := ParseCompanyAccess(test.raw)
		if (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error shows the secret", name)
		}
		if test.want == "" && (len(access.Agents()) != 1 || len(access.SigningClients()) != 1) {
			t.Errorf("%s: agents = %v, signing clients = %v", name, access.Agents(), access.SigningClients())
		}
	}
	if access, err := ParseCompanyAccess(" "); access != nil || err != nil || access.Agents() != nil || access.SigningClients() != nil {
		t.Errorf("empty: %+v, %v", access, err)
	}
}

func TestCompanyAccessOverHTTP(t *testing.T) {
	t.Parallel()
	env, provider := newAccessEnv(t, supportGroup)
	handler, err := NewHandler(env.svc)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	handler.Register(mux)
	post := func(form url.Values, user, password string) (*httptest.ResponseRecorder, map[string]any) {
		form.Set("grant_type", grantTypeCompanyAccess)
		form.Set("assertion", provider.sign(t, provider.statement(env.now, nil)))
		req := formRequest(http.MethodPost, "/oauth/token", form)
		if user != "" {
			req.SetBasicAuth(url.QueryEscape(user), url.QueryEscape(password))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return rec, body
	}

	for name, answer := range map[string]func() (*httptest.ResponseRecorder, map[string]any){
		"secret in the form": func() (*httptest.ResponseRecorder, map[string]any) {
			return post(url.Values{"client_id": {"vscode"}, "client_secret": {testSecret}}, "", "")
		},
		"secret in the header": func() (*httptest.ResponseRecorder, map[string]any) { return post(url.Values{}, "vscode", testSecret) },
		"header and client_id": func() (*httptest.ResponseRecorder, map[string]any) {
			return post(url.Values{"client_id": {"vscode"}}, "vscode", testSecret)
		},
	} {
		rec, body := answer()
		if _, refresh := body["refresh_token"]; rec.Code != http.StatusOK || body["access_token"] == "" || refresh || body["token_type"] != "Bearer" {
			t.Errorf("%s: %d %v", name, rec.Code, body)
		}
	}
	for name, test := range map[string]struct {
		form           url.Values
		user, password string
		status         int
		code           string
	}{
		"wrong secret":     {url.Values{}, "vscode", "guess", http.StatusUnauthorized, "invalid_client"},
		"two secrets":      {url.Values{"client_secret": {testSecret}}, "vscode", testSecret, http.StatusBadRequest, "invalid_request"},
		"two clients":      {url.Values{"client_id": {"other"}}, "vscode", testSecret, http.StatusBadRequest, "invalid_request"},
		"secret and key":   {url.Values{"client_id": {"vscode"}, "client_secret": {testSecret}, "client_assertion": {"x"}}, "", "", http.StatusBadRequest, "invalid_request"},
		"server not in it": {url.Values{"resource": {"https://other.example.test"}}, "vscode", testSecret, http.StatusBadRequest, "invalid_target"},
	} {
		rec, body := post(test.form, test.user, test.password)
		if rec.Code != test.status || body["error"] != test.code || body["error_description"] == "" {
			t.Errorf("%s: %d %v, want %d %s", name, rec.Code, body, test.status, test.code)
		}
		if (rec.Header().Get("WWW-Authenticate") != "") != (test.status == http.StatusUnauthorized) {
			t.Errorf("%s: WWW-Authenticate = %q", name, rec.Header().Get("WWW-Authenticate"))
		}
	}
}
