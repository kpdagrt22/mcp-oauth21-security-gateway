package oauth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

func TestNewServiceValidation(t *testing.T) {
	t.Parallel()

	jwtManager, err := NewJWTManager(testIssuer, make([]byte, 32))
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}
	validCfg := ServiceConfig{
		Issuer:          testIssuer,
		AccessTokenTTL:  testTTLAccess,
		RefreshTokenTTL: testTTLRefresh,
		AuthCodeTTL:     testTTLCode,
	}
	validDeps := func() ServiceDependencies {
		return ServiceDependencies{
			Store:     newTestEnvForDeps(t),
			Resources: []Resource{{Address: testAudience, Agents: newTestCatalog()}},
			JWT:       jwtManager,
			Approvers: newTestApprovers(t),
			Auditor:   &recordingAuditor{},
		}
	}

	tests := []struct {
		name   string
		mutate func(*ServiceConfig, *ServiceDependencies)
	}{
		{name: "missing issuer", mutate: func(c *ServiceConfig, _ *ServiceDependencies) { c.Issuer = "" }},
		{name: "missing resource", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.Resources = nil }},
		{name: "missing address", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.Resources[0].Address = " " }},
		{name: "same address twice", mutate: func(_ *ServiceConfig, d *ServiceDependencies) {
			d.Resources = append(d.Resources, d.Resources[0])
		}},
		{name: "short access TTL", mutate: func(c *ServiceConfig, _ *ServiceDependencies) { c.AccessTokenTTL = 0 }},
		{name: "short refresh TTL", mutate: func(c *ServiceConfig, _ *ServiceDependencies) { c.RefreshTokenTTL = 500 * time.Millisecond }},
		{name: "short code TTL", mutate: func(c *ServiceConfig, _ *ServiceDependencies) { c.AuthCodeTTL = 0 }},
		{name: "missing store", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.Store = nil }},
		{name: "missing agents", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.Resources[0].Agents = nil }},
		{name: "missing JWT manager", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.JWT = nil }},
		{name: "missing approvers", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.Approvers = nil }},
		{name: "missing auditor", mutate: func(_ *ServiceConfig, d *ServiceDependencies) { d.Auditor = nil }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := validCfg
			deps := validDeps()
			test.mutate(&cfg, &deps)
			if _, err := NewService(cfg, deps); err == nil {
				t.Fatal("NewService() error = nil, want validation error")
			}
		})
	}

	deps := validDeps()
	deps.Logger = nil
	if _, err := NewService(validCfg, deps); err != nil {
		t.Fatalf("NewService(valid with nil logger) error = %v", err)
	}
}

// newTestEnvForDeps returns a fresh in-memory OAuth store for constructor tests.
func newTestEnvForDeps(t *testing.T) store.OAuthStore {
	t.Helper()
	return memory.New()
}

func TestAuthorizeSuccessStoresHashedSingleUseCode(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	req := validAuthorizeRequest()
	result := mustAuthorize(t, env, req)

	parsed, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatalf("url.Parse(redirect) error = %v", err)
	}
	if parsed.Scheme != "https" || parsed.Host != "client.example.test" || parsed.Path != "/callback" {
		t.Fatalf("redirect base = %s, want original registered redirect", parsed)
	}
	query := parsed.Query()
	if query.Get("existing") != "1" {
		t.Errorf("existing redirect query lost: %v", query)
	}
	if query.Get("state") != "state-123" {
		t.Errorf("state = %q, want state-123", query.Get("state"))
	}
	if query.Get("code") != result.Code || len(result.Code) != 43 {
		t.Fatalf("redirect code mismatch or invalid length: %q", result.Code)
	}

	stored, err := env.store.GetAuthCode(context.Background(), hashOpaqueToken(result.Code))
	if err != nil {
		t.Fatalf("GetAuthCode(stored hash) error = %v", err)
	}
	if stored.ClientID != testClientID || stored.AgentID != testAgentID || stored.RedirectURI != testRedirect {
		t.Errorf("stored code identity = %+v", stored)
	}
	if stored.Audience != testAudience || stored.CodeChallenge != S256Challenge(testVerifier) || stored.CodeChallengeMethod != "S256" {
		t.Errorf("stored code binding = %+v", stored)
	}
	if strings.Join(stored.Scopes, " ") != "mcp:tools:read mcp:tools:call" {
		t.Errorf("stored scopes = %v", stored.Scopes)
	}
	if stored.ConsumedAt != nil || stored.FamilyID != "" {
		t.Errorf("new code should be unconsumed without family: %+v", stored)
	}
	if !stored.ExpiresAt.Equal(env.now.Add(testTTLCode)) {
		t.Errorf("expires_at = %s, want %s", stored.ExpiresAt, env.now.Add(testTTLCode))
	}
	if _, err := env.store.GetAuthCode(context.Background(), []byte(result.Code)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("raw authorization code lookup error = %v, want ErrNotFound (only hash may be stored)", err)
	}

	noState := validAuthorizeRequest()
	noState.State = ""
	noState.Scope = ""
	noStateResult := mustAuthorize(t, env, noState)
	parsedNoState, _ := url.Parse(noStateResult.RedirectURL)
	if parsedNoState.Query().Has("state") {
		t.Errorf("state present when omitted: %s", noStateResult.RedirectURL)
	}
	noScopeStored, err := env.store.GetAuthCode(context.Background(), hashOpaqueToken(noStateResult.Code))
	if err != nil || strings.Join(noScopeStored.Scopes, " ") != "mcp:tools:read mcp:tools:call" {
		t.Errorf("default scope grant = %v, %v; want intersection scopes", noScopeStored.Scopes, err)
	}
}

func TestAuthorizeValidationFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		mutate   func(t *testing.T, env *testEnv, req *AuthorizeRequest)
		wantCode string
	}{
		{
			name:     "unsupported response type",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.ResponseType = "token" },
			wantCode: "unsupported_response_type",
		},
		{
			name:     "missing client id",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.ClientID = "" },
			wantCode: "invalid_request",
		},
		{
			name:     "missing redirect uri",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.RedirectURI = "" },
			wantCode: "invalid_request",
		},
		{
			name:     "missing PKCE challenge",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.CodeChallenge = "" },
			wantCode: "invalid_request",
		},
		{
			name:     "PKCE plain method rejected",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.CodeChallengeMethod = "plain" },
			wantCode: "invalid_request",
		},
		{
			name:     "malformed PKCE challenge",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.CodeChallenge = "short" },
			wantCode: "invalid_request",
		},
		{
			name:     "missing resource",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.Resource = "" },
			wantCode: "invalid_target",
		},
		{
			name:     "wrong resource",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.Resource = "https://other.example/mcp" },
			wantCode: "invalid_target",
		},
		{
			name:     "unknown client",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.ClientID = "unknown-client" },
			wantCode: "invalid_client",
		},
		{
			name: "disabled client",
			mutate: func(t *testing.T, env *testEnv, req *AuthorizeRequest) {
				client := defaultClient()
				client.ID = "disabled-client"
				client.Enabled = false
				if err := env.store.CreateClient(context.Background(), client); err != nil {
					t.Fatalf("CreateClient(disabled) error = %v", err)
				}
				req.ClientID = client.ID
			},
			wantCode: "invalid_client",
		},
		{
			name: "unregistered redirect URI",
			mutate: func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) {
				req.RedirectURI = "https://client.example.test/callback-evil"
			},
			wantCode: "invalid_request",
		},
		{
			name: "client audience not allowed",
			mutate: func(t *testing.T, env *testEnv, req *AuthorizeRequest) {
				client := defaultClient()
				client.ID = "audience-client"
				client.AllowedAudiences = []string{"https://other.example/mcp"}
				if err := env.store.CreateClient(context.Background(), client); err != nil {
					t.Fatalf("CreateClient(audience) error = %v", err)
				}
				req.ClientID = client.ID
			},
			wantCode: "invalid_target",
		},
		{
			name: "client not bound to registered agent",
			mutate: func(t *testing.T, env *testEnv, req *AuthorizeRequest) {
				client := defaultClient()
				client.ID = "unbound-client"
				client.AgentID = "missing-agent"
				if err := env.store.CreateClient(context.Background(), client); err != nil {
					t.Fatalf("CreateClient(unbound) error = %v", err)
				}
				req.ClientID = client.ID
			},
			wantCode: "unauthorized_client",
		},
		{
			name: "agent subject not bound to agent id",
			mutate: func(_ *testing.T, env *testEnv, _ *AuthorizeRequest) {
				env.catalog.set(testAgentID, "agent:other", []string{"mcp:tools:read"})
			},
			wantCode: "unauthorized_client",
		},
		{
			name:     "requested scope forbidden",
			mutate:   func(_ *testing.T, _ *testEnv, req *AuthorizeRequest) { req.Scope = "mcp:tools:read admin" },
			wantCode: "invalid_scope",
		},
		{
			name: "no scopes in intersection",
			mutate: func(t *testing.T, env *testEnv, req *AuthorizeRequest) {
				client := defaultClient()
				client.ID = "scope-client"
				client.AllowedScopes = []string{"other:scope"}
				if err := env.store.CreateClient(context.Background(), client); err != nil {
					t.Fatalf("CreateClient(scope) error = %v", err)
				}
				req.ClientID = client.ID
				req.Scope = ""
			},
			wantCode: "invalid_scope",
		},
		{
			name: "registered redirect contains fragment",
			mutate: func(t *testing.T, env *testEnv, req *AuthorizeRequest) {
				client := defaultClient()
				client.ID = "fragment-client"
				client.RedirectURIs = []string{"https://client.example.test/cb#fragment"}
				if err := env.store.CreateClient(context.Background(), client); err != nil {
					t.Fatalf("CreateClient(fragment) error = %v", err)
				}
				req.ClientID = client.ID
				req.RedirectURI = client.RedirectURIs[0]
			},
			wantCode: "invalid_request",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newTestEnv(t)
			req := validAuthorizeRequest()
			test.mutate(t, env, &req)
			_, err := env.svc.Authorize(context.Background(), req)
			requireOAuthError(t, err, test.wantCode)
		})
	}
}

func TestAuthorizeInternalErrorsAndRandomFailure(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := env.svc.Authorize(canceled, validAuthorizeRequest()); err == nil {
		t.Fatal("Authorize(canceled ctx) error = nil, want internal error")
	}

	env.svc.random = failingReader{}
	_, err := env.svc.Authorize(context.Background(), validAuthorizeRequest())
	if err == nil {
		t.Fatal("Authorize(random failure) error = nil, want error")
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		t.Fatalf("Authorize(random failure) returned OAuthError %v, want internal error", err)
	}
}

func TestAuthorizationCodeExchangeIssuesBoundJWTAndRotatingRefresh(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	authResult := mustAuthorize(t, env, validAuthorizeRequest())

	response, err := env.svc.Token(context.Background(), exchangeRequest(authResult.Code))
	if err != nil {
		t.Fatalf("Token(authorization_code) error = %v", err)
	}
	if response.TokenType != "Bearer" || response.ExpiresIn != int64(testTTLAccess/time.Second) {
		t.Errorf("token metadata = %+v", response)
	}
	if response.Scope != "mcp:tools:read mcp:tools:call" || len(response.RefreshToken) != 43 {
		t.Errorf("token response scopes/refresh = %+v", response)
	}

	claims, err := env.jwt.VerifyAccessToken(response.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}
	if claims.Issuer != testIssuer || claims.Subject != testAgentSub || claims.Audience != testAudience ||
		claims.AgentID != testAgentID || claims.ClientID != testClientID || claims.Scope != response.Scope {
		t.Errorf("access claims = %+v", claims)
	}
	if claims.IssuedAt != env.now.Unix() || claims.ExpiresAt != env.now.Add(testTTLAccess).Unix() || claims.JWTID == "" {
		t.Errorf("access timestamps/jti = %+v", claims)
	}
	if claims.SessionID == "" || len(claims.SessionID) != 32 {
		t.Errorf("session/family ID = %q, want random 128-bit id", claims.SessionID)
	}

	storedCode, err := env.store.GetAuthCode(context.Background(), hashOpaqueToken(authResult.Code))
	if err != nil {
		t.Fatalf("GetAuthCode() error = %v", err)
	}
	if storedCode.ConsumedAt == nil || storedCode.FamilyID != claims.SessionID {
		t.Errorf("consumed code = %+v, want family %q", storedCode, claims.SessionID)
	}

	if _, err := env.store.GetAuthCode(context.Background(), []byte(authResult.Code)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("raw code found in store: %v", err)
	}
	refreshRecord, err := env.store.GetRefreshToken(context.Background(), hashOpaqueToken(response.RefreshToken))
	if err != nil {
		t.Fatalf("GetRefreshToken() error = %v", err)
	}
	if refreshRecord.FamilyID != claims.SessionID || refreshRecord.Subject != testAgentSub ||
		refreshRecord.ClientID != testClientID || refreshRecord.AgentID != testAgentID ||
		refreshRecord.Audience != testAudience || !refreshRecord.ExpiresAt.Equal(env.now.Add(testTTLRefresh)) {
		t.Errorf("stored refresh record = %+v", refreshRecord)
	}
	if _, err := env.store.GetRefreshToken(context.Background(), []byte(response.RefreshToken)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("raw refresh token found in store: %v", err)
	}
	active, err := env.store.IsTokenFamilyActive(context.Background(), claims.SessionID, env.now)
	if err != nil || !active {
		t.Fatalf("IsTokenFamilyActive() = %v, %v, want true", active, err)
	}

	optionalResource := mustAuthorize(t, env, validAuthorizeRequest())
	req := exchangeRequest(optionalResource.Code)
	req.Resource = ""
	if _, err := env.svc.Token(context.Background(), req); err != nil {
		t.Fatalf("Token(without optional resource echo) error = %v", err)
	}

	subsetAuth := validAuthorizeRequest()
	subsetAuth.Scope = "mcp:tools:read"
	subsetResult := mustAuthorize(t, env, subsetAuth)
	subsetResponse, err := env.svc.Token(context.Background(), exchangeRequest(subsetResult.Code))
	if err != nil || subsetResponse.Scope != "mcp:tools:read" {
		t.Fatalf("subset scope token = %+v, %v", subsetResponse, err)
	}
}

func TestAuthorizationCodeExchangeFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		setup    func(t *testing.T, env *testEnv, code string)
		mutate   func(env *testEnv, req *TokenRequest)
		wantCode string
	}{
		{
			name:     "missing required fields",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Code = "" },
			wantCode: "invalid_request",
		},
		{
			name:     "invalid verifier format",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.CodeVerifier = "short" },
			wantCode: "invalid_grant",
		},
		{
			name:     "wrong verifier",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.CodeVerifier = strings.Repeat("b", 64) },
			wantCode: "invalid_grant",
		},
		{
			name:     "unknown code",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Code = "unknown-code" },
			wantCode: "invalid_grant",
		},
		{
			name: "expired code",
			setup: func(_ *testing.T, env *testEnv, _ string) {
				env.now = env.now.Add(testTTLCode)
			},
			wantCode: "invalid_grant",
		},
		{
			name:     "client mismatch",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Client.ID = "other-client" },
			wantCode: "invalid_grant",
		},
		{
			name:     "redirect mismatch",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.RedirectURI = "https://client.example.test/other" },
			wantCode: "invalid_grant",
		},
		{
			name:     "resource mismatch",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Resource = "https://other.example/mcp" },
			wantCode: "invalid_target",
		},
		{
			name: "agent removed after authorization",
			setup: func(_ *testing.T, env *testEnv, _ string) {
				env.catalog.remove(testAgentID)
			},
			wantCode: "invalid_grant",
		},
		{
			name: "agent scopes narrowed after authorization",
			setup: func(_ *testing.T, env *testEnv, _ string) {
				env.catalog.set(testAgentID, testAgentSub, []string{"mcp:tools:read"})
			},
			wantCode: "invalid_grant",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newTestEnv(t)
			result := mustAuthorize(t, env, validAuthorizeRequest())
			if test.setup != nil {
				test.setup(t, env, result.Code)
			}
			req := exchangeRequest(result.Code)
			if test.mutate != nil {
				test.mutate(env, &req)
			}
			_, err := env.svc.Token(context.Background(), req)
			requireOAuthError(t, err, test.wantCode)

			if test.name == "wrong verifier" {
				stored, getErr := env.store.GetAuthCode(context.Background(), hashOpaqueToken(result.Code))
				if getErr != nil || stored.ConsumedAt != nil {
					t.Errorf("failed PKCE attempt consumed code: %+v, %v", stored, getErr)
				}
				if len(env.auditor.events) != 1 || env.auditor.events[0].eventType != "oauth.authorize.approved" {
					t.Errorf("failed PKCE attempt unexpectedly audited: %+v", env.auditor.events)
				}
			}
		})
	}
}

func TestAuthorizationCodeReplayRevokesIssuedFamily(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	result := mustAuthorize(t, env, validAuthorizeRequest())
	tokens := mustExchange(t, env, result.Code)
	claims, err := env.jwt.VerifyAccessToken(tokens.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}

	_, err = env.svc.Token(context.Background(), exchangeRequest(result.Code))
	requireOAuthError(t, err, "invalid_grant")

	active, err := env.store.IsTokenFamilyActive(context.Background(), claims.SessionID, env.now)
	if err != nil || active {
		t.Fatalf("IsTokenFamilyActive() after code replay = %v, %v, want false", active, err)
	}
	if _, err := env.svc.Token(context.Background(), refreshRequest(tokens.RefreshToken)); err == nil {
		t.Fatal("refresh token succeeded after auth-code replay revocation")
	}

	events := env.auditor.eventsByType("oauth.auth_code.replay")
	if len(events) != 1 {
		t.Fatalf("auth-code replay audit events = %d, want 1", len(events))
	}
	if events[0].agentID != testAgentID {
		t.Errorf("audit agent ID = %q, want %q", events[0].agentID, testAgentID)
	}
	trace := events[0].trace.(map[string]any)
	if trace["session_id"] != claims.SessionID || trace["client_id"] != testClientID {
		t.Errorf("audit trace = %+v", trace)
	}
}

func TestRefreshRotationAndScopeNarrowing(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	initial := mustIssueTokens(t, env)
	initialClaims, err := env.jwt.VerifyAccessToken(initial.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken(initial) error = %v", err)
	}

	env.now = env.now.Add(time.Minute)
	rotated, err := env.svc.Token(context.Background(), TokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: initial.RefreshToken,
		Client:       ClientCredentials{ID: testClientID},
		Scope:        "mcp:tools:read",
	})
	if err != nil {
		t.Fatalf("Token(refresh_token) error = %v", err)
	}
	if rotated.RefreshToken == initial.RefreshToken || len(rotated.RefreshToken) != 43 {
		t.Fatalf("refresh token was not rotated: old/new equal or invalid length")
	}
	if rotated.Scope != "mcp:tools:read" {
		t.Errorf("narrowed scope = %q, want mcp:tools:read", rotated.Scope)
	}
	rotatedClaims, err := env.jwt.VerifyAccessToken(rotated.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken(rotated) error = %v", err)
	}
	if rotatedClaims.SessionID != initialClaims.SessionID {
		t.Errorf("family ID changed on rotation: %q -> %q", initialClaims.SessionID, rotatedClaims.SessionID)
	}
	if rotatedClaims.Scope != "mcp:tools:read" || rotatedClaims.ExpiresAt != env.now.Add(testTTLAccess).Unix() {
		t.Errorf("rotated claims = %+v", rotatedClaims)
	}

	oldRecord, err := env.store.GetRefreshToken(context.Background(), hashOpaqueToken(initial.RefreshToken))
	if err != nil || string(oldRecord.ReplacedByHash) != string(hashOpaqueToken(rotated.RefreshToken)) {
		t.Fatalf("old refresh record replaced_by_hash = %x, %v", oldRecord.ReplacedByHash, err)
	}
	newRecord, err := env.store.GetRefreshToken(context.Background(), hashOpaqueToken(rotated.RefreshToken))
	if err != nil || newRecord.FamilyID != initialClaims.SessionID || strings.Join(newRecord.Scopes, " ") != "mcp:tools:read" {
		t.Fatalf("new refresh record = %+v, %v", newRecord, err)
	}

	second, err := env.svc.Token(context.Background(), refreshRequest(rotated.RefreshToken))
	if err != nil {
		t.Fatalf("second refresh error = %v", err)
	}
	if second.RefreshToken == rotated.RefreshToken || second.Scope != "mcp:tools:read" {
		t.Fatalf("second rotation = %+v", second)
	}
}

func TestRefreshFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		setup    func(t *testing.T, env *testEnv, initial TokenResponse)
		mutate   func(env *testEnv, req *TokenRequest)
		wantCode string
	}{
		{
			name:     "missing fields",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.RefreshToken = "" },
			wantCode: "invalid_request",
		},
		{
			name:     "unknown token",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.RefreshToken = "unknown-token" },
			wantCode: "invalid_grant",
		},
		{
			name:     "client mismatch",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Client.ID = "other-client" },
			wantCode: "invalid_grant",
		},
		{
			name:     "resource mismatch",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Resource = "https://other.example/mcp" },
			wantCode: "invalid_target",
		},
		{
			name:     "scope expansion",
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Scope = "mcp:tools:read mcp:billing:refund" },
			wantCode: "invalid_scope",
		},
		{
			name: "expired refresh token",
			setup: func(_ *testing.T, env *testEnv, _ TokenResponse) {
				env.now = env.now.Add(testTTLRefresh)
			},
			wantCode: "invalid_grant",
		},
		{
			name:     "agent removed",
			setup:    func(_ *testing.T, env *testEnv, _ TokenResponse) { env.catalog.remove(testAgentID) },
			wantCode: "invalid_grant",
		},
		{
			name: "agent scopes narrowed",
			setup: func(_ *testing.T, env *testEnv, _ TokenResponse) {
				env.catalog.set(testAgentID, testAgentSub, []string{"mcp:tools:read"})
			},
			wantCode: "invalid_grant",
		},
		{
			name: "requested scope no longer allowed",
			setup: func(_ *testing.T, env *testEnv, _ TokenResponse) {
				env.catalog.set(testAgentID, testAgentSub, []string{"mcp:tools:read"})
			},
			mutate:   func(_ *testEnv, req *TokenRequest) { req.Scope = "mcp:tools:call" },
			wantCode: "invalid_scope",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newTestEnv(t)
			initial := mustIssueTokens(t, env)
			if test.setup != nil {
				test.setup(t, env, initial)
			}
			req := refreshRequest(initial.RefreshToken)
			if test.mutate != nil {
				test.mutate(env, &req)
			}
			_, err := env.svc.Token(context.Background(), req)
			requireOAuthError(t, err, test.wantCode)
		})
	}

	t.Run("empty space scope uses existing", func(t *testing.T) {
		t.Parallel()
		env := newTestEnv(t)
		initial := mustIssueTokens(t, env)
		req := refreshRequest(initial.RefreshToken)
		req.Scope = "   "
		response, err := env.svc.Token(context.Background(), req)
		if err != nil {
			t.Fatalf("Token(blank scope) error = %v", err)
		}
		if response.Scope != "mcp:tools:read mcp:tools:call" {
			t.Errorf("blank scope response = %q, want existing scopes", response.Scope)
		}
	})
}

func TestRefreshTokenReuseRevokesWholeFamily(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	initial := mustIssueTokens(t, env)
	initialClaims, err := env.jwt.VerifyAccessToken(initial.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}

	rotated, err := env.svc.Token(context.Background(), refreshRequest(initial.RefreshToken))
	if err != nil {
		t.Fatalf("first refresh error = %v", err)
	}

	_, err = env.svc.Token(context.Background(), refreshRequest(initial.RefreshToken))
	requireOAuthError(t, err, "invalid_grant")

	active, err := env.store.IsTokenFamilyActive(context.Background(), initialClaims.SessionID, env.now)
	if err != nil || active {
		t.Fatalf("family active after refresh reuse = %v, %v, want false", active, err)
	}
	if _, err := env.svc.Token(context.Background(), refreshRequest(rotated.RefreshToken)); err == nil {
		t.Fatal("new refresh token still worked after reuse-triggered family revocation")
	}
	events := env.auditor.eventsByType("oauth.refresh_token.reuse")
	if len(events) == 0 {
		t.Fatal("refresh reuse did not emit security audit event")
	}
	trace := events[0].trace.(map[string]any)
	if trace["session_id"] != initialClaims.SessionID || trace["client_id"] != testClientID {
		t.Errorf("refresh reuse audit trace = %+v", trace)
	}

	t.Run("revoked token reuse also revokes family", func(t *testing.T) {
		t.Parallel()
		subEnv := newTestEnv(t)
		tokens := mustIssueTokens(t, subEnv)
		claims, verifyErr := subEnv.jwt.VerifyAccessToken(tokens.AccessToken, testAudience, subEnv.now)
		if verifyErr != nil {
			t.Fatalf("VerifyAccessToken() error = %v", verifyErr)
		}
		if err := subEnv.svc.Revoke(context.Background(), tokens.RefreshToken, ClientCredentials{ID: testClientID}); err != nil {
			t.Fatalf("Revoke() error = %v", err)
		}
		_, refreshErr := subEnv.svc.Token(context.Background(), refreshRequest(tokens.RefreshToken))
		requireOAuthError(t, refreshErr, "invalid_grant")
		if len(subEnv.auditor.eventsByType("oauth.refresh_token.reuse")) == 0 {
			t.Fatal("reuse of revoked token did not emit audit event")
		}
		if active, _ := subEnv.store.IsTokenFamilyActive(context.Background(), claims.SessionID, subEnv.now); active {
			t.Fatal("family active after revoked token reuse")
		}
	})

	t.Run("audit failure does not prevent family revocation", func(t *testing.T) {
		t.Parallel()
		subEnv := newTestEnv(t)
		initialTokens := mustIssueTokens(t, subEnv)
		claims, verifyErr := subEnv.jwt.VerifyAccessToken(initialTokens.AccessToken, testAudience, subEnv.now)
		if verifyErr != nil {
			t.Fatalf("VerifyAccessToken() error = %v", verifyErr)
		}
		if _, refreshErr := subEnv.svc.Token(context.Background(), refreshRequest(initialTokens.RefreshToken)); refreshErr != nil {
			t.Fatalf("first refresh error = %v", refreshErr)
		}
		subEnv.svc.auditor = failingAuditor{}
		_, err := subEnv.svc.Token(context.Background(), refreshRequest(initialTokens.RefreshToken))
		requireOAuthError(t, err, "invalid_grant")
		if active, _ := subEnv.store.IsTokenFamilyActive(context.Background(), claims.SessionID, subEnv.now); active {
			t.Fatal("family remained active when audit emission failed")
		}
	})
}

func TestRevokeBehavior(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)

	if err := env.svc.Revoke(ctx, "", ClientCredentials{ID: testClientID}); err == nil {
		t.Fatal("Revoke(empty token) error = nil, want OAuthError")
	} else {
		requireOAuthError(t, err, "invalid_request")
	}
	if err := env.svc.Revoke(ctx, "token", ClientCredentials{ID: ""}); err == nil {
		t.Fatal("Revoke(empty client) error = nil, want OAuthError")
	}
	if err := env.svc.Revoke(ctx, "unknown-token", ClientCredentials{ID: testClientID}); err != nil {
		t.Fatalf("Revoke(unknown token) error = %v, want nil", err)
	}

	tokens := mustIssueTokens(t, env)
	claims, err := env.jwt.VerifyAccessToken(tokens.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}
	if err := env.svc.Revoke(ctx, tokens.RefreshToken, ClientCredentials{ID: "wrong-client"}); err != nil {
		t.Fatalf("Revoke(wrong client) error = %v", err)
	}
	active, _ := env.store.IsTokenFamilyActive(ctx, claims.SessionID, env.now)
	if !active {
		t.Fatal("wrong-client revocation changed family state")
	}
	if err := env.svc.Revoke(ctx, tokens.RefreshToken, ClientCredentials{ID: testClientID}); err != nil {
		t.Fatalf("Revoke(refresh token) error = %v", err)
	}
	active, _ = env.store.IsTokenFamilyActive(ctx, claims.SessionID, env.now)
	if active {
		t.Fatal("family remained active after refresh-token revocation")
	}
	if len(env.auditor.eventsByType("oauth.token.revoked")) == 0 {
		t.Fatal("revocation did not emit audit event")
	}

	accessTokens := mustIssueTokens(t, env)
	accessClaims, err := env.jwt.VerifyAccessToken(accessTokens.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken(access) error = %v", err)
	}
	if err := env.svc.Revoke(ctx, accessTokens.AccessToken, ClientCredentials{ID: "wrong-client"}); err != nil {
		t.Fatalf("Revoke(access token, wrong client) error = %v", err)
	}
	active, _ = env.store.IsTokenFamilyActive(ctx, accessClaims.SessionID, env.now)
	if !active {
		t.Fatal("wrong-client access-token revocation changed family state")
	}
	if err := env.svc.Revoke(ctx, accessTokens.AccessToken, ClientCredentials{ID: testClientID}); err != nil {
		t.Fatalf("Revoke(access token) error = %v", err)
	}
	active, _ = env.store.IsTokenFamilyActive(ctx, accessClaims.SessionID, env.now)
	if active {
		t.Fatal("family remained active after access-token revocation")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := env.svc.Revoke(canceled, "token", ClientCredentials{ID: testClientID}); err == nil {
		t.Fatal("Revoke(canceled ctx) error = nil, want internal error")
	}
}

func TestTokenUnsupportedGrantAndInternalFailures(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	_, err := env.svc.Token(context.Background(), TokenRequest{GrantType: "password"})
	requireOAuthError(t, err, "unsupported_grant_type")

	result := mustAuthorize(t, env, validAuthorizeRequest())
	env.svc.random = failingReader{}
	_, err = env.svc.Token(context.Background(), exchangeRequest(result.Code))
	if err == nil {
		t.Fatal("Token(exchange with random failure) error = nil, want internal error")
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		t.Fatalf("random failure returned OAuthError %v, want internal error", err)
	}

	refreshEnv := newTestEnv(t)
	initial := mustIssueTokens(t, refreshEnv)
	refreshEnv.svc.random = failingReader{}
	_, err = refreshEnv.svc.Token(context.Background(), refreshRequest(initial.RefreshToken))
	if err == nil {
		t.Fatal("Token(refresh with random failure) error = nil, want internal error")
	}
}

func TestMetadata(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	meta := env.svc.Metadata()
	if meta.Issuer != testIssuer {
		t.Errorf("Issuer = %q, want %q", meta.Issuer, testIssuer)
	}
	if meta.AuthorizationEndpoint != testIssuer+"/oauth/authorize" ||
		meta.TokenEndpoint != testIssuer+"/oauth/token" ||
		meta.RevocationEndpoint != testIssuer+"/oauth/revoke" {
		t.Errorf("endpoints = %+v", meta)
	}
	if strings.Join(meta.ResponseTypesSupported, ",") != "code" {
		t.Errorf("response types = %v", meta.ResponseTypesSupported)
	}
	if strings.Join(meta.GrantTypesSupported, ",") != "authorization_code,refresh_token" {
		t.Errorf("grant types = %v", meta.GrantTypesSupported)
	}
	if strings.Join(meta.CodeChallengeMethodsSupported, ",") != "S256" {
		t.Errorf("PKCE methods = %v", meta.CodeChallengeMethodsSupported)
	}
	if strings.Join(meta.TokenEndpointAuthMethodsSupported, ",") != "none" {
		t.Errorf("client auth methods = %v", meta.TokenEndpointAuthMethodsSupported)
	}
	if !meta.AuthorizationResponseIssSupported {
		t.Error("authorization_response_iss_parameter_supported = false, want true")
	}
	if strings.HasPrefix(meta.AuthorizationEndpoint, "//") {
		t.Errorf("malformed endpoint = %q", meta.AuthorizationEndpoint)
	}
}

// changedClientStore returns the client as an operator changed it later.
type changedClientStore struct {
	store.OAuthStore
	change func(*store.Client)
}

func (s changedClientStore) GetClient(ctx context.Context, clientID string) (store.Client, error) {
	client, err := s.OAuthStore.GetClient(ctx, clientID)
	s.change(&client)
	return client, err
}

func TestChangedClientEndsItsGrants(t *testing.T) {
	t.Parallel()

	changes := map[string]func(*store.Client){
		"disabled":      func(client *store.Client) { client.Enabled = false },
		"another agent": func(client *store.Client) { client.AgentID = "other-agent" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newTestEnv(t)
			tokens := mustIssueTokens(t, env)
			code := mustAuthorize(t, env, validAuthorizeRequest()).Code
			env.svc.store = changedClientStore{OAuthStore: env.store, change: change}

			_, err := env.svc.Token(context.Background(), refreshRequest(tokens.RefreshToken))
			requireOAuthError(t, err, "invalid_grant")
			_, err = env.svc.Token(context.Background(), exchangeRequest(code))
			requireOAuthError(t, err, "invalid_grant")
		})
	}
}
