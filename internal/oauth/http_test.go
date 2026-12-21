package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newTestMux(t *testing.T, env *testEnv) *http.ServeMux {
	t.Helper()
	handler, err := NewHandler(env.svc)
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}
	mux := http.NewServeMux()
	handler.Register(mux)
	return mux
}

func authorizeQuery(req AuthorizeRequest) url.Values {
	values := url.Values{}
	values.Set("response_type", req.ResponseType)
	values.Set("client_id", req.ClientID)
	values.Set("redirect_uri", req.RedirectURI)
	values.Set("resource", req.Resource)
	values.Set("code_challenge", req.CodeChallenge)
	values.Set("code_challenge_method", req.CodeChallengeMethod)
	if req.Scope != "" {
		values.Set("scope", req.Scope)
	}
	if req.State != "" {
		values.Set("state", req.State)
	}
	return values
}

func tokenForm(req TokenRequest) url.Values {
	values := url.Values{}
	values.Set("grant_type", req.GrantType)
	if req.Code != "" {
		values.Set("code", req.Code)
	}
	if req.RedirectURI != "" {
		values.Set("redirect_uri", req.RedirectURI)
	}
	if req.ClientID != "" {
		values.Set("client_id", req.ClientID)
	}
	if req.CodeVerifier != "" {
		values.Set("code_verifier", req.CodeVerifier)
	}
	if req.Resource != "" {
		values.Set("resource", req.Resource)
	}
	if req.RefreshToken != "" {
		values.Set("refresh_token", req.RefreshToken)
	}
	if req.Scope != "" {
		values.Set("scope", req.Scope)
	}
	return values
}

func formRequest(method, target string, values url.Values) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func decodeProblem(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rec.Code < 400 {
		t.Fatalf("expected error status, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json", got)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode Problem body: %v; body=%q", err, rec.Body.String())
	}
	return payload
}

func TestHandlerMetadataAndAuthorizeGetPost(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	mux := newTestMux(t, env)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("metadata headers = %v", rec.Header())
	}
	var metadata MetadataResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &metadata); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if metadata.Issuer != testIssuer || metadata.TokenEndpoint != testIssuer+"/oauth/token" {
		t.Errorf("metadata = %+v", metadata)
	}

	valid := authorizeQuery(validAuthorizeRequest())
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+valid.Encode(), nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("GET authorize status = %d, want 302; body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("authorize Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	location := rec.Header().Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse Location error = %v", err)
	}
	if parsed.Query().Get("existing") != "1" || parsed.Query().Get("state") != "state-123" || len(codeFromRedirect(t, location)) != 43 {
		t.Errorf("GET authorize Location = %q", location)
	}

	postValues := authorizeQuery(validAuthorizeRequest())
	postValues.Set("state", "post-state")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/authorize", postValues))
	if rec.Code != http.StatusFound {
		t.Fatalf("POST authorize status = %d, want 302; body=%q", rec.Code, rec.Body.String())
	}
	postLocation := rec.Header().Get("Location")
	postParsed, err := url.Parse(postLocation)
	if err != nil || postParsed.Query().Get("state") != "post-state" || postParsed.Query().Get("code") == "" {
		t.Errorf("POST authorize Location = %q, err=%v", postLocation, err)
	}
}

func TestHandlerAuthorizeErrors(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	mux := newTestMux(t, env)

	plain := authorizeQuery(validAuthorizeRequest())
	plain.Set("code_challenge_method", "plain")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+plain.Encode(), nil))
	payload := decodeProblem(t, rec)
	if rec.Code != http.StatusBadRequest || payload["error"] != "invalid_request" {
		t.Errorf("plain PKCE response = %d %v", rec.Code, payload)
	}

	badType := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(`{"response_type":"code"}`))
	badType.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, badType)
	payload = decodeProblem(t, rec)
	if payload["error"] != "invalid_request" {
		t.Errorf("wrong content type payload = %v", payload)
	}

	oversized := authorizeQuery(validAuthorizeRequest())
	oversized.Set("state", strings.Repeat("s", int(maxOAuthFormBytes)+1024))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/authorize", oversized))
	payload = decodeProblem(t, rec)
	if payload["error"] != "invalid_request" {
		t.Errorf("oversized form payload = %v", payload)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery(validAuthorizeRequest()).Encode(), nil).WithContext(canceledCtx)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	payload = decodeProblem(t, rec)
	if rec.Code != http.StatusInternalServerError || payload["status"] != float64(http.StatusInternalServerError) || !strings.Contains(payload["type"].(string), "server_error") {
		t.Errorf("canceled context response = %d %v", rec.Code, payload)
	}
}

func TestHandlerTokenAndRevokeFlow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)
	mux := newTestMux(t, env)

	authResult := mustAuthorize(t, env, validAuthorizeRequest())
	req := exchangeRequest(authResult.Code)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/token", tokenForm(req)))
	if rec.Code != http.StatusOK {
		t.Fatalf("token status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Pragma") != "no-cache" {
		t.Errorf("token cache headers = %v", rec.Header())
	}
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Errorf("token Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	var tokenResponse TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenResponse); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokenResponse.AccessToken == "" || tokenResponse.RefreshToken == "" || tokenResponse.TokenType != "Bearer" {
		t.Fatalf("token response = %+v", tokenResponse)
	}
	if strings.Contains(rec.Body.String(), authResult.Code) {
		t.Error("token response leaked raw authorization code")
	}

	// Replay through HTTP maps to RFC 9457 invalid_grant.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/token", tokenForm(req)))
	payload := decodeProblem(t, rec)
	if rec.Code != http.StatusBadRequest || payload["error"] != "invalid_grant" {
		t.Errorf("replay response = %d %v", rec.Code, payload)
	}
	if strings.Contains(rec.Body.String(), authResult.Code) || strings.Contains(rec.Body.String(), tokenResponse.RefreshToken) {
		t.Error("problem response leaked code or token")
	}

	// Refresh grant through HTTP after replay is rejected because family revoked.
	refreshValues := tokenForm(refreshRequest(tokenResponse.RefreshToken))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/token", refreshValues))
	payload = decodeProblem(t, rec)
	if payload["error"] != "invalid_grant" {
		t.Errorf("refresh response = %d %v", rec.Code, payload)
	}

	unsupported := url.Values{"grant_type": {"password"}}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/token", unsupported))
	payload = decodeProblem(t, rec)
	if payload["error"] != "unsupported_grant_type" {
		t.Errorf("unsupported grant payload = %v", payload)
	}

	badType := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("grant_type=password"))
	badType.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, badType)
	payload = decodeProblem(t, rec)
	if payload["error"] != "invalid_request" {
		t.Errorf("bad token content type payload = %v", payload)
	}

	// Fresh flow for revocation and server errors.
	authResult = mustAuthorize(t, env, validAuthorizeRequest())
	req = exchangeRequest(authResult.Code)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/token", tokenForm(req)))
	if rec.Code != http.StatusOK {
		t.Fatalf("second token status = %d, body=%q", rec.Code, rec.Body.String())
	}
	tokenResponse = TokenResponse{}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenResponse); err != nil {
		t.Fatalf("decode second token response: %v", err)
	}
	if !strings.Contains(tokenResponse.AccessToken, ".") {
		t.Fatal("access token is not JWT-shaped")
	}
	revokedClaims, err := env.jwt.VerifyAccessToken(tokenResponse.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatalf("VerifyAccessToken(before revoke) error = %v", err)
	}
	if active, activeErr := env.store.IsTokenFamilyActive(ctx, revokedClaims.SessionID, env.now); activeErr != nil || !active {
		t.Fatalf("family active before revoke = %v, %v, want true", active, activeErr)
	}

	revokeValues := url.Values{"token": {tokenResponse.RefreshToken}, "client_id": {testClientID}}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/revoke", revokeValues))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("revoke response = %d body=%q headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	if active, activeErr := env.store.IsTokenFamilyActive(ctx, revokedClaims.SessionID, env.now); activeErr != nil || active {
		t.Errorf("family active after revoke = %v, %v, want false", active, activeErr)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/revoke", url.Values{"client_id": {testClientID}}))
	payload = decodeProblem(t, rec)
	if payload["error"] != "invalid_request" {
		t.Errorf("revoke missing token payload = %v", payload)
	}

	badRevokeType := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader("token=x"))
	badRevokeType.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, badRevokeType)
	payload = decodeProblem(t, rec)
	if payload["error"] != "invalid_request" {
		t.Errorf("revoke bad content type payload = %v", payload)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm(TokenRequest{
		GrantType: "authorization_code", Code: "some-code", RedirectURI: testRedirect,
		ClientID: testClientID, CodeVerifier: testVerifier, Resource: testAudience,
	}).Encode())).WithContext(canceledCtx)
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, tokenReq)
	payload = decodeProblem(t, rec)
	if rec.Code != http.StatusInternalServerError || payload["status"] != float64(http.StatusInternalServerError) || !strings.Contains(payload["type"].(string), "server_error") {
		t.Errorf("token canceled context response = %d %v", rec.Code, payload)
	}

	revokeReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(revokeValues.Encode())).WithContext(canceledCtx)
	revokeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, revokeReq)
	payload = decodeProblem(t, rec)
	if rec.Code != http.StatusInternalServerError || payload["status"] != float64(http.StatusInternalServerError) || !strings.Contains(payload["type"].(string), "server_error") {
		t.Errorf("revoke canceled context response = %d %v", rec.Code, payload)
	}
}

func TestHandlerValidationAndParseForm(t *testing.T) {
	t.Parallel()
	if _, err := NewHandler(nil); err == nil {
		t.Fatal("NewHandler(nil) error = nil, want error")
	}
	env := newTestEnv(t)
	if _, err := NewHandler(env.svc); err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/oauth/authorize", nil)
	if _, err := parseOAuthForm(rec, req); err == nil {
		t.Fatal("parseOAuthForm(PUT) error = nil, want error")
	}
}
