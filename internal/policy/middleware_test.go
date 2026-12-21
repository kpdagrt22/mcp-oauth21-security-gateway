package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

const (
	testIssuer   = "https://issuer.example.test"
	testAudience = "https://gateway.example.test/mcp"
)

func newTestAuthenticator(t *testing.T) (*Authenticator, *oauth.JWTManager, *memory.Store, time.Time) {
	t.Helper()
	fixedNow := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	p := loadExamplePolicy(t)
	jwtManager, err := oauth.NewJWTManager(testIssuer, bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}
	st := memory.New()
	if err := st.CreateRefreshToken(context.Background(), store.RefreshToken{
		TokenHash: bytes.Repeat([]byte{0x44}, 32),
		FamilyID:  "family-1",
		ClientID:  "client-1",
		AgentID:   "support-triage",
		Subject:   "agent:support-triage",
		Audience:  testAudience,
		Scopes:    []string{"mcp:tools:read"},
		CreatedAt: fixedNow,
		ExpiresAt: fixedNow.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateRefreshToken() error = %v", err)
	}
	auth, err := NewAuthenticator(p, jwtManager, st, testAudience)
	if err != nil {
		t.Fatalf("NewAuthenticator() error = %v", err)
	}
	auth.now = func() time.Time { return fixedNow }
	return auth, jwtManager, st, fixedNow
}

func validClaims(now time.Time) oauth.Claims {
	return oauth.Claims{
		Issuer:    testIssuer,
		Subject:   "agent:support-triage",
		Audience:  testAudience,
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
		IssuedAt:  now.Unix(),
		JWTID:     "jti-1",
		Scope:     "mcp:tools:read",
		AgentID:   "support-triage",
		SessionID: "family-1",
		ClientID:  "client-1",
	}
}

func TestAuthenticatorValidTokenAttachesPrincipal(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	token, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}

	var captured Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromContext(r.Context())
		if !ok {
			t.Error("PrincipalFromContext() missing principal")
		}
		captured = principal
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	auth.Require(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%q", rec.Code, rec.Body.String())
	}
	if captured.Agent.ID != "support-triage" || captured.Claims.AgentID != "support-triage" || captured.Claims.SessionID != "family-1" {
		t.Fatalf("captured principal = %+v", captured)
	}
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("PrincipalFromContext(background) = true, want false")
	}
}

func TestAuthenticatorRejectsInvalidTokens(t *testing.T) {
	t.Parallel()
	auth, jwtManager, st, now := newTestAuthenticator(t)
	validToken, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}

	signWith := func(mutate func(*oauth.Claims)) string {
		claims := validClaims(now)
		if mutate != nil {
			mutate(&claims)
		}
		signed, signErr := jwtManager.SignAccessToken(claims)
		if signErr != nil {
			t.Fatalf("SignAccessToken() error = %v", signErr)
		}
		return signed
	}

	algNone := strings.Join([]string{
		"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0",
		strings.Split(validToken, ".")[1],
		"",
	}, ".")
	tampered := []byte(validToken)
	if tampered[len(tampered)-1] == 'A' {
		tampered[len(tampered)-1] = 'B'
	} else {
		tampered[len(tampered)-1] = 'A'
	}

	revokedToken := signWith(func(claims *oauth.Claims) { claims.SessionID = "revoked-family" })
	if err := st.RevokeTokenFamily(context.Background(), "family-1", now); err != nil {
		t.Fatalf("RevokeTokenFamily() error = %v", err)
	}

	tests := []struct {
		name     string
		headers  []string
		wantCode int
	}{
		{name: "missing header", headers: nil, wantCode: http.StatusUnauthorized},
		{name: "wrong scheme", headers: []string{"Basic abc"}, wantCode: http.StatusUnauthorized},
		{name: "extra header fields", headers: []string{"Bearer one two"}, wantCode: http.StatusUnauthorized},
		{name: "two authorization headers", headers: []string{"Bearer " + validToken, "Bearer " + validToken}, wantCode: http.StatusUnauthorized},
		{name: "tampered signature", headers: []string{"Bearer " + string(tampered)}, wantCode: http.StatusUnauthorized},
		{name: "alg none", headers: []string{"Bearer " + algNone}, wantCode: http.StatusUnauthorized},
		{name: "wrong audience", headers: []string{"Bearer " + signWith(func(c *oauth.Claims) { c.Audience = "https://other.example/mcp" })}, wantCode: http.StatusUnauthorized},
		{name: "wrong issuer", headers: []string{"Bearer " + signWith(func(c *oauth.Claims) { c.Issuer = "https://other-issuer.example" })}, wantCode: http.StatusUnauthorized},
		{name: "expired", headers: []string{"Bearer " + signWith(func(c *oauth.Claims) {
			c.IssuedAt = now.Add(-10 * time.Minute).Unix()
			c.ExpiresAt = now.Add(-time.Minute).Unix()
		})}, wantCode: http.StatusUnauthorized},
		{name: "unbound agent", headers: []string{"Bearer " + signWith(func(c *oauth.Claims) {
			c.AgentID = "unbound-agent"
			c.Subject = "agent:unbound-agent"
		})}, wantCode: http.StatusUnauthorized},
		{name: "subject mismatch", headers: []string{"Bearer " + signWith(func(c *oauth.Claims) { c.Subject = "agent:other" })}, wantCode: http.StatusUnauthorized},
		{name: "scope outside policy", headers: []string{"Bearer " + signWith(func(c *oauth.Claims) { c.Scope = "mcp:tools:read admin" })}, wantCode: http.StatusUnauthorized},
		{name: "revoked family", headers: []string{"Bearer " + validToken}, wantCode: http.StatusUnauthorized},
		{name: "unknown family", headers: []string{"Bearer " + revokedToken}, wantCode: http.StatusUnauthorized},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			called := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			for _, header := range test.headers {
				req.Header.Add("Authorization", header)
			}
			rec := httptest.NewRecorder()
			auth.Require(next).ServeHTTP(rec, req)

			if rec.Code != test.wantCode {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, test.wantCode, rec.Body.String())
			}
			if called {
				t.Fatal("next handler was called for invalid token")
			}
			if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, "Bearer") {
				t.Errorf("WWW-Authenticate = %q, want Bearer challenge", got)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Errorf("Content-Type = %q, want application/problem+json", got)
			}
			if strings.Contains(rec.Body.String(), validToken) {
				t.Error("problem body leaked bearer token")
			}
		})
	}
}

func TestAuthenticatorBackendFailureAndValidation(t *testing.T) {
	t.Parallel()

	auth, jwtManager, _, now := newTestAuthenticator(t)
	token, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}
	auth.sessions = failingSessions{}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler should not be called when session backend fails")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", rec.Header().Get("Content-Type"))
	}

	p := loadExamplePolicy(t)
	var nilVerifier oauth.AccessTokenVerifier
	var nilSessions SessionChecker
	if _, err := NewAuthenticator(nil, jwtManager, auth.sessions, testAudience); err == nil {
		t.Error("NewAuthenticator(nil policy) error = nil, want error")
	}
	if _, err := NewAuthenticator(p, nilVerifier, auth.sessions, testAudience); err == nil {
		t.Error("NewAuthenticator(nil verifier) error = nil, want error")
	}
	if _, err := NewAuthenticator(p, jwtManager, nilSessions, testAudience); err == nil {
		t.Error("NewAuthenticator(nil sessions) error = nil, want error")
	}
	if _, err := NewAuthenticator(p, jwtManager, auth.sessions, " "); err == nil {
		t.Error("NewAuthenticator(empty audience) error = nil, want error")
	}
}

type failingSessions struct{}

func (failingSessions) IsTokenFamilyActive(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("database unavailable")
}
