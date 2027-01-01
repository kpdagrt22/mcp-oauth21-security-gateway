package policy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func decodeProblemBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Fatalf("Content-Type = %q, want application/problem+json", got)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode Problem body: %v; body=%q", err, rec.Body.String())
	}
	return payload
}

type failingAgentRegistry struct{}

func (failingAgentRegistry) GetAgent(context.Context, string) (store.AgentRegistration, error) {
	return store.AgentRegistration{}, errors.New("database unavailable")
}

type failingReplayStore struct{}

func (failingReplayStore) UseOnce(context.Context, []byte, time.Time, time.Time) (bool, error) {
	return false, errors.New("database unavailable")
}

func TestAuthenticatorRegistryBackendFailure(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	auth.WithAgentRegistry(failingAgentRegistry{}, true, []string{"client_id"}, nil)
	token, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler called during registry outage")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%q", rec.Code, rec.Body.String())
	}
	payload := decodeProblemBody(t, rec)
	if payload["error"] != "auth_unavailable" {
		t.Errorf("error = %v, want auth_unavailable", payload["error"])
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), "database unavailable") {
		t.Error("response leaked token or dependency error")
	}
}

func TestAuthenticatorReplayBackendFailure(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	auth.replay = failingReplayStore{}
	key := newPolicyDPoPKey(t, jose.ES256)
	claims := validClaims(now)
	claims.Confirmation = &oauth.Confirmation{JKT: key.jkt}
	token, err := jwtManager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", key.proof(t, http.MethodPost, testAudience, token, now, "replay-outage", nil))
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler called during replay-store outage")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%q", rec.Code, rec.Body.String())
	}
	payload := decodeProblemBody(t, rec)
	if payload["error"] != "auth_unavailable" {
		t.Errorf("error = %v, want auth_unavailable", payload["error"])
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), "database unavailable") {
		t.Error("response leaked token or dependency error")
	}
}
