package oauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
)

func oauthMetricsText(t *testing.T, env *testEnv) string {
	t.Helper()
	rec := httptest.NewRecorder()
	env.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", rec.Code)
	}
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	return string(body)
}

func TestOAuthMetricsAndSpans(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	ctx := context.Background()

	rejected := validAuthorizeRequest()
	rejected.CodeChallengeMethod = "plain"
	_, err := env.svc.Authorize(ctx, rejected)
	requireOAuthError(t, err, "invalid_request")

	authorized := mustAuthorize(t, env, validAuthorizeRequest())
	tokens := mustExchange(t, env, authorized.Code)
	rotated, err := env.svc.Token(ctx, refreshRequest(tokens.RefreshToken))
	if err != nil {
		t.Fatalf("refresh error = %v", err)
	}
	_, err = env.svc.Token(ctx, refreshRequest(tokens.RefreshToken))
	requireOAuthError(t, err, "invalid_grant")
	if rotated.RefreshToken == "" {
		t.Fatal("rotated refresh token empty")
	}

	metricsBody := oauthMetricsText(t, env)
	for _, expected := range []string{
		`gateway_oauth_events_total{event="authorize"} 1`,
		`gateway_oauth_events_total{event="token_issued"} 1`,
		`gateway_oauth_events_total{event="refresh_rotated"} 1`,
		`gateway_oauth_events_total{event="refresh_reuse_detected"} 1`,
		`gateway_oauth_events_total{event="rejected"} 2`,
		`gateway_oauth_rejections_total{reason="invalid_request"} 1`,
		`gateway_oauth_rejections_total{reason="invalid_grant"} 1`,
	} {
		if !strings.Contains(metricsBody, expected) {
			t.Errorf("metrics missing %q:\n%s", expected, metricsBody)
		}
	}
	for _, sensitive := range []string{authorized.Code, tokens.AccessToken, tokens.RefreshToken, testClientID, testAgentID} {
		if strings.Contains(metricsBody, sensitive) {
			t.Errorf("OAuth metrics leaked sensitive/unbounded value %q", sensitive)
		}
	}

	if err := env.tracerProvider.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	names := map[string]int{}
	errorCodes := map[string]string{}
	for _, span := range env.exporter.GetSpans() {
		names[span.Name]++
		for _, attr := range span.Attributes {
			if attr.Key == attribute.Key("oauth.error_code") {
				errorCodes[span.Name] = attr.Value.AsString()
			}
		}
	}
	for _, want := range []string{"oauth.authorize", "oauth.token"} {
		if names[want] == 0 {
			t.Errorf("missing span %q in %v", want, names)
		}
	}
	if errorCodes["oauth.authorize"] != "invalid_request" {
		t.Errorf("oauth.authorize error attribute = %q, want invalid_request", errorCodes["oauth.authorize"])
	}
	if errorCodes["oauth.token"] != "invalid_grant" {
		t.Errorf("oauth.token error attribute = %q, want invalid_grant", errorCodes["oauth.token"])
	}
}

func TestOAuthRevokeAndInternalRejectionMetrics(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	ctx := context.Background()

	tokens := mustIssueTokens(t, env)
	if err := env.svc.Revoke(ctx, tokens.RefreshToken, ClientCredentials{ID: testClientID}); err != nil {
		t.Fatalf("Revoke() error = %v", err)
	}
	if err := env.svc.Revoke(ctx, "", ClientCredentials{ID: testClientID}); err == nil {
		t.Fatal("Revoke(empty) error = nil, want error")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := env.svc.Token(canceled, TokenRequest{GrantType: "password"}); err == nil {
		t.Fatal("Token(unsupported grant) error = nil, want error")
	}

	metricsBody := oauthMetricsText(t, env)
	for _, expected := range []string{
		`gateway_oauth_events_total{event="authorize"} 1`,
		`gateway_oauth_events_total{event="token_issued"} 1`,
		`gateway_oauth_events_total{event="revoked"} 1`,
		`gateway_oauth_events_total{event="rejected"} 2`,
		`gateway_oauth_rejections_total{reason="invalid_request"} 1`,
		`gateway_oauth_rejections_total{reason="unsupported_grant_type"} 1`,
	} {
		if !strings.Contains(metricsBody, expected) {
			t.Errorf("metrics missing %q:\n%s", expected, metricsBody)
		}
	}
	if err := env.tracerProvider.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush() error = %v", err)
	}
	revokeSpans := 0
	for _, span := range env.exporter.GetSpans() {
		if span.Name == "oauth.revoke" {
			revokeSpans++
		}
	}
	if revokeSpans != 2 {
		t.Errorf("oauth.revoke spans = %d, want 2", revokeSpans)
	}
}
