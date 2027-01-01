package oauth

import (
	"context"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func testAgentRegistration() store.AgentRegistration {
	return store.AgentRegistration{
		AgentID:       testAgentID,
		Owner:         "support-platform",
		Team:          "support",
		Environment:   "test",
		AllowedScopes: []string{"mcp:tools:read", "mcp:tools:call"},
		Version:       "1.2.3",
		ImageDigest:   "sha256:" + strings.Repeat("a", 64),
		ClientID:      testClientID,
		Status:        store.AgentActive,
		ApprovedBy:    "alice",
		Reason:        "test registration",
	}
}

func enableTestAgentRegistry(env *testEnv, evidence ...string) {
	env.svc.cfg.AgentRegistryRequired = true
	if evidence == nil {
		evidence = []string{attestation.EvidenceClientID}
	}
	env.svc.cfg.AgentAttestation = evidence
}

func putTestAgent(t *testing.T, env *testEnv, mutate func(*store.AgentRegistration)) {
	t.Helper()
	registration := testAgentRegistration()
	if mutate != nil {
		mutate(&registration)
	}
	if err := env.store.PutAgent(context.Background(), registration); err != nil {
		t.Fatalf("PutAgent() error = %v", err)
	}
}

func TestAgentRegistryRejectsUnregisteredInactiveAndExpiredAgents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	env := newTestEnv(t)
	enableTestAgentRegistry(env)
	_, err := env.svc.Authorize(ctx, validAuthorizeRequest())
	requireOAuthError(t, err, "unauthorized_client")

	for name, mutate := range map[string]func(*store.AgentRegistration){
		"suspended":      func(r *store.AgentRegistration) { r.Status = store.AgentSuspended },
		"retired":        func(r *store.AgentRegistration) { r.Status = store.AgentRetired },
		"review expired": func(r *store.AgentRegistration) { r.ReviewExpiresAt = env.now.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			enableTestAgentRegistry(env)
			putTestAgent(t, env, mutate)
			_, err := env.svc.Authorize(ctx, validAuthorizeRequest())
			requireOAuthError(t, err, "unauthorized_client")
		})
	}

	// A code issued while the agent was active cannot be exchanged after suspension.
	env = newTestEnv(t)
	putTestAgent(t, env, nil)
	enableTestAgentRegistry(env)
	code := mustAuthorize(t, env, validAuthorizeRequest()).Code
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.Status = store.AgentSuspended })
	_, err = env.svc.Token(ctx, exchangeRequest(code))
	requireOAuthError(t, err, "invalid_grant")

	// The code was not consumed by the registry refusal and works once active again.
	putTestAgent(t, env, nil)
	if _, err := env.svc.Token(ctx, exchangeRequest(code)); err != nil {
		t.Fatalf("Token() after reactivation error = %v", err)
	}

	// Active registration works.
	env = newTestEnv(t)
	putTestAgent(t, env, nil)
	enableTestAgentRegistry(env)
	if _, err := env.svc.Token(ctx, exchangeRequest(mustAuthorize(t, env, validAuthorizeRequest()).Code)); err != nil {
		t.Fatalf("Token() with active registered agent error = %v", err)
	}
}

func TestAgentRegistryClientBindingAndScopeCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	env := newTestEnv(t)
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.ClientID = "other-client" })
	enableTestAgentRegistry(env)
	_, err := env.svc.Authorize(ctx, validAuthorizeRequest())
	requireOAuthError(t, err, "unauthorized_client")

	// Align the expected client; authorization succeeds.
	putTestAgent(t, env, nil)
	code := mustAuthorize(t, env, validAuthorizeRequest()).Code
	// If the expected client changes before exchange, the code is refused.
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.ClientID = "other-client" })
	_, err = env.svc.Token(ctx, exchangeRequest(code))
	requireOAuthError(t, err, "invalid_grant")
	putTestAgent(t, env, nil)
	response, err := env.svc.Token(ctx, exchangeRequest(code))
	if err != nil {
		t.Fatalf("Token() with matching client error = %v", err)
	}
	if response.Scope != "mcp:tools:read mcp:tools:call" {
		t.Errorf("response scope = %q", response.Scope)
	}

	// The registry scope ceiling filters authorized scopes.
	env = newTestEnv(t)
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.AllowedScopes = []string{"mcp:tools:read"} })
	enableTestAgentRegistry(env)
	req := validAuthorizeRequest()
	code = mustAuthorize(t, env, req).Code
	allowed, err := env.svc.Token(ctx, exchangeRequest(code))
	if err != nil {
		t.Fatalf("Token() with narrowed scope error = %v", err)
	}
	if allowed.Scope != "mcp:tools:read" {
		t.Errorf("narrowed scope = %q, want mcp:tools:read", allowed.Scope)
	}

	// A request for a scope outside the ceiling is refused at authorization.
	outside := validAuthorizeRequest()
	outside.Scope = "mcp:tools:call"
	_, err = env.svc.Authorize(ctx, outside)
	requireOAuthError(t, err, "invalid_scope")

	// Tightening the ceiling after authorization refuses the existing code.
	env = newTestEnv(t)
	putTestAgent(t, env, nil)
	enableTestAgentRegistry(env)
	code = mustAuthorize(t, env, validAuthorizeRequest()).Code
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.AllowedScopes = []string{"mcp:tools:call"} })
	_, err = env.svc.Token(ctx, exchangeRequest(code))
	requireOAuthError(t, err, "invalid_grant")

	// Refreshing refuses a scope that the registry no longer allows.
	env = newTestEnv(t)
	putTestAgent(t, env, nil)
	enableTestAgentRegistry(env)
	tokens := mustIssueTokens(t, env)
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.AllowedScopes = []string{"mcp:tools:read"} })
	_, err = env.svc.Token(ctx, refreshRequest(tokens.RefreshToken))
	requireOAuthError(t, err, "invalid_grant")
}

func TestAgentRegistryWorkloadIdentityAttestation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)
	identity := "spiffe://example.test/ns/support/sa/support-triage"
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.WorkloadIdentity = identity })
	enableTestAgentRegistry(env, attestation.EvidenceClientID, attestation.EvidenceWorkloadIdentity)

	// Workload identity is not known at authorization, so the code can be issued.
	code := mustAuthorize(t, env, validAuthorizeRequest()).Code
	_, wrongCert := newTestClientCertificate(t, "other", "spiffe://example.test/ns/other/sa/other")

	req := exchangeRequest(code)
	_, err := env.svc.Token(ctx, req)
	requireOAuthError(t, err, "invalid_grant")
	req = exchangeRequest(code)
	req.Client.Certificate = wrongCert
	_, err = env.svc.Token(ctx, req)
	requireOAuthError(t, err, "invalid_grant")

	_, certInfo := newTestClientCertificate(t, "support-triage", identity)
	req = exchangeRequest(code)
	req.Client.Certificate = certInfo
	response, err := env.svc.Token(ctx, req)
	if err != nil {
		t.Fatalf("Token() with matching workload identity error = %v", err)
	}
	claims, err := env.jwt.VerifyAccessToken(response.AccessToken, testAudience, env.now)
	if err != nil || claims.Confirmation == nil || claims.Confirmation.X5TS256 != certInfo.Thumbprint {
		t.Fatalf("claims = %+v, %v", claims, err)
	}

	// Refresh must present the same certificate and workload identity.
	refresh := refreshRequest(response.RefreshToken)
	refresh.Client.Certificate = certInfo
	if _, err := env.svc.Token(ctx, refresh); err != nil {
		t.Fatalf("refresh with matching workload identity error = %v", err)
	}

	// Missing workload identity in the registry fails closed at token exchange.
	env2 := newTestEnv(t)
	putTestAgent(t, env2, func(r *store.AgentRegistration) { r.WorkloadIdentity = "" })
	enableTestAgentRegistry(env2, attestation.EvidenceClientID, attestation.EvidenceWorkloadIdentity)
	code = mustAuthorize(t, env2, validAuthorizeRequest()).Code
	req = exchangeRequest(code)
	req.Client.Certificate = certInfo
	_, err = env2.svc.Token(ctx, req)
	requireOAuthError(t, err, "invalid_grant")
}

func TestAgentRegistryDPoPKeyAttestation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)
	key := newTestDPoPKey(t, jose.ES256)
	otherKey := newTestDPoPKey(t, jose.ES256)
	tokenURL := testIssuer + "/oauth/token"

	putTestAgent(t, env, func(r *store.AgentRegistration) { r.PublicKeyThumbprint = key.jkt })
	enableTestAgentRegistry(env, attestation.EvidenceClientID, attestation.EvidenceDPoPKey)
	code := mustAuthorize(t, env, validAuthorizeRequest()).Code

	req := exchangeRequest(code)
	_, err := env.svc.Token(ctx, req)
	requireOAuthError(t, err, "invalid_grant")

	req = exchangeRequest(code)
	req.DPoPProof = otherKey.proof(t, "POST", tokenURL, env.now, "agent-other-key", nil)
	_, err = env.svc.Token(ctx, req)
	requireOAuthError(t, err, "invalid_grant")

	req = exchangeRequest(code)
	req.DPoPProof = key.proof(t, "POST", tokenURL, env.now, "agent-matching-key", nil)
	response, err := env.svc.Token(ctx, req)
	if err != nil {
		t.Fatalf("Token() with matching DPoP key error = %v", err)
	}
	if response.TokenType != "DPoP" {
		t.Fatalf("TokenType = %q, want DPoP", response.TokenType)
	}
	claims, err := env.jwt.VerifyAccessToken(response.AccessToken, testAudience, env.now)
	if err != nil || claims.Confirmation == nil || claims.Confirmation.JKT != key.jkt {
		t.Fatalf("claims = %+v, %v", claims, err)
	}

	// Refresh requires proof from the same registered key.
	refresh := refreshRequest(response.RefreshToken)
	refresh.DPoPProof = key.proof(t, "POST", tokenURL, env.now, "agent-refresh", nil)
	if _, err := env.svc.Token(ctx, refresh); err != nil {
		t.Fatalf("refresh with registered DPoP key error = %v", err)
	}
}

func TestAgentRegistryCompanyAccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, provider := newAccessEnv(t, supportGroup)
	registration := testAgentRegistration()
	registration.ClientID = "vscode"
	if err := env.store.PutAgent(ctx, registration); err != nil {
		t.Fatal(err)
	}
	enableTestAgentRegistry(env, attestation.EvidenceClientID)
	response, claims := env.mustGetAccess(t, accessRequest(provider.sign(t, provider.statement(env.now, nil))))
	if response.RefreshToken != "" || claims.AgentID != testAgentID || claims.ClientID != "vscode" {
		t.Fatalf("response/claims = %+v / %+v", response, claims)
	}

	registration.Status = store.AgentSuspended
	if err := env.store.PutAgent(ctx, registration); err != nil {
		t.Fatal(err)
	}
	_, err := env.svc.Token(ctx, accessRequest(provider.sign(t, provider.statement(env.now, nil))))
	requireOAuthError(t, err, "invalid_grant")
	if refused := env.auditor.eventsByType("oauth.company_access.refused"); len(refused) != 1 {
		t.Fatalf("company access refusal audit records = %d, want 1", len(refused))
	}
}

func TestAgentRegistryRejectsCrossKindEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := newTestEnv(t)
	// The agent exists but the registry entry lacks the required evidence field.
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.ClientID = "" })
	enableTestAgentRegistry(env, attestation.EvidenceClientID)
	_, err := env.svc.Authorize(ctx, validAuthorizeRequest())
	requireOAuthError(t, err, "unauthorized_client")

	// A service using "none" still enforces lifecycle and scope ceiling.
	env = newTestEnv(t)
	putTestAgent(t, env, func(r *store.AgentRegistration) { r.ClientID = "someone-else" })
	enableTestAgentRegistry(env)
	env.svc.cfg.AgentAttestation = []string{}
	if _, err := env.svc.Authorize(ctx, validAuthorizeRequest()); err != nil {
		t.Fatalf("Authorize() with evidence none error = %v", err)
	}
}
