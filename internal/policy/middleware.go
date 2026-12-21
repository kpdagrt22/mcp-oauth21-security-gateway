package policy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
)

// SessionChecker verifies that the refresh-token family bound to an access
// token has not been revoked.
type SessionChecker interface {
	IsTokenFamilyActive(ctx context.Context, familyID string, now time.Time) (bool, error)
}

// Principal is the authenticated agent identity attached to a request context.
type Principal struct {
	Agent  Agent
	Claims oauth.Claims
}

type principalContextKey struct{}

var errAuthBackend = errors.New("policy: authentication backend unavailable")

// Authenticator verifies Bearer JWTs and binds them to active policy agents.
type Authenticator struct {
	policy    *Policy
	verifier  oauth.AccessTokenVerifier
	sessions  SessionChecker
	audience  string
	telemetry *observability.Telemetry
	now       func() time.Time
}

// WithTelemetry attaches observability instrumentation to the authenticator.
func (a *Authenticator) WithTelemetry(telemetry *observability.Telemetry) *Authenticator {
	a.telemetry = telemetry
	return a
}

// NewAuthenticator constructs an Authenticator.
func NewAuthenticator(p *Policy, verifier oauth.AccessTokenVerifier, sessions SessionChecker, audience string) (*Authenticator, error) {
	if p == nil {
		return nil, errors.New("policy: policy is required")
	}
	if verifier == nil {
		return nil, errors.New("policy: token verifier is required")
	}
	if sessions == nil {
		return nil, errors.New("policy: session checker is required")
	}
	if strings.TrimSpace(audience) == "" {
		return nil, errors.New("policy: audience is required")
	}
	return &Authenticator{
		policy:   p,
		verifier: verifier,
		sessions: sessions,
		audience: audience,
		now:      time.Now,
	}, nil
}

// Require wraps next with Bearer authentication and bound-agent verification.
func (a *Authenticator) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := a.telemetry.Start(r.Context(), "auth.verify", trace.SpanKindInternal)
		defer span.End()
		principal, err := a.authenticate(r.WithContext(ctx))
		if err != nil {
			span.SetAttributes(attribute.String("auth.outcome", "denied"))
			if errors.Is(err, errAuthBackend) {
				span.SetAttributes(attribute.Bool("auth.backend_error", true))
				a.telemetry.MCPDecision("deny")
				problem.WriteStatus(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication unavailable", "Authentication backend is temporarily unavailable.")
				return
			}
			a.telemetry.MCPDecision("deny")
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-gateway", error="invalid_token"`)
			problem.WriteStatus(w, http.StatusUnauthorized, "invalid_token", "Unauthorized", "A valid bound-agent bearer token is required.")
			return
		}
		span.SetAttributes(
			attribute.String("auth.outcome", "allowed"),
			attribute.Bool("auth.bound_agent", true),
		)
		ctx = context.WithValue(ctx, principalContextKey{}, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *Authenticator) authenticate(r *http.Request) (Principal, error) {
	token, err := extractBearerToken(r)
	if err != nil {
		return Principal{}, err
	}
	now := a.now().UTC()
	claims, err := a.verifier.VerifyAccessToken(token, a.audience, now)
	if err != nil {
		return Principal{}, err
	}
	agent, ok := a.policy.AgentByID(claims.AgentID)
	if !ok {
		return Principal{}, errors.New("policy: agent is not registered")
	}
	if claims.Subject != agent.Subject || agent.Subject != "agent:"+claims.AgentID {
		return Principal{}, errors.New("policy: token subject is not bound to agent")
	}
	for _, scope := range claims.Scopes() {
		if !contains(agent.Scopes, scope) {
			return Principal{}, errors.New("policy: token contains scope outside agent policy")
		}
	}
	active, err := a.sessions.IsTokenFamilyActive(r.Context(), claims.SessionID, now)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %v", errAuthBackend, err)
	}
	if !active {
		return Principal{}, errors.New("policy: token family is revoked")
	}
	return Principal{Agent: agent, Claims: claims}, nil
}

// PrincipalFromContext extracts the authenticated principal.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

func extractBearerToken(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", errors.New("policy: exactly one Authorization header is required")
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", errors.New("policy: malformed bearer authorization header")
	}
	return parts[1], nil
}
