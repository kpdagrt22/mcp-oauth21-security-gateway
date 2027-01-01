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
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// SessionChecker verifies that the refresh-token family bound to an access
// token has not been revoked.
type SessionChecker interface {
	IsTokenFamilyActive(ctx context.Context, familyID string, now time.Time) (bool, error)
}

// DPoPReplayStore remembers DPoP proof identifiers so a proof cannot be
// replayed at another gateway. Store implementations provide it.
type DPoPReplayStore interface {
	UseOnce(ctx context.Context, proofHash []byte, expiresAt, now time.Time) (bool, error)
}

// Principal is the authenticated agent identity attached to a request context.
type Principal struct {
	Agent  Agent
	Claims oauth.Claims
	// Registration and Attestation are set when the agent registry is enforced.
	Registration *store.AgentRegistration
	Attestation  []string
}

type principalContextKey struct{}

var (
	errAuthBackend       = errors.New("policy: authentication backend unavailable")
	errDPoPNonceRequired = errors.New("policy: a fresh DPoP nonce is required")
)

// Authenticator verifies Bearer JWTs and binds them to active policy agents.
type Authenticator struct {
	policy            *Policy
	verifier          oauth.AccessTokenVerifier
	sessions          SessionChecker
	replay            DPoPReplayStore
	audience          string
	challenge         string
	dpopChallenge     string
	requireDPoP       bool
	requireMTLS       bool
	requireDPoPNonce  bool
	agentRegistry     AgentRegistry
	registryRequired  bool
	agentRequirements []string
	agentAuditor      AgentAuditor
	telemetry         *observability.Telemetry
	now               func() time.Time
}

// WithRequiredNonce requires DPoP proofs to carry a server-issued nonce.
func (a *Authenticator) WithRequiredNonce(require bool) *Authenticator {
	a.requireDPoPNonce = require
	return a
}

// WithRequiredBinding requires tokens presented to this authenticator to be
// DPoP-bound and/or certificate-bound. It is used when a server's configuration
// requires sender-constrained tokens even for older tokens.
func (a *Authenticator) WithRequiredBinding(requireDPoP, requireMTLS bool) *Authenticator {
	a.requireDPoP = requireDPoP
	a.requireMTLS = requireMTLS
	return a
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
	metadataURL, err := oauth.ProtectedResourceMetadataURL(audience)
	if err != nil {
		return nil, fmt.Errorf("policy: audience: %w", err)
	}
	auth := &Authenticator{
		policy:        p,
		verifier:      verifier,
		sessions:      sessions,
		audience:      audience,
		challenge:     `Bearer realm="mcp-gateway", resource_metadata="` + metadataURL + `"`,
		dpopChallenge: `DPoP realm="mcp-gateway", resource_metadata="` + metadataURL + `"`,
		now:           time.Now,
	}
	if replay, ok := sessions.(DPoPReplayStore); ok {
		auth.replay = replay
	}
	return auth, nil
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
			if errors.Is(err, errDPoPNonceRequired) {
				if manager, ok := a.verifier.(oauth.DPoPNonceManager); ok {
					w.Header().Set("DPoP-Nonce", manager.DPoPNonce(a.now().UTC()))
				}
				w.Header().Set("WWW-Authenticate", a.dpopChallenge+`, error="use_dpop_nonce"`)
				problem.WriteStatus(w, http.StatusUnauthorized, "use_dpop_nonce", "Unauthorized", "A fresh DPoP nonce is required.")
				return
			}
			challenge := a.challenge
			errorCode := "invalid_token"
			if errors.Is(err, oauth.ErrInvalidDPoPProof) {
				challenge = a.dpopChallenge
				errorCode = "invalid_dpop_proof"
			}
			// A request without credentials gets no error code (RFC 6750).
			if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values(oauth.DPoPHeader)) > 0 {
				challenge += `, error="` + errorCode + `"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			problem.WriteStatus(w, http.StatusUnauthorized, "invalid_token", "Unauthorized", "A valid bound-agent sender-constrained token is required.")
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
	scheme, token, err := extractAuthorization(r)
	if err != nil {
		return Principal{}, err
	}
	now := a.now().UTC()
	claims, err := a.verifier.VerifyAccessToken(token, a.audience, now)
	if err != nil {
		return Principal{}, err
	}
	binding := claims.TokenBinding()
	if a.requireDPoP && binding.DPoPJKT == "" {
		return Principal{}, fmt.Errorf("%w: a DPoP-bound token is required for this MCP server", oauth.ErrInvalidDPoPProof)
	}
	if a.requireMTLS && binding.CertThumbprint == "" {
		return Principal{}, errors.New("policy: a certificate-bound token is required for this MCP server")
	}
	switch scheme {
	case "DPoP":
		if binding.DPoPJKT == "" {
			return Principal{}, fmt.Errorf("%w: the DPoP authorization scheme requires a DPoP-bound token", oauth.ErrInvalidDPoPProof)
		}
		if err := a.verifyRequestProof(r, token, binding.DPoPJKT, now); err != nil {
			return Principal{}, err
		}
	case "Bearer":
		if binding.DPoPJKT != "" {
			return Principal{}, fmt.Errorf("%w: a DPoP-bound token requires the DPoP authorization scheme", oauth.ErrInvalidDPoPProof)
		}
	}
	if binding.CertThumbprint != "" {
		cert := oauth.VerifiedClientCertificate(r)
		if cert == nil || cert.Thumbprint != binding.CertThumbprint {
			return Principal{}, errors.New("policy: the TLS client certificate does not match the token binding")
		}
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
	var registration *store.AgentRegistration
	var verified []string
	if a.registryRequired {
		registered, attestationResult, err := a.checkAgentRegistry(r.Context(), r, claims, now)
		if err != nil {
			return Principal{}, err
		}
		registration = &registered
		verified = attestationResult
	}
	active, err := a.sessions.IsTokenFamilyActive(r.Context(), claims.SessionID, now)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %v", errAuthBackend, err)
	}
	if !active {
		return Principal{}, errors.New("policy: token family is revoked")
	}
	return Principal{Agent: agent, Claims: claims, Registration: registration, Attestation: verified}, nil
}

// PrincipalFromContext extracts the authenticated principal.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}

func (a *Authenticator) verifyRequestProof(r *http.Request, token, jkt string, now time.Time) error {
	values := r.Header.Values(oauth.DPoPHeader)
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return fmt.Errorf("%w: exactly one DPoP proof header is required", oauth.ErrInvalidDPoPProof)
	}
	proof, err := oauth.VerifyAccessTokenDPoP(values[0], r.Method, a.audience, token, now)
	if err != nil {
		return err
	}
	if proof.JKT != jkt {
		return fmt.Errorf("%w: DPoP proof key does not match the token binding", oauth.ErrInvalidDPoPProof)
	}
	if a.requireDPoPNonce {
		manager, ok := a.verifier.(oauth.DPoPNonceManager)
		if !ok || proof.Nonce == "" || !manager.ValidDPoPNonce(proof.Nonce, now) {
			return errDPoPNonceRequired
		}
	}
	if a.replay == nil {
		return fmt.Errorf("%w: DPoP replay store unavailable", errAuthBackend)
	}
	first, err := a.replay.UseOnce(r.Context(), oauth.DPoPReplayHash(proof.JKT, proof.JTI), now.Add(2*time.Minute), now)
	if err != nil {
		return fmt.Errorf("%w: %v", errAuthBackend, err)
	}
	if !first {
		return fmt.Errorf("%w: DPoP proof was already used", oauth.ErrInvalidDPoPProof)
	}
	return nil
}

func extractAuthorization(r *http.Request) (scheme, token string, err error) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", "", errors.New("policy: exactly one Authorization header is required")
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || parts[1] == "" {
		return "", "", errors.New("policy: malformed authorization header")
	}
	switch {
	case strings.EqualFold(parts[0], "Bearer"):
		return "Bearer", parts[1], nil
	case strings.EqualFold(parts[0], "DPoP"):
		return "DPoP", parts[1], nil
	default:
		return "", "", errors.New("policy: unsupported authorization scheme")
	}
}
