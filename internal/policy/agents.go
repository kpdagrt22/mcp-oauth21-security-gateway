package policy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// AgentRegistry resolves registered agent metadata and evidence requirements.
type AgentRegistry interface {
	GetAgent(ctx context.Context, agentID string) (store.AgentRegistration, error)
}

// AgentAuditor records registry/attestation decisions in the audit trail.
type AgentAuditor interface {
	Record(ctx context.Context, eventType, agentID string, trace any) error
}

// WithAgentRegistry configures runtime agent registry enforcement and
// attestation evidence requirements.
func (a *Authenticator) WithAgentRegistry(registry AgentRegistry, required bool, requirements []string, auditor AgentAuditor) *Authenticator {
	a.agentRegistry = registry
	a.registryRequired = required
	a.agentAuditor = auditor
	if requirements == nil {
		requirements = []string{attestation.EvidenceClientID}
	}
	a.agentRequirements = append([]string(nil), requirements...)
	return a
}

func (a *Authenticator) checkAgentRegistry(ctx context.Context, r *http.Request, claims oauth.Claims, now time.Time) (store.AgentRegistration, []string, error) {
	if a.agentRegistry == nil {
		return store.AgentRegistration{}, nil, fmt.Errorf("%w: agent registry unavailable", errAuthBackend)
	}
	registration, err := a.agentRegistry.GetAgent(ctx, claims.AgentID)
	if errors.Is(err, store.ErrNotFound) {
		a.recordAgentDenied(ctx, claims, nil, attestation.ErrNotRegistered)
		return store.AgentRegistration{}, nil, errors.New("policy: agent is not registered")
	}
	if err != nil {
		return store.AgentRegistration{}, nil, fmt.Errorf("%w: %v", errAuthBackend, err)
	}
	cert := oauth.VerifiedClientCertificate(r)
	evidence := attestation.Evidence{
		ClientID: claims.ClientID,
		DPoPJKT:  claims.TokenBinding().DPoPJKT,
		Scopes:   claims.Scopes(),
	}
	if cert != nil {
		evidence.CertificateSubject = cert.Subject
		evidence.CertificateURISANs = cert.URISANs
		evidence.CertificateDNSNames = cert.DNSNames
	}
	result, err := attestation.Check(registration, a.agentRequirements, evidence, now)
	if err != nil {
		a.recordAgentDenied(ctx, claims, &registration, err)
		return store.AgentRegistration{}, nil, fmt.Errorf("policy: agent registry check failed: %w", err)
	}
	return result.Registration, result.Verified, nil
}

func (a *Authenticator) recordAgentDenied(ctx context.Context, claims oauth.Claims, registration *store.AgentRegistration, cause error) {
	if a.agentAuditor == nil {
		return
	}
	record := map[string]any{
		"client_id":         claims.ClientID,
		"reason":            agentDenialReason(cause),
		"required_evidence": a.agentRequirements,
	}
	if registration != nil {
		record["agent_status"] = string(registration.Status)
		record["agent_version"] = registration.Version
		record["agent_image_digest"] = registration.ImageDigest
		record["agent_owner"] = registration.Owner
		record["agent_environment"] = registration.Environment
	}
	// Authentication already fails closed; audit errors must not change the HTTP response.
	_ = a.agentAuditor.Record(ctx, "mcp.agent.denied", claims.AgentID, record)
}

func agentDenialReason(err error) string {
	switch {
	case errors.Is(err, attestation.ErrNotRegistered):
		return "not_registered"
	case errors.Is(err, attestation.ErrNotActive):
		return "not_active"
	case errors.Is(err, attestation.ErrReviewExpired):
		return "review_expired"
	case errors.Is(err, attestation.ErrEvidenceMissing):
		return "evidence_missing"
	case errors.Is(err, attestation.ErrEvidenceMismatch):
		return "evidence_mismatch"
	case errors.Is(err, attestation.ErrScopeNotAllowed):
		return "scope_not_allowed"
	default:
		return "registry_error"
	}
}
