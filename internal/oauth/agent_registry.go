package oauth

import (
	"context"
	"errors"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func (s *Service) loadAgentRegistration(ctx context.Context, agentID string) (store.AgentRegistration, error) {
	registry, ok := s.store.(store.AgentRegistryStore)
	if !ok {
		return store.AgentRegistration{}, operationError("agent registry is unavailable", errors.New("store does not support agent registry"))
	}
	registration, err := registry.GetAgent(ctx, agentID)
	if errors.Is(err, store.ErrNotFound) {
		return store.AgentRegistration{}, attestation.ErrNotRegistered
	}
	if err != nil {
		return store.AgentRegistration{}, operationError("load agent registration", err)
	}
	return registration, nil
}

func isOperationError(err error) bool {
	var op *oauthOperationError
	return errors.As(err, &op)
}

func registryDescription(err error) string {
	switch {
	case errors.Is(err, attestation.ErrNotRegistered):
		return "agent is not registered"
	case errors.Is(err, attestation.ErrNotActive):
		return "agent is not active in the agent registry"
	case errors.Is(err, attestation.ErrReviewExpired):
		return "agent review has expired"
	case errors.Is(err, attestation.ErrEvidenceMissing), errors.Is(err, attestation.ErrEvidenceMismatch):
		return "agent attestation evidence is missing or does not match the registry"
	case errors.Is(err, attestation.ErrScopeNotAllowed):
		return "a token scope is not allowed by the agent registry"
	default:
		return "the agent registry denied the request"
	}
}

func evidenceFor(cert *ClientCertificate, binding TokenBinding, clientID string, scopes []string) attestation.Evidence {
	evidence := attestation.Evidence{ClientID: clientID, DPoPJKT: binding.DPoPJKT, Scopes: scopes}
	if cert != nil {
		evidence.CertificateSubject = cert.Subject
		evidence.CertificateURISANs = cert.URISANs
		evidence.CertificateDNSNames = cert.DNSNames
	}
	return evidence
}

func (s *Service) preflightAgentRegistry(ctx context.Context, agentID, clientID string, scopes []string, now time.Time) ([]string, error) {
	if !s.cfg.AgentRegistryRequired {
		return scopes, nil
	}
	registration, err := s.loadAgentRegistration(ctx, agentID)
	if err != nil {
		if isOperationError(err) {
			return nil, err
		}
		return nil, oauthError("unauthorized_client", registryDescription(err))
	}
	if err := attestation.Preflight(registration, s.cfg.AgentAttestation, clientID, now); err != nil {
		return nil, oauthError("unauthorized_client", registryDescription(err))
	}
	filtered := attestation.FilterScopes(registration, scopes)
	if len(filtered) == 0 {
		return nil, oauthError("invalid_scope", "the agent registry does not allow any requested scope")
	}
	return filtered, nil
}

func (s *Service) checkAgentRegistry(ctx context.Context, agentID, clientID string, cert *ClientCertificate, binding TokenBinding, scopes []string, now time.Time) error {
	if !s.cfg.AgentRegistryRequired {
		return nil
	}
	registration, err := s.loadAgentRegistration(ctx, agentID)
	if err != nil {
		if isOperationError(err) {
			return err
		}
		return oauthError("invalid_grant", registryDescription(err))
	}
	if _, err := attestation.Check(registration, s.cfg.AgentAttestation, evidenceFor(cert, binding, clientID, scopes), now); err != nil {
		return oauthError("invalid_grant", registryDescription(err))
	}
	return nil
}
