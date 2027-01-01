// Package attestation evaluates agent registry lifecycle rules and workload
// attestation evidence for token issuance and MCP requests.
package attestation

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const (
	// EvidenceClientID requires the token client ID to match the registry.
	EvidenceClientID = "client_id"
	// EvidenceWorkloadIdentity requires a verified TLS client certificate whose
	// URI SAN, DNS name or subject matches the registered workload identity.
	EvidenceWorkloadIdentity = "workload_identity"
	// EvidenceDPoPKey requires the access token to be bound to the registered
	// DPoP public-key thumbprint.
	EvidenceDPoPKey = "dpop_key"
)

var (
	ErrNotRegistered      = errors.New("attestation: agent is not registered")
	ErrNotActive          = errors.New("attestation: agent is not active")
	ErrReviewExpired      = errors.New("attestation: agent review has expired")
	ErrEvidenceMissing    = errors.New("attestation: required evidence is not configured on the agent")
	ErrEvidenceMismatch   = errors.New("attestation: evidence does not match the registered agent")
	ErrScopeNotAllowed    = errors.New("attestation: token scope is not allowed by the agent registry")
	ErrInvalidRequirement = errors.New("attestation: invalid evidence requirement")
)

// Evidence is the attested input available for one token or request.
type Evidence struct {
	ClientID            string
	DPoPJKT             string
	CertificateSubject  string
	CertificateURISANs  []string
	CertificateDNSNames []string
	Scopes              []string
}

// Result describes a successful attestation check.
type Result struct {
	Registration store.AgentRegistration
	Verified     []string
}

// ParseRequirements parses GATEWAY_AGENT_ATTESTATION. "none" disables
// attestation evidence while registry lifecycle checks remain active.
func ParseRequirements(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: requirement list must not be empty", ErrInvalidRequirement)
	}
	if strings.EqualFold(raw, "none") {
		return []string{}, nil
	}
	var requirements []string
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, fmt.Errorf("%w: empty entry", ErrInvalidRequirement)
		}
		if strings.EqualFold(entry, "none") {
			return nil, fmt.Errorf("%w: none cannot be combined with other evidence", ErrInvalidRequirement)
		}
		switch entry {
		case EvidenceClientID, EvidenceWorkloadIdentity, EvidenceDPoPKey:
		default:
			return nil, fmt.Errorf("%w: unknown evidence %q", ErrInvalidRequirement, entry)
		}
		if !slices.Contains(requirements, entry) {
			requirements = append(requirements, entry)
		}
	}
	return requirements, nil
}

// CheckLifecycle verifies that the agent is active and its review is current.
func CheckLifecycle(registration store.AgentRegistration, now time.Time) error {
	if registration.Status != store.AgentActive {
		return fmt.Errorf("%w: status is %s", ErrNotActive, registration.Status)
	}
	if !registration.ReviewExpiresAt.IsZero() && !now.Before(registration.ReviewExpiresAt) {
		return ErrReviewExpired
	}
	return nil
}

// Preflight checks lifecycle and client binding during authorization before a
// DPoP proof or client certificate is available. Other evidence is checked at
// token issuance and on every protected request.
func Preflight(registration store.AgentRegistration, requirements []string, clientID string, now time.Time) error {
	if err := CheckLifecycle(registration, now); err != nil {
		return err
	}
	if slices.Contains(requirements, EvidenceClientID) {
		if registration.ClientID == "" {
			return fmt.Errorf("%w: client_id", ErrEvidenceMissing)
		}
		if registration.ClientID != clientID {
			return fmt.Errorf("%w: client_id", ErrEvidenceMismatch)
		}
	}
	return nil
}

// Check enforces lifecycle, all configured evidence requirements and scope
// ceilings for a token or request.
func Check(registration store.AgentRegistration, requirements []string, evidence Evidence, now time.Time) (Result, error) {
	if err := CheckLifecycle(registration, now); err != nil {
		return Result{}, err
	}
	verified := make([]string, 0, len(requirements))
	for _, requirement := range requirements {
		switch requirement {
		case EvidenceClientID:
			if registration.ClientID == "" {
				return Result{}, fmt.Errorf("%w: client_id", ErrEvidenceMissing)
			}
			if evidence.ClientID != registration.ClientID {
				return Result{}, fmt.Errorf("%w: client_id", ErrEvidenceMismatch)
			}
		case EvidenceWorkloadIdentity:
			if registration.WorkloadIdentity == "" {
				return Result{}, fmt.Errorf("%w: workload_identity", ErrEvidenceMissing)
			}
			if !workloadIdentityMatches(registration.WorkloadIdentity, evidence) {
				return Result{}, fmt.Errorf("%w: workload_identity", ErrEvidenceMismatch)
			}
		case EvidenceDPoPKey:
			if registration.PublicKeyThumbprint == "" {
				return Result{}, fmt.Errorf("%w: dpop_key", ErrEvidenceMissing)
			}
			if evidence.DPoPJKT == "" || evidence.DPoPJKT != registration.PublicKeyThumbprint {
				return Result{}, fmt.Errorf("%w: dpop_key", ErrEvidenceMismatch)
			}
		default:
			return Result{}, fmt.Errorf("%w: %q", ErrInvalidRequirement, requirement)
		}
		verified = append(verified, requirement)
	}
	if len(registration.AllowedScopes) > 0 {
		for _, scope := range evidence.Scopes {
			if !slices.Contains(registration.AllowedScopes, scope) {
				return Result{}, fmt.Errorf("%w: %s", ErrScopeNotAllowed, scope)
			}
		}
	}
	return Result{Registration: registration, Verified: verified}, nil
}

// FilterScopes applies the registry scope ceiling to a granted scope list.
func FilterScopes(registration store.AgentRegistration, scopes []string) []string {
	if len(registration.AllowedScopes) == 0 {
		return slices.Clone(scopes)
	}
	filtered := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if slices.Contains(registration.AllowedScopes, scope) {
			filtered = append(filtered, scope)
		}
	}
	return filtered
}

func workloadIdentityMatches(expected string, evidence Evidence) bool {
	if expected == "" {
		return false
	}
	if slices.Contains(evidence.CertificateURISANs, expected) || slices.Contains(evidence.CertificateDNSNames, expected) {
		return true
	}
	return evidence.CertificateSubject == expected
}
