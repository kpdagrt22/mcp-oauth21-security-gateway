package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// AgentStatus is the lifecycle state of a registered agent.
type AgentStatus string

const (
	AgentActive    AgentStatus = "active"
	AgentSuspended AgentStatus = "suspended"
	AgentRetired   AgentStatus = "retired"
)

// AgentRegistration is the registry entry for an MCP agent. Policy files still
// define what an agent may do; the registry records who owns the workload,
// which version/image is approved and which attestation evidence must match.
type AgentRegistration struct {
	AgentID             string      `json:"agent_id"`
	Owner               string      `json:"owner"`
	Team                string      `json:"team,omitempty"`
	Environment         string      `json:"environment,omitempty"`
	AllowedConnectors   []string    `json:"allowed_connectors,omitempty"`
	AllowedScopes       []string    `json:"allowed_scopes,omitempty"`
	Version             string      `json:"version,omitempty"`
	ImageDigest         string      `json:"image_digest,omitempty"`
	WorkloadIdentity    string      `json:"workload_identity,omitempty"`
	PublicKeyThumbprint string      `json:"public_key_thumbprint,omitempty"`
	ClientID            string      `json:"client_id,omitempty"`
	Status              AgentStatus `json:"status"`
	ReviewExpiresAt     time.Time   `json:"review_expires_at,omitempty"`
	CreatedAt           time.Time   `json:"created_at"`
	UpdatedAt           time.Time   `json:"updated_at"`
	RegisteredBy        string      `json:"registered_by,omitempty"`
	ApprovedBy          string      `json:"approved_by,omitempty"`
	Reason              string      `json:"reason,omitempty"`
}

// AgentRegistryStore persists registered agents and their attestation metadata.
type AgentRegistryStore interface {
	GetAgent(ctx context.Context, agentID string) (AgentRegistration, error)
	ListAgents(ctx context.Context) ([]AgentRegistration, error)
	// PutAgent inserts or replaces a registration. CreatedAt is kept from the
	// existing row on update; UpdatedAt is set by the store if empty.
	PutAgent(ctx context.Context, registration AgentRegistration) error
}

var (
	agentIDPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,62}$`)
	imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidateAgentRegistration checks the registry fields before persistence.
func ValidateAgentRegistration(registration AgentRegistration) error {
	var errs []error
	if !agentIDPattern.MatchString(registration.AgentID) {
		errs = append(errs, errors.New("agent_id must be 3 to 63 lower-case letters, digits, dots, underscores or hyphens"))
	}
	if strings.TrimSpace(registration.Owner) == "" {
		errs = append(errs, errors.New("owner is required"))
	}
	switch registration.Status {
	case AgentActive, AgentSuspended, AgentRetired:
	default:
		errs = append(errs, errors.New("status must be active, suspended or retired"))
	}
	if registration.ImageDigest != "" && !imageDigestPattern.MatchString(registration.ImageDigest) {
		errs = append(errs, errors.New("image_digest must be sha256: followed by 64 lower-case hex characters"))
	}
	if registration.PublicKeyThumbprint != "" && !validWireThumbprint(registration.PublicKeyThumbprint) {
		errs = append(errs, errors.New("public_key_thumbprint must be a base64url SHA-256 JWK thumbprint (43 characters)"))
	}
	if err := validateAgentList("allowed_connectors", registration.AllowedConnectors); err != nil {
		errs = append(errs, err)
	}
	if err := validateAgentList("allowed_scopes", registration.AllowedScopes); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func validateAgentList(name string, values []string) error {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != value || value == "" || strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("%s entries must be non-empty and contain no whitespace", name)
		}
		if seen[value] {
			return fmt.Errorf("%s contains %q twice", name, value)
		}
		seen[value] = true
	}
	return nil
}

func validWireThumbprint(value string) bool {
	if len(value) != 43 || strings.ContainsAny(value, "=+/") {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}
