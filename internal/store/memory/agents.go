package memory

import (
	"context"
	"slices"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// GetAgent returns a registered agent by ID.
func (s *Store) GetAgent(ctx context.Context, agentID string) (store.AgentRegistration, error) {
	if err := ctx.Err(); err != nil {
		return store.AgentRegistration{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	registration, ok := s.agents[agentID]
	if !ok {
		return store.AgentRegistration{}, store.ErrNotFound
	}
	return cloneAgent(registration), nil
}

// ListAgents returns all registered agents ordered by agent ID.
func (s *Store) ListAgents(ctx context.Context) ([]store.AgentRegistration, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	agents := make([]store.AgentRegistration, 0, len(s.agents))
	for _, registration := range s.agents {
		agents = append(agents, cloneAgent(registration))
	}
	slices.SortFunc(agents, func(a, b store.AgentRegistration) int {
		return cmpString(a.AgentID, b.AgentID)
	})
	return agents, nil
}

// PutAgent inserts or updates an agent registration.
func (s *Store) PutAgent(ctx context.Context, registration store.AgentRegistration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.ValidateAgentRegistration(registration); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if existing, ok := s.agents[registration.AgentID]; ok && !existing.CreatedAt.IsZero() {
		registration.CreatedAt = existing.CreatedAt
	}
	if registration.CreatedAt.IsZero() {
		registration.CreatedAt = now
	}
	if registration.UpdatedAt.IsZero() {
		registration.UpdatedAt = now
	}
	s.agents[registration.AgentID] = cloneAgent(registration)
	return nil
}

func cloneAgent(registration store.AgentRegistration) store.AgentRegistration {
	registration.AllowedConnectors = slices.Clone(registration.AllowedConnectors)
	registration.AllowedScopes = slices.Clone(registration.AllowedScopes)
	return registration
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
