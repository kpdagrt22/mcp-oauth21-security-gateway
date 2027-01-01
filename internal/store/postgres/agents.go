package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const agentColumns = `
	agent_id, owner, team, environment, allowed_connectors, allowed_scopes,
	version, image_digest, workload_identity, public_key_thumbprint, client_id,
	status, review_expires_at, created_at, updated_at, registered_by, approved_by, reason`

// GetAgent returns a registered agent by ID.
func (s *Store) GetAgent(ctx context.Context, agentID string) (store.AgentRegistration, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+agentColumns+` FROM agent_registry WHERE agent_id = $1`, agentID)
	registration, err := scanAgent(row)
	if err != nil {
		return store.AgentRegistration{}, mapStoreError(err)
	}
	return registration, nil
}

// ListAgents returns all registered agents ordered by agent ID.
func (s *Store) ListAgents(ctx context.Context) ([]store.AgentRegistration, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+agentColumns+` FROM agent_registry ORDER BY agent_id`)
	if err != nil {
		return nil, mapStoreError(err)
	}
	defer rows.Close()
	var agents []store.AgentRegistration
	for rows.Next() {
		registration, err := scanAgent(rows)
		if err != nil {
			return nil, mapStoreError(err)
		}
		agents = append(agents, registration)
	}
	return agents, mapStoreError(rows.Err())
}

// PutAgent inserts or updates an agent registration.
func (s *Store) PutAgent(ctx context.Context, registration store.AgentRegistration) error {
	if err := store.ValidateAgentRegistration(registration); err != nil {
		return err
	}
	now := time.Now().UTC()
	if registration.CreatedAt.IsZero() {
		registration.CreatedAt = now
	}
	if registration.UpdatedAt.IsZero() {
		registration.UpdatedAt = now
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO agent_registry (`+agentColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		ON CONFLICT (agent_id) DO UPDATE SET
			owner = EXCLUDED.owner,
			team = EXCLUDED.team,
			environment = EXCLUDED.environment,
			allowed_connectors = EXCLUDED.allowed_connectors,
			allowed_scopes = EXCLUDED.allowed_scopes,
			version = EXCLUDED.version,
			image_digest = EXCLUDED.image_digest,
			workload_identity = EXCLUDED.workload_identity,
			public_key_thumbprint = EXCLUDED.public_key_thumbprint,
			client_id = EXCLUDED.client_id,
			status = EXCLUDED.status,
			review_expires_at = EXCLUDED.review_expires_at,
			updated_at = EXCLUDED.updated_at,
			registered_by = EXCLUDED.registered_by,
			approved_by = EXCLUDED.approved_by,
			reason = EXCLUDED.reason`,
		registration.AgentID, registration.Owner, registration.Team, registration.Environment,
		stringArray(registration.AllowedConnectors), stringArray(registration.AllowedScopes),
		registration.Version, registration.ImageDigest, registration.WorkloadIdentity,
		registration.PublicKeyThumbprint, registration.ClientID, string(registration.Status),
		zeroTimeAsNull(registration.ReviewExpiresAt), registration.CreatedAt, registration.UpdatedAt,
		registration.RegisteredBy, registration.ApprovedBy, registration.Reason,
	)
	return mapStoreError(err)
}

func scanAgent(row rowScanner) (store.AgentRegistration, error) {
	var registration store.AgentRegistration
	var status string
	var reviewExpires pgtype.Timestamptz
	err := row.Scan(
		&registration.AgentID, &registration.Owner, &registration.Team, &registration.Environment,
		&registration.AllowedConnectors, &registration.AllowedScopes,
		&registration.Version, &registration.ImageDigest, &registration.WorkloadIdentity,
		&registration.PublicKeyThumbprint, &registration.ClientID, &status, &reviewExpires,
		&registration.CreatedAt, &registration.UpdatedAt,
		&registration.RegisteredBy, &registration.ApprovedBy, &registration.Reason,
	)
	if err != nil {
		return store.AgentRegistration{}, err
	}
	registration.Status = store.AgentStatus(status)
	if reviewExpires.Valid {
		registration.ReviewExpiresAt = reviewExpires.Time.UTC()
	}
	registration.CreatedAt = registration.CreatedAt.UTC()
	registration.UpdatedAt = registration.UpdatedAt.UTC()
	return registration, nil
}

func stringArray(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
