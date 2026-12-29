package postgres

import (
	"context"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// SaveCompanySession starts a session, or continues the one that the same person has with
// the same client, agent and MCP server. A session that somebody ended does not continue.
func (s *Store) SaveCompanySession(ctx context.Context, session store.RefreshToken) (string, error) {
	var familyID string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO oauth_refresh_tokens AS known (
			token_hash, family_id, client_id, agent_id, subject, audience, scopes,
			created_at, expires_at, approved_by, approved_at, person_hash,
			dpop_jkt, cert_thumbprint
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (person_hash, client_id, agent_id, audience)
			WHERE person_hash IS NOT NULL AND revoked_at IS NULL
		DO UPDATE SET
			scopes = EXCLUDED.scopes,
			created_at = EXCLUDED.created_at,
			expires_at = GREATEST(known.expires_at, EXCLUDED.expires_at),
			approved_by = EXCLUDED.approved_by
		RETURNING family_id`,
		session.TokenHash, session.FamilyID, session.ClientID, session.AgentID, session.Subject,
		session.Audience, session.Scopes, session.CreatedAt.UTC(), session.ExpiresAt.UTC(),
		nullableString(session.ApprovedBy), zeroTimeAsNull(session.ApprovedAt), session.PersonHash,
		nullableString(session.DPoPJKT), nullableString(session.CertThumbprint),
	).Scan(&familyID)
	return familyID, mapStoreError(err)
}

// UseOnce reports whether this is the first use of a signed statement, at any gateway
// with this database.
func (s *Store) UseOnce(ctx context.Context, statementHash []byte, expiresAt, now time.Time) (bool, error) {
	// Each use removes a few that expired, so the table stays small without a job.
	if _, err := s.pool.Exec(ctx, `
		DELETE FROM oauth_used_statements WHERE statement_hash IN (
			SELECT statement_hash FROM oauth_used_statements
			WHERE expires_at < $1 ORDER BY expires_at LIMIT 10 FOR UPDATE SKIP LOCKED
		)`, now.UTC()); err != nil {
		return false, mapStoreError(err)
	}
	inserted, err := s.pool.Exec(ctx, `
		INSERT INTO oauth_used_statements (statement_hash, expires_at) VALUES ($1, $2)
		ON CONFLICT DO NOTHING`, statementHash, expiresAt.UTC())
	if err != nil {
		return false, mapStoreError(err)
	}
	return inserted.RowsAffected() == 1, nil
}
