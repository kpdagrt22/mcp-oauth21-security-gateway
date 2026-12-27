package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ListSessions returns the active sessions that match, oldest first.
func (s *Store) ListSessions(ctx context.Context, filter store.SessionFilter, now time.Time) ([]store.Session, error) {
	where, args := sessionCondition(filter, now.UTC())
	return querySessions(ctx, s.pool, `WHERE `+where, `bool_or(revoked_at IS NULL AND expires_at > $1)`, args)
}

// EndSessions ends the matching sessions and returns them. It also cancels the
// approvals of these agents and clients that nobody has used yet: they come back
// as sessions without an ID.
func (s *Store) EndSessions(ctx context.Context, filter store.SessionFilter, now time.Time) (ended, canceled []store.Session, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("begin end sessions transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// First the approvals, then the tokens: a client that uses its approval at
	// the same time gets a token, which the second step finds.
	if filter.ID == "" {
		if canceled, err = cancelApprovals(ctx, tx, filter, now); err != nil {
			return nil, nil, err
		}
	}
	revoked, err := revokeTokens(ctx, tx, filter, now)
	if err != nil {
		return nil, nil, err
	}
	ended, err = querySessions(ctx, tx, `WHERE family_id = ANY($2)`, `bool_or(expires_at > $1)`, []any{now.UTC(), revoked})
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, fmt.Errorf("commit end of sessions: %w", err)
	}
	return ended, canceled, nil
}

// revokeTokens revokes the matching refresh tokens and returns their sessions.
// A client that refreshes at the same time gets a new token, which the UPDATE
// that waited for it does not see. So this repeats until nothing is left.
func revokeTokens(ctx context.Context, db querier, filter store.SessionFilter, now time.Time) ([]string, error) {
	where, args := sessionCondition(filter, now.UTC())
	var sessions []string
	for {
		// The clock of the pod that issued a token can be ahead of this one.
		rows, err := db.Query(ctx, `
			UPDATE oauth_refresh_tokens SET revoked_at = GREATEST($1, created_at)
			WHERE revoked_at IS NULL AND `+where+` RETURNING family_id`, args...)
		if err != nil {
			return nil, mapStoreError(err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, mapStoreError(err)
		}
		if len(found) == 0 {
			return sessions, nil
		}
		sessions = append(sessions, found...)
	}
}

func cancelApprovals(ctx context.Context, db querier, filter store.SessionFilter, now time.Time) ([]store.Session, error) {
	where, args := sessionCondition(filter, now.UTC())
	rows, err := db.Query(ctx, `
		DELETE FROM oauth_auth_codes
		WHERE consumed_at IS NULL AND expires_at > $1 AND `+where+`
		RETURNING agent_id, client_id, audience, COALESCE(approved_by, ''), created_at`, args...)
	if err != nil {
		return nil, mapStoreError(err)
	}
	canceled, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.Session, error) {
		var approval store.Session
		err := row.Scan(&approval.AgentID, &approval.ClientID, &approval.Audience, &approval.ApprovedBy, &approval.Since)
		return approval, err
	})
	return canceled, mapStoreError(err)
}

func querySessions(ctx context.Context, db querier, where, having string, args []any) ([]store.Session, error) {
	rows, err := db.Query(ctx, `
		SELECT family_id, agent_id, client_id, audience, COALESCE(max(approved_by), ''),
		       COALESCE(min(approved_at), min(created_at)) AS since, max(created_at), max(expires_at),
		       bool_or(person_hash IS NOT NULL)
		FROM oauth_refresh_tokens `+where+`
		GROUP BY family_id, agent_id, client_id, audience
		HAVING `+having+`
		ORDER BY since, family_id`, args...)
	if err != nil {
		return nil, mapStoreError(err)
	}
	sessions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.Session, error) {
		var session store.Session
		err := row.Scan(&session.ID, &session.AgentID, &session.ClientID, &session.Audience, &session.ApprovedBy,
			&session.Since, &session.LastRefresh, &session.ExpiresAt, &session.CompanyAccess)
		return session, err
	})
	return sessions, mapStoreError(err)
}

// sessionCondition returns an SQL condition for the filter and its arguments.
// The first argument is always the time.
func sessionCondition(filter store.SessionFilter, now time.Time) (string, []any) {
	conditions, args := []string{"TRUE"}, []any{now}
	for _, part := range []struct{ column, value string }{
		{"family_id", filter.ID}, {"agent_id", filter.AgentID}, {"client_id", filter.ClientID},
	} {
		if part.value != "" {
			args = append(args, part.value)
			conditions = append(conditions, fmt.Sprintf("%s = $%d", part.column, len(args)))
		}
	}
	return strings.Join(conditions, " AND "), args
}
