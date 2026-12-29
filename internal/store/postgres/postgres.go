// Package postgres implements the gateway persistence contracts with
// PostgreSQL 16 via pgx/v5.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const migrationLockKey int64 = 0x4d43504741544531

// minConnections is how many connections a gateway may at least open, unless the database
// URL has pool_max_conns.
const minConnections = 10

// Store is a PostgreSQL-backed implementation of store.Store.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to PostgreSQL and verifies connectivity.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	if databaseURL == "" {
		return nil, errors.New("postgres: database URL is required")
	}
	cfg, err := poolConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool}, nil
}

func poolConfig(databaseURL string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	// The default is the number of CPUs, and at least 4. Audit records can use 4 of them at
	// the same time, and then each call would wait before the gateway checks its token.
	if !strings.Contains(databaseURL, "pool_max_conns") {
		cfg.MaxConns = max(cfg.MaxConns, minConnections)
	}
	return cfg, nil
}

// Close closes the database pool.
func (s *Store) Close() {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
}

// MigrateUp applies all pending embedded migrations using this store's pool.
func (s *Store) MigrateUp(ctx context.Context) error {
	return MigrateUp(ctx, s.pool)
}

// MigrateDown reverses all applied embedded migrations using this store's pool.
func (s *Store) MigrateDown(ctx context.Context) error {
	return MigrateDown(ctx, s.pool)
}

// Ping verifies database connectivity.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// CreateClient inserts a registered OAuth client.
func (s *Store) CreateClient(ctx context.Context, client store.Client) error {
	if client.CreatedAt.IsZero() {
		client.CreatedAt = time.Now().UTC()
	}
	// Do not mention require_dpop here: older gateway versions share this schema
	// in rolling upgrades and a new dev/load-test binary may register a client
	// before the new gateway has applied migration 0008. The default is false.
	_, err := s.pool.Exec(ctx, `
		INSERT INTO oauth_clients (
			client_id, client_name, agent_id, redirect_uris,
			allowed_audiences, allowed_scopes, enabled, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		client.ID, client.Name, client.AgentID, client.RedirectURIs,
		client.AllowedAudiences, client.AllowedScopes, client.Enabled, client.CreatedAt,
	)
	if err != nil {
		return mapStoreError(err)
	}
	if client.RequireDPoP {
		_, err = s.pool.Exec(ctx, `UPDATE oauth_clients SET require_dpop = TRUE WHERE client_id = $1`, client.ID)
	}
	return mapStoreError(err)
}

// GetClient fetches a client by ID.
func (s *Store) GetClient(ctx context.Context, clientID string) (store.Client, error) {
	var client store.Client
	err := s.pool.QueryRow(ctx, `
		SELECT client_id, client_name, agent_id, redirect_uris,
		       allowed_audiences, allowed_scopes, enabled, require_dpop, created_at
		FROM oauth_clients
		WHERE client_id = $1`, clientID,
	).Scan(
		&client.ID, &client.Name, &client.AgentID, &client.RedirectURIs,
		&client.AllowedAudiences, &client.AllowedScopes, &client.Enabled, &client.RequireDPoP, &client.CreatedAt,
	)
	if err != nil {
		return store.Client{}, mapStoreError(err)
	}
	return client, nil
}

// CreateAuthCode inserts a hashed single-use authorization code.
func (s *Store) CreateAuthCode(ctx context.Context, code store.AuthCode) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO oauth_auth_codes (
			code_hash, client_id, agent_id, redirect_uri, audience, scopes,
			code_challenge, code_challenge_method, family_id,
			created_at, expires_at, consumed_at, approved_by, dpop_jkt
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		code.CodeHash, code.ClientID, code.AgentID, code.RedirectURI, code.Audience, code.Scopes,
		code.CodeChallenge, code.CodeChallengeMethod, nullableString(code.FamilyID),
		code.CreatedAt, code.ExpiresAt, nullableTime(code.ConsumedAt), nullableString(code.ApprovedBy),
		nullableString(code.DPoPJKT),
	)
	return mapStoreError(err)
}

const authCodeColumns = `
	code_hash, client_id, agent_id, redirect_uri, audience, scopes,
	code_challenge, code_challenge_method, COALESCE(family_id, ''),
	created_at, expires_at, consumed_at, COALESCE(approved_by, ''), COALESCE(dpop_jkt, '')`

func scanAuthCode(row pgx.Row) (store.AuthCode, error) {
	var code store.AuthCode
	var consumedAt pgtype.Timestamptz
	err := row.Scan(
		&code.CodeHash, &code.ClientID, &code.AgentID, &code.RedirectURI,
		&code.Audience, &code.Scopes, &code.CodeChallenge, &code.CodeChallengeMethod,
		&code.FamilyID, &code.CreatedAt, &code.ExpiresAt, &consumedAt, &code.ApprovedBy, &code.DPoPJKT,
	)
	if err != nil {
		return store.AuthCode{}, err
	}
	if consumedAt.Valid {
		consumed := consumedAt.Time.UTC()
		code.ConsumedAt = &consumed
	}
	return code, nil
}

// GetAuthCode fetches an authorization code record by its SHA-256 hash.
func (s *Store) GetAuthCode(ctx context.Context, codeHash []byte) (store.AuthCode, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+authCodeColumns+` FROM oauth_auth_codes WHERE code_hash = $1`, codeHash)
	code, err := scanAuthCode(row)
	if err != nil {
		return store.AuthCode{}, mapStoreError(err)
	}
	return code, nil
}

// ConsumeAuthCode atomically consumes an authorization code and stores the first
// refresh token of its session. Replaying a consumed code returns the stored
// record together with store.ErrAuthCodeReplayed.
func (s *Store) ConsumeAuthCode(ctx context.Context, codeHash []byte, first store.RefreshToken, now time.Time) (store.AuthCode, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.AuthCode{}, fmt.Errorf("begin consume auth code transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	row := tx.QueryRow(ctx, `SELECT `+authCodeColumns+` FROM oauth_auth_codes WHERE code_hash = $1 FOR UPDATE`, codeHash)
	code, err := scanAuthCode(row)
	if err != nil {
		return store.AuthCode{}, mapStoreError(err)
	}
	if code.ConsumedAt != nil {
		return code, store.ErrAuthCodeReplayed
	}
	if !code.ExpiresAt.After(now) {
		return code, store.ErrAuthCodeExpired
	}
	if _, err := tx.Exec(ctx, `
		UPDATE oauth_auth_codes
		SET consumed_at = $2, family_id = $3
		WHERE code_hash = $1`, codeHash, now.UTC(), first.FamilyID,
	); err != nil {
		return store.AuthCode{}, mapStoreError(err)
	}
	if err := insertRefreshToken(ctx, tx, first); err != nil {
		return store.AuthCode{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return store.AuthCode{}, fmt.Errorf("commit auth code consumption: %w", err)
	}
	consumed := now.UTC()
	code.ConsumedAt = &consumed
	code.FamilyID = first.FamilyID
	return code, nil
}

// CreateRefreshToken inserts a hashed refresh-token record.
func (s *Store) CreateRefreshToken(ctx context.Context, token store.RefreshToken) error {
	return insertRefreshToken(ctx, s.pool, token)
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func insertRefreshToken(ctx context.Context, db execer, token store.RefreshToken) error {
	_, err := db.Exec(ctx, `
		INSERT INTO oauth_refresh_tokens (
			token_hash, family_id, client_id, agent_id, subject, audience, scopes,
			created_at, expires_at, revoked_at, replaced_by_hash, approved_by, approved_at,
			dpop_jkt, cert_thumbprint
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		token.TokenHash, token.FamilyID, token.ClientID, token.AgentID, token.Subject,
		token.Audience, token.Scopes, token.CreatedAt, token.ExpiresAt,
		nullableTime(token.RevokedAt), nullableBytes(token.ReplacedByHash),
		nullableString(token.ApprovedBy), zeroTimeAsNull(token.ApprovedAt),
		nullableString(token.DPoPJKT), nullableString(token.CertThumbprint),
	)
	return mapStoreError(err)
}

const refreshColumns = `
	token_hash, family_id, client_id, agent_id, subject, audience, scopes,
	created_at, expires_at, revoked_at, COALESCE(replaced_by_hash, ''::bytea),
	COALESCE(approved_by, ''), approved_at, COALESCE(dpop_jkt, ''), COALESCE(cert_thumbprint, '')`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRefreshToken(row rowScanner) (store.RefreshToken, error) {
	var token store.RefreshToken
	var revokedAt, approvedAt pgtype.Timestamptz
	err := row.Scan(
		&token.TokenHash, &token.FamilyID, &token.ClientID, &token.AgentID,
		&token.Subject, &token.Audience, &token.Scopes, &token.CreatedAt, &token.ExpiresAt,
		&revokedAt, &token.ReplacedByHash, &token.ApprovedBy, &approvedAt,
		&token.DPoPJKT, &token.CertThumbprint,
	)
	if err != nil {
		return store.RefreshToken{}, err
	}
	token.ApprovedAt = approvedAt.Time
	if revokedAt.Valid {
		revoked := revokedAt.Time.UTC()
		token.RevokedAt = &revoked
	}
	if len(token.ReplacedByHash) == 0 {
		token.ReplacedByHash = nil
	}
	return token, nil
}

// GetRefreshToken fetches a refresh-token record by its SHA-256 hash.
func (s *Store) GetRefreshToken(ctx context.Context, tokenHash []byte) (store.RefreshToken, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+refreshColumns+` FROM oauth_refresh_tokens WHERE token_hash = $1`, tokenHash)
	token, err := scanRefreshToken(row)
	if err != nil {
		return store.RefreshToken{}, mapStoreError(err)
	}
	return token, nil
}

// RotateRefreshToken atomically rotates a refresh token within its family.
// Reuse of a rotated or revoked token returns the old record with
// store.ErrRefreshTokenReuse so the caller can revoke the whole family.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash, newHash []byte, scopes []string, dpopJKT, certThumbprint string, expiresAt, now time.Time) (store.RefreshToken, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.RefreshToken{}, fmt.Errorf("begin refresh rotation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	row := tx.QueryRow(ctx, `SELECT `+refreshColumns+` FROM oauth_refresh_tokens WHERE token_hash = $1 FOR UPDATE`, oldHash)
	old, err := scanRefreshToken(row)
	if err != nil {
		return store.RefreshToken{}, mapStoreError(err)
	}
	if old.RevokedAt != nil || len(old.ReplacedByHash) > 0 {
		return old, store.ErrRefreshTokenReuse
	}
	if !old.ExpiresAt.After(now) {
		return old, store.ErrRefreshTokenExpired
	}

	replacement := store.RefreshToken{
		TokenHash:      newHash,
		FamilyID:       old.FamilyID,
		ClientID:       old.ClientID,
		AgentID:        old.AgentID,
		Subject:        old.Subject,
		Audience:       old.Audience,
		Scopes:         scopes,
		CreatedAt:      now.UTC(),
		ExpiresAt:      expiresAt.UTC(),
		ApprovedBy:     old.ApprovedBy,
		ApprovedAt:     old.ApprovedAt,
		DPoPJKT:        dpopJKT,
		CertThumbprint: certThumbprint,
	}
	if err := insertRefreshToken(ctx, tx, replacement); err != nil {
		return store.RefreshToken{}, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE oauth_refresh_tokens
		SET replaced_by_hash = $2
		WHERE token_hash = $1`, oldHash, newHash,
	); err != nil {
		return store.RefreshToken{}, mapStoreError(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return store.RefreshToken{}, fmt.Errorf("commit refresh rotation: %w", err)
	}
	return replacement, nil
}

// RevokeTokenFamily marks every token in familyID as revoked.
func (s *Store) RevokeTokenFamily(ctx context.Context, familyID string, now time.Time) error {
	if familyID == "" {
		return nil
	}
	_, err := revokeTokens(ctx, s.pool, store.SessionFilter{ID: familyID}, now)
	return err
}

// IsTokenFamilyActive reports whether familyID has at least one unrevoked,
// unexpired refresh-token record.
func (s *Store) IsTokenFamilyActive(ctx context.Context, familyID string, now time.Time) (bool, error) {
	if familyID == "" {
		return false, nil
	}
	var active bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM oauth_refresh_tokens
			WHERE family_id = $1
			  AND revoked_at IS NULL
			  AND expires_at > $2
		)`, familyID, now.UTC(),
	).Scan(&active)
	if err != nil {
		return false, mapStoreError(err)
	}
	return active, nil
}

// AppendAuditEvents inserts encrypted audit records in one transaction, so the disk of the
// database is busy only once. The database triggers prevent any subsequent UPDATE or DELETE.
func (s *Store) AppendAuditEvents(ctx context.Context, events ...store.AuditEvent) error {
	// PostgreSQL runs a batch without BEGIN as one transaction.
	batch := &pgx.Batch{}
	for _, event := range events {
		var position *int64
		if event.Chain != "" {
			position = &event.Position
		}
		batch.Queue(`
			INSERT INTO audit_events (`+auditColumns+`)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			event.EventID, event.AgentID, event.EventType, event.OccurredAt,
			event.KeyID, event.WrappedDEK, event.Nonce, event.Ciphertext,
			nullableString(event.Chain), position,
		)
	}
	return mapStoreError(s.pool.SendBatch(ctx, batch).Close())
}

const auditColumns = `event_id, agent_id, event_type, occurred_at, key_id,
	wrapped_dek, nonce, ciphertext, chain_id, chain_position`

func scanAuditEvent(row pgx.Row) (store.AuditEvent, error) {
	var event store.AuditEvent
	var chain *string
	var position *int64
	if err := row.Scan(
		&event.EventID, &event.AgentID, &event.EventType, &event.OccurredAt,
		&event.KeyID, &event.WrappedDEK, &event.Nonce, &event.Ciphertext, &chain, &position,
	); err != nil {
		return store.AuditEvent{}, mapStoreError(err)
	}
	if chain != nil && position != nil {
		event.Chain, event.Position = *chain, *position
	}
	return event, nil
}

func (s *Store) visitAuditEvents(ctx context.Context, visit func(store.AuditEvent) error, query string, args ...any) error {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return mapStoreError(err)
	}
	defer rows.Close()
	for rows.Next() {
		event, err := scanAuditEvent(rows)
		if err != nil {
			return err
		}
		if err := visit(event); err != nil {
			return err
		}
	}
	return mapStoreError(rows.Err())
}

// GetAuditEvent fetches an encrypted audit record by event ID.
func (s *Store) GetAuditEvent(ctx context.Context, eventID string) (store.AuditEvent, error) {
	return scanAuditEvent(s.pool.QueryRow(ctx, `SELECT `+auditColumns+` FROM audit_events WHERE event_id = $1`, eventID))
}

// ListAuditEvents calls visit for each matching audit record, oldest first.
func (s *Store) ListAuditEvents(ctx context.Context, filter store.AuditFilter, visit func(store.AuditEvent) error) error {
	return s.visitAuditEvents(ctx, visit, `
		SELECT `+auditColumns+`
		FROM audit_events
		WHERE ($1::timestamptz IS NULL OR occurred_at >= $1)
		  AND ($2::timestamptz IS NULL OR occurred_at < $2)
		  AND ($3::text IS NULL OR agent_id = $3)
		  AND ($4::text IS NULL OR event_type = $4)
		ORDER BY occurred_at, event_id`,
		zeroTimeAsNull(filter.Since), zeroTimeAsNull(filter.Until),
		nullableString(filter.AgentID), nullableString(filter.EventType),
	)
}

// ListAuditChains calls visit for every audit record, chain by chain.
func (s *Store) ListAuditChains(ctx context.Context, visit func(store.AuditEvent) error) error {
	if err := s.visitAuditEvents(ctx, visit, `
		SELECT `+auditColumns+` FROM audit_events WHERE chain_id IS NULL`); err != nil {
		return err
	}
	return s.visitAuditEvents(ctx, visit, `
		SELECT `+auditColumns+` FROM audit_events WHERE chain_id IS NOT NULL
		ORDER BY chain_id, chain_position`)
}

// AuditChainEnds returns the last position in each recently used chain. It jumps
// from chain to chain in the index instead of reading every record.
func (s *Store) AuditChainEnds(ctx context.Context, since time.Time) (map[string]int64, error) {
	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE chains AS (
			(SELECT chain_id FROM audit_events WHERE chain_id IS NOT NULL ORDER BY chain_id LIMIT 1)
			UNION ALL
			SELECT (SELECT chain_id FROM audit_events WHERE chain_id > chains.chain_id ORDER BY chain_id LIMIT 1)
			FROM chains WHERE chains.chain_id IS NOT NULL
		)
		SELECT chain_end.chain_id, chain_end.chain_position
		FROM chains CROSS JOIN LATERAL (
			SELECT chain_id, chain_position, occurred_at FROM audit_events
			WHERE chain_id = chains.chain_id ORDER BY chain_position DESC LIMIT 1
		) AS chain_end
		WHERE chain_end.occurred_at >= $1`, since)
	if err != nil {
		return nil, mapStoreError(err)
	}
	defer rows.Close()
	ends := map[string]int64{}
	for rows.Next() {
		var chain string
		var position int64
		if err := rows.Scan(&chain, &position); err != nil {
			return nil, mapStoreError(err)
		}
		ends[chain] = position
	}
	return ends, mapStoreError(rows.Err())
}

// AuditStart returns the time of the oldest audit record.
func (s *Store) AuditStart(ctx context.Context) (time.Time, error) {
	var start *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT min(occurred_at) FROM audit_events`).Scan(&start); err != nil || start == nil {
		return time.Time{}, mapStoreError(err)
	}
	return *start, nil
}

// ListOldAuditEvents calls visit for each audit record from before the given time.
func (s *Store) ListOldAuditEvents(ctx context.Context, before time.Time, visit func(store.AuditEvent) error) error {
	return s.visitAuditEvents(ctx, visit, `
		WITH kept AS (
			SELECT chain_id AS kept_chain, min(chain_position) AS first_kept
			FROM audit_events WHERE occurred_at >= $1 AND chain_id IS NOT NULL GROUP BY chain_id
		)
		SELECT `+auditColumns+`
		FROM audit_events LEFT JOIN kept ON kept_chain = chain_id
		WHERE occurred_at < $1 AND (first_kept IS NULL OR chain_position < first_kept)
		ORDER BY occurred_at, event_id`, before)
}

// RemoveAuditEvents deletes the audit records whose content is the same as in the
// copies. It switches the trigger off that prevents this, which only the owner of
// the table can do. Nobody else sees that: until the transaction ends, they can
// read the table, but not write to it.
func (s *Store) RemoveAuditEvents(ctx context.Context, copies []store.AuditCopy) (int, error) {
	eventIDs, digests := make([]string, len(copies)), make([][]byte, len(copies))
	for i, archived := range copies {
		eventIDs[i], digests[i] = archived.EventID, archived.Digest
	}
	var removed int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Gateways wait up to 5 seconds until they give up on a record.
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'; SET LOCAL statement_timeout = '3s'`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			DELETE FROM audit_events USING unnest($1::text[], $2::bytea[]) AS archived (id, digest)
			WHERE event_id = id AND sha256(wrapped_dek || nonce || ciphertext) = digest`, eventIDs, digests)
		if err != nil {
			return err
		}
		removed = tag.RowsAffected()
		_, err = tx.Exec(ctx, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update_delete`)
		return err
	})
	if err != nil {
		return 0, mapStoreError(err)
	}
	return int(removed), nil
}

// MigrateUp applies all pending embedded migrations.
func MigrateUp(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("postgres: pool is required")
	}
	return withMigrationLock(ctx, pool, func(conn *pgxpool.Conn) error {
		if _, err := conn.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS schema_migrations (
				version INTEGER PRIMARY KEY,
				applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
			)`); err != nil {
			return fmt.Errorf("ensure schema_migrations table: %w", err)
		}
		for _, version := range sortedMigrationVersions() {
			var applied bool
			if err := conn.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version,
			).Scan(&applied); err != nil {
				return fmt.Errorf("check migration %d: %w", version, err)
			}
			if applied {
				continue
			}
			sqlText, err := loadMigrationSQL("up", version)
			if err != nil {
				return err
			}
			if err := applyMigrationStep(ctx, conn, sqlText, version, "up"); err != nil {
				return fmt.Errorf("apply up migration %d: %w", version, err)
			}
		}
		return nil
	})
}

// MigrateDown reverses all applied embedded migrations in descending order.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("postgres: pool is required")
	}
	return withMigrationLock(ctx, pool, func(conn *pgxpool.Conn) error {
		if _, err := conn.Exec(ctx, `
			CREATE TABLE IF NOT EXISTS schema_migrations (
				version INTEGER PRIMARY KEY,
				applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
			)`); err != nil {
			return fmt.Errorf("ensure schema_migrations table: %w", err)
		}
		rows, err := conn.Query(ctx, `SELECT version FROM schema_migrations ORDER BY version DESC`)
		if err != nil {
			return fmt.Errorf("list applied migrations: %w", err)
		}
		defer rows.Close()

		var applied []int
		for rows.Next() {
			var version int
			if err := rows.Scan(&version); err != nil {
				return fmt.Errorf("scan migration version: %w", err)
			}
			applied = append(applied, version)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate migration versions: %w", err)
		}
		for _, version := range applied {
			sqlText, err := loadMigrationSQL("down", version)
			if err != nil {
				return err
			}
			if err := applyMigrationStep(ctx, conn, sqlText, version, "down"); err != nil {
				return fmt.Errorf("apply down migration %d: %w", version, err)
			}
		}
		return nil
	})
}

func withMigrationLock(ctx context.Context, pool *pgxpool.Pool, fn func(*pgxpool.Conn) error) (err error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, unlockErr := conn.Exec(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("release migration advisory lock: %w", unlockErr)
		}
	}()

	return fn(conn)
}

func applyMigrationStep(ctx context.Context, conn *pgxpool.Conn, sqlText string, version int, direction string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin migration transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := execSimpleQuery(ctx, tx.Conn(), sqlText); err != nil {
		return fmt.Errorf("execute migration SQL: %w", err)
	}
	if direction == "up" {
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version); err != nil {
			return fmt.Errorf("record migration version: %w", err)
		}
	} else {
		if _, err := tx.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, version); err != nil {
			return fmt.Errorf("remove migration version: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit migration: %w", err)
	}
	return nil
}

func execSimpleQuery(ctx context.Context, conn *pgx.Conn, sqlText string) error {
	results, err := conn.PgConn().Exec(ctx, sqlText).ReadAll()
	if err != nil {
		return err
	}
	for _, result := range results {
		if result.Err != nil {
			return result.Err
		}
	}
	return nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func zeroTimeAsNull(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value
}

func nullableTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC()
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return store.ErrAlreadyExists
	}
	return err
}
