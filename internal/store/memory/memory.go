// Package memory provides a concurrency-safe in-memory implementation of the
// gateway store for tests and local development.
package memory

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// Store is an in-memory implementation of store.Store.
type Store struct {
	mu          sync.RWMutex
	clients     map[string]store.Client
	authCodes   map[string]store.AuthCode
	refresh     map[string]store.RefreshToken
	used        map[string]time.Time // signed statements and when they expire
	auditEvents map[string]store.AuditEvent
	agents      map[string]store.AgentRegistration
}

// New returns an initialized in-memory store.
func New() *Store {
	return &Store{
		clients:     make(map[string]store.Client),
		authCodes:   make(map[string]store.AuthCode),
		refresh:     make(map[string]store.RefreshToken),
		used:        make(map[string]time.Time),
		auditEvents: make(map[string]store.AuditEvent),
		agents:      make(map[string]store.AgentRegistration),
	}
}

// CreateClient stores a new client.
func (s *Store) CreateClient(ctx context.Context, client store.Client) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if client.ID == "" {
		return errors.New("memory store: client ID is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.clients[client.ID]; exists {
		return store.ErrAlreadyExists
	}
	if client.CreatedAt.IsZero() {
		client.CreatedAt = time.Now().UTC()
	}
	s.clients[client.ID] = cloneClient(client)
	return nil
}

// GetClient returns a client by ID.
func (s *Store) GetClient(ctx context.Context, clientID string) (store.Client, error) {
	if err := ctx.Err(); err != nil {
		return store.Client{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	client, ok := s.clients[clientID]
	if !ok {
		return store.Client{}, store.ErrNotFound
	}
	return cloneClient(client), nil
}

// CreateAuthCode stores a new authorization code record.
func (s *Store) CreateAuthCode(ctx context.Context, code store.AuthCode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(code.CodeHash) == 0 {
		return errors.New("memory store: auth code hash is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := string(code.CodeHash)
	if _, exists := s.authCodes[key]; exists {
		return store.ErrAlreadyExists
	}
	s.authCodes[key] = cloneAuthCode(code)
	return nil
}

// GetAuthCode returns an authorization code record by its hash.
func (s *Store) GetAuthCode(ctx context.Context, codeHash []byte) (store.AuthCode, error) {
	if err := ctx.Err(); err != nil {
		return store.AuthCode{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	code, ok := s.authCodes[string(codeHash)]
	if !ok {
		return store.AuthCode{}, store.ErrNotFound
	}
	return cloneAuthCode(code), nil
}

// ConsumeAuthCode atomically marks an authorization code as consumed and stores
// the first refresh token of its session. A previously consumed code returns the
// stored record together with store.ErrAuthCodeReplayed.
func (s *Store) ConsumeAuthCode(ctx context.Context, codeHash []byte, first store.RefreshToken, now time.Time) (store.AuthCode, error) {
	if err := ctx.Err(); err != nil {
		return store.AuthCode{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := string(codeHash)
	code, ok := s.authCodes[key]
	if !ok {
		return store.AuthCode{}, store.ErrNotFound
	}
	if code.ConsumedAt != nil {
		return cloneAuthCode(code), store.ErrAuthCodeReplayed
	}
	if !code.ExpiresAt.After(now) {
		return cloneAuthCode(code), store.ErrAuthCodeExpired
	}

	if err := s.addRefreshToken(first); err != nil {
		return store.AuthCode{}, err
	}
	consumedAt := now.UTC()
	code.ConsumedAt = &consumedAt
	code.FamilyID = first.FamilyID
	s.authCodes[key] = cloneAuthCode(code)
	return cloneAuthCode(code), nil
}

// CreateRefreshToken stores a new refresh-token record.
func (s *Store) CreateRefreshToken(ctx context.Context, token store.RefreshToken) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addRefreshToken(token)
}

// addRefreshToken needs the lock.
func (s *Store) addRefreshToken(token store.RefreshToken) error {
	if len(token.TokenHash) == 0 || token.FamilyID == "" {
		return errors.New("memory store: refresh token hash and family ID are required")
	}
	key := string(token.TokenHash)
	if _, exists := s.refresh[key]; exists {
		return store.ErrAlreadyExists
	}
	s.refresh[key] = cloneRefreshToken(token)
	return nil
}

// GetRefreshToken returns a refresh-token record by its hash.
func (s *Store) GetRefreshToken(ctx context.Context, tokenHash []byte) (store.RefreshToken, error) {
	if err := ctx.Err(); err != nil {
		return store.RefreshToken{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	token, ok := s.refresh[string(tokenHash)]
	if !ok {
		return store.RefreshToken{}, store.ErrNotFound
	}
	return cloneRefreshToken(token), nil
}

// RotateRefreshToken atomically marks oldHash as replaced by newHash and stores
// the replacement. Presenting an already rotated or revoked token returns the
// old record with store.ErrRefreshTokenReuse.
func (s *Store) RotateRefreshToken(ctx context.Context, oldHash, newHash []byte, scopes []string, dpopJKT, certThumbprint string, expiresAt, now time.Time) (store.RefreshToken, error) {
	if err := ctx.Err(); err != nil {
		return store.RefreshToken{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	oldKey := string(oldHash)
	old, ok := s.refresh[oldKey]
	if !ok {
		return store.RefreshToken{}, store.ErrNotFound
	}
	if old.RevokedAt != nil || len(old.ReplacedByHash) > 0 {
		return cloneRefreshToken(old), store.ErrRefreshTokenReuse
	}
	if !old.ExpiresAt.After(now) {
		return cloneRefreshToken(old), store.ErrRefreshTokenExpired
	}
	newKey := string(newHash)
	if _, exists := s.refresh[newKey]; exists {
		return store.RefreshToken{}, store.ErrAlreadyExists
	}

	newToken := store.RefreshToken{
		TokenHash:      cloneBytes(newHash),
		FamilyID:       old.FamilyID,
		ClientID:       old.ClientID,
		AgentID:        old.AgentID,
		Subject:        old.Subject,
		Audience:       old.Audience,
		Scopes:         cloneStrings(scopes),
		CreatedAt:      now.UTC(),
		ExpiresAt:      expiresAt.UTC(),
		ApprovedBy:     old.ApprovedBy,
		ApprovedAt:     old.ApprovedAt,
		DPoPJKT:        dpopJKT,
		CertThumbprint: certThumbprint,
	}
	old.ReplacedByHash = cloneBytes(newHash)
	s.refresh[oldKey] = cloneRefreshToken(old)
	s.refresh[newKey] = cloneRefreshToken(newToken)
	return cloneRefreshToken(newToken), nil
}

// RevokeTokenFamily marks every token in familyID as revoked. It is idempotent.
func (s *Store) RevokeTokenFamily(ctx context.Context, familyID string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if familyID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	revokedAt := now.UTC()
	for key, token := range s.refresh {
		if token.FamilyID == familyID && token.RevokedAt == nil {
			token.RevokedAt = &revokedAt
			s.refresh[key] = cloneRefreshToken(token)
		}
	}
	return nil
}

// IsTokenFamilyActive reports whether familyID has at least one unrevoked,
// unexpired refresh-token record.
func (s *Store) IsTokenFamilyActive(ctx context.Context, familyID string, now time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, token := range s.refresh {
		if token.FamilyID == familyID && token.RevokedAt == nil && token.ExpiresAt.After(now) {
			return true, nil
		}
	}
	return false, nil
}

// SaveCompanySession starts a session, or continues the one that the same person has with
// the same client, agent and MCP server. A session that somebody ended does not continue.
func (s *Store) SaveCompanySession(ctx context.Context, session store.RefreshToken) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(session.PersonHash) == 0 {
		return "", errors.New("memory store: person hash is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, known := range s.refresh {
		if known.RevokedAt == nil && bytes.Equal(known.PersonHash, session.PersonHash) &&
			known.ClientID == session.ClientID && known.AgentID == session.AgentID && known.Audience == session.Audience {
			known.Scopes = session.Scopes
			known.CreatedAt = session.CreatedAt
			known.ApprovedBy = session.ApprovedBy
			if session.ExpiresAt.After(known.ExpiresAt) {
				known.ExpiresAt = session.ExpiresAt
			}
			s.refresh[key] = cloneRefreshToken(known)
			return known.FamilyID, nil
		}
	}
	return session.FamilyID, s.addRefreshToken(session)
}

// UseOnce reports whether this is the first use of a signed statement.
func (s *Store) UseOnce(ctx context.Context, statementHash []byte, expiresAt, now time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	maps.DeleteFunc(s.used, func(_ string, expires time.Time) bool { return expires.Before(now) })
	if _, used := s.used[string(statementHash)]; used {
		return false, nil
	}
	s.used[string(statementHash)] = expiresAt
	return true, nil
}

// AppendAuditEvents stores encrypted audit events, or none of them if one is wrong.
func (s *Store) AppendAuditEvents(ctx context.Context, events ...store.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, event := range events {
		if event.EventID == "" {
			return errors.New("memory store: audit event ID is required")
		}
		if _, exists := s.auditEvents[event.EventID]; exists {
			return store.ErrAlreadyExists
		}
	}
	for _, event := range events {
		s.auditEvents[event.EventID] = cloneAuditEvent(event)
	}
	return nil
}

// GetAuditEvent returns an encrypted audit event by ID.
func (s *Store) GetAuditEvent(ctx context.Context, eventID string) (store.AuditEvent, error) {
	if err := ctx.Err(); err != nil {
		return store.AuditEvent{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	event, ok := s.auditEvents[eventID]
	if !ok {
		return store.AuditEvent{}, store.ErrNotFound
	}
	return cloneAuditEvent(event), nil
}

// ListAuditEvents calls visit for each matching audit event, oldest first.
func (s *Store) ListAuditEvents(ctx context.Context, filter store.AuditFilter, visit func(store.AuditEvent) error) error {
	s.mu.RLock()
	var events []store.AuditEvent
	for _, event := range s.auditEvents {
		if filter.Matches(event) {
			events = append(events, cloneAuditEvent(event))
		}
	}
	s.mu.RUnlock()

	slices.SortFunc(events, func(a, b store.AuditEvent) int {
		return cmp.Or(a.OccurredAt.Compare(b.OccurredAt), cmp.Compare(a.EventID, b.EventID))
	})
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := visit(event); err != nil {
			return err
		}
	}
	return nil
}

// ListAuditChains calls visit for every audit event, chain by chain.
func (s *Store) ListAuditChains(ctx context.Context, visit func(store.AuditEvent) error) error {
	s.mu.RLock()
	events := make([]store.AuditEvent, 0, len(s.auditEvents))
	for _, event := range s.auditEvents {
		events = append(events, cloneAuditEvent(event))
	}
	s.mu.RUnlock()

	slices.SortFunc(events, func(a, b store.AuditEvent) int {
		return cmp.Or(cmp.Compare(a.Chain, b.Chain), cmp.Compare(a.Position, b.Position))
	})
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := visit(event); err != nil {
			return err
		}
	}
	return nil
}

// AuditChainEnds returns the last position in each recently used chain.
func (s *Store) AuditChainEnds(ctx context.Context, since time.Time) (map[string]int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	ends := map[string]int64{}
	for _, event := range s.auditEvents {
		if event.Chain != "" && !event.OccurredAt.Before(since) {
			ends[event.Chain] = max(ends[event.Chain], event.Position)
		}
	}
	return ends, nil
}

// AuditStart returns the time of the oldest audit event.
func (s *Store) AuditStart(ctx context.Context) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var start time.Time
	for _, event := range s.auditEvents {
		if start.IsZero() || event.OccurredAt.Before(start) {
			start = event.OccurredAt
		}
	}
	return start, nil
}

// ListOldAuditEvents calls visit for each audit event from before the given time.
func (s *Store) ListOldAuditEvents(ctx context.Context, before time.Time, visit func(store.AuditEvent) error) error {
	s.mu.RLock()
	kept := map[string]int64{}
	for _, event := range s.auditEvents {
		if first, ok := kept[event.Chain]; !event.OccurredAt.Before(before) && (!ok || event.Position < first) {
			kept[event.Chain] = event.Position
		}
	}
	s.mu.RUnlock()
	return s.ListAuditEvents(ctx, store.AuditFilter{Until: before}, func(event store.AuditEvent) error {
		if first, ok := kept[event.Chain]; ok && event.Chain != "" && event.Position > first {
			return nil
		}
		return visit(event)
	})
}

// RemoveAuditEvents deletes the events whose content is the same as in the copies.
func (s *Store) RemoveAuditEvents(ctx context.Context, copies []store.AuditCopy) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	removed := 0
	for _, archived := range copies {
		if event, ok := s.auditEvents[archived.EventID]; ok && bytes.Equal(event.Digest(), archived.Digest) {
			delete(s.auditEvents, archived.EventID)
			removed++
		}
	}
	return removed, nil
}

// Ping verifies the store is reachable.
func (s *Store) Ping(ctx context.Context) error {
	return ctx.Err()
}

// Close releases resources held by the store.
func (s *Store) Close() {}

func cloneClient(client store.Client) store.Client {
	client.RedirectURIs = cloneStrings(client.RedirectURIs)
	client.AllowedAudiences = cloneStrings(client.AllowedAudiences)
	client.AllowedScopes = cloneStrings(client.AllowedScopes)
	return client
}

func cloneAuthCode(code store.AuthCode) store.AuthCode {
	code.CodeHash = cloneBytes(code.CodeHash)
	code.Scopes = cloneStrings(code.Scopes)
	if code.ConsumedAt != nil {
		consumed := *code.ConsumedAt
		code.ConsumedAt = &consumed
	}
	return code
}

func cloneRefreshToken(token store.RefreshToken) store.RefreshToken {
	token.TokenHash = cloneBytes(token.TokenHash)
	token.Scopes = cloneStrings(token.Scopes)
	token.ReplacedByHash = cloneBytes(token.ReplacedByHash)
	token.PersonHash = cloneBytes(token.PersonHash)
	if token.RevokedAt != nil {
		revoked := *token.RevokedAt
		token.RevokedAt = &revoked
	}
	return token
}

func cloneAuditEvent(event store.AuditEvent) store.AuditEvent {
	event.WrappedDEK = cloneBytes(event.WrappedDEK)
	event.Nonce = cloneBytes(event.Nonce)
	event.Ciphertext = cloneBytes(event.Ciphertext)
	return event
}

func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	out := make([]byte, len(value))
	copy(out, value)
	return out
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}
