// Package store defines persistence contracts and domain records shared by the
// OAuth, audit, and server layers.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	// ErrNotFound indicates the requested record does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrAlreadyExists indicates a uniqueness constraint was violated.
	ErrAlreadyExists = errors.New("store: already exists")
	// ErrAuthCodeReplayed indicates an authorization code was already consumed.
	ErrAuthCodeReplayed = errors.New("store: authorization code replayed")
	// ErrAuthCodeExpired indicates an authorization code is past its expiry.
	ErrAuthCodeExpired = errors.New("store: authorization code expired")
	// ErrRefreshTokenReuse indicates a rotated or revoked refresh token was presented.
	ErrRefreshTokenReuse = errors.New("store: refresh token reused")
	// ErrRefreshTokenExpired indicates a refresh token is past its expiry.
	ErrRefreshTokenExpired = errors.New("store: refresh token expired")
)

// OAuthStore contains the persistence operations required by the OAuth service.
type OAuthStore interface {
	CreateClient(ctx context.Context, client Client) error
	GetClient(ctx context.Context, clientID string) (Client, error)

	CreateAuthCode(ctx context.Context, code AuthCode) error
	GetAuthCode(ctx context.Context, codeHash []byte) (AuthCode, error)
	// ConsumeAuthCode uses up a code and stores the first refresh token of the
	// session in one step, so that a session cannot appear after it was ended.
	ConsumeAuthCode(ctx context.Context, codeHash []byte, first RefreshToken, now time.Time) (AuthCode, error)

	CreateRefreshToken(ctx context.Context, token RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenHash []byte) (RefreshToken, error)
	RotateRefreshToken(ctx context.Context, oldHash, newHash []byte, scopes []string, dpopJKT, certThumbprint string, expiresAt, now time.Time) (RefreshToken, error)
	RevokeTokenFamily(ctx context.Context, familyID string, now time.Time) error
	IsTokenFamilyActive(ctx context.Context, familyID string, now time.Time) (bool, error)

	// SaveCompanySession starts a session that has no refresh token to give out. If the
	// person already has one with the same client, agent and MCP server, and nobody
	// ended it, that one continues instead. It returns the ID of the session.
	SaveCompanySession(ctx context.Context, session RefreshToken) (string, error)
	// UseOnce reports whether this is the first use of a signed statement. After
	// expiresAt, the store forgets it.
	UseOnce(ctx context.Context, statementHash []byte, expiresAt, now time.Time) (bool, error)
}

// AuditStore stores append-only encrypted audit records.
type AuditStore interface {
	// AppendAuditEvents stores all of these records or none.
	AppendAuditEvents(ctx context.Context, events ...AuditEvent) error
	GetAuditEvent(ctx context.Context, eventID string) (AuditEvent, error)
	// ListAuditEvents calls visit for each matching record, oldest first, and
	// stops at the first error.
	ListAuditEvents(ctx context.Context, filter AuditFilter, visit func(AuditEvent) error) error
	// ListAuditChains calls visit for every record: first the ones without a
	// chain, then chain by chain in the order of their positions.
	ListAuditChains(ctx context.Context, visit func(AuditEvent) error) error
	// AuditChainEnds returns the last position in each chain that has a record
	// since the given time.
	AuditChainEnds(ctx context.Context, since time.Time) (map[string]int64, error)
	// AuditStart returns the time of the oldest record, or the zero time if there is
	// none.
	AuditStart(ctx context.Context) (time.Time, error)
	// ListOldAuditEvents calls visit for each record from before the given time,
	// oldest first. If a clock went back, a newer record can be in front of an older
	// one in the same chain. Then both stay.
	ListOldAuditEvents(ctx context.Context, before time.Time, visit func(AuditEvent) error) error
	// RemoveAuditEvents deletes the records whose content is the same as in the
	// copies, and returns how many.
	RemoveAuditEvents(ctx context.Context, copies []AuditCopy) (int, error)
}

// Store is the complete persistence contract used by the gateway.
type Store interface {
	OAuthStore
	AuditStore
	AgentRegistryStore
	Ping(ctx context.Context) error
	Close()
}

// Client is a registered public OAuth client bound to one policy agent.
type Client struct {
	ID               string
	Name             string
	AgentID          string
	RedirectURIs     []string
	AllowedAudiences []string
	AllowedScopes    []string
	Enabled          bool
	// RequireDPoP requires DPoP-bound access tokens for this client.
	RequireDPoP bool
	CreatedAt   time.Time
}

// AuthCode is the server-side record for a single-use authorization code.
// Only the SHA-256 hash of the raw code is persisted.
type AuthCode struct {
	CodeHash            []byte
	ClientID            string
	AgentID             string
	RedirectURI         string
	Audience            string
	Scopes              []string
	CodeChallenge       string
	CodeChallengeMethod string
	// DPoPJKT, when set, binds the code to a DPoP key before the token request.
	DPoPJKT    string
	FamilyID   string
	ApprovedBy string // empty before version 0.3.0
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
}

// RefreshToken is the server-side record for an opaque refresh token.
// Only the SHA-256 hash of the raw token is persisted.
type RefreshToken struct {
	TokenHash      []byte
	FamilyID       string
	ClientID       string
	AgentID        string
	Subject        string
	Audience       string
	Scopes         []string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	RevokedAt      *time.Time
	ReplacedByHash []byte
	// The approval that started the session, empty before version 0.3.0
	ApprovedBy string
	ApprovedAt time.Time
	// DPoPJKT and CertThumbprint bind the token family to a DPoP key and/or
	// TLS client certificate. Empty means that the session is unbound.
	DPoPJKT        string
	CertThumbprint string
	// PersonHash is only set in sessions that the company's identity provider allowed,
	// without an approval. Nobody knows a token that fits TokenHash then.
	PersonHash []byte
}

// Session is what an agent has from an approval until the last refresh token
// expires or somebody ends it. All its refresh tokens have the same family ID.
// Without an approval, it lasts as long as the last access token.
type Session struct {
	ID         string
	AgentID    string
	ClientID   string
	Audience   string // the address of the MCP server
	ApprovedBy string // empty before version 0.3.0
	// CompanyAccess means that nobody approved it. ApprovedBy is then the person that the
	// identity provider named, and their client can start the next session by itself.
	CompanyAccess bool
	Since         time.Time
	LastRefresh   time.Time
	ExpiresAt     time.Time
}

// SessionFilter selects sessions. An empty field matches every session.
type SessionFilter struct {
	ID       string
	AgentID  string
	ClientID string
}

// AuditEvent is an append-only encrypted audit record. Plaintext trace data is
// never stored in these fields.
type AuditEvent struct {
	EventID    string
	AgentID    string
	EventType  string
	OccurredAt time.Time
	KeyID      string
	WrappedDEK []byte
	Nonce      []byte
	Ciphertext []byte
	// Chain and Position are empty in records from before version 0.3.0.
	Chain    string
	Position int64
}

// AuditFilter selects audit records. A zero field matches every record.
type AuditFilter struct {
	Since     time.Time // inclusive
	Until     time.Time // exclusive
	AgentID   string
	EventType string
}

// Matches reports whether the filter selects the record.
func (f AuditFilter) Matches(event AuditEvent) bool {
	return (f.Since.IsZero() || !event.OccurredAt.Before(f.Since)) &&
		(f.Until.IsZero() || event.OccurredAt.Before(f.Until)) &&
		(f.AgentID == "" || event.AgentID == f.AgentID) &&
		(f.EventType == "" || event.EventType == f.EventType)
}

// AuditCopy identifies a record in an archive, and its content.
type AuditCopy struct {
	EventID string
	Digest  []byte
}

// Digest is a checksum of the encrypted content.
func (e AuditEvent) Digest() []byte {
	digest := sha256.Sum256(slices.Concat(e.WrappedDEK, e.Nonce, e.Ciphertext))
	return digest[:]
}

// NewID returns a cryptographically random 128-bit identifier encoded as hex.
func NewID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random identifier: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}
