package memory

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func testHash(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, 32)
}

func firstToken(family string) store.RefreshToken {
	return store.RefreshToken{
		TokenHash: []byte("token of " + family), FamilyID: family, ExpiresAt: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestClientLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := New()

	client := store.Client{
		ID:               "client-1",
		Name:             "Test client",
		AgentID:          "support-triage",
		RedirectURIs:     []string{"https://client.example/cb"},
		AllowedAudiences: []string{"https://gateway.example/mcp"},
		AllowedScopes:    []string{"mcp:tools:read"},
		Enabled:          true,
	}
	if err := st.CreateClient(ctx, client); err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if err := st.CreateClient(ctx, client); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateClient() error = %v, want ErrAlreadyExists", err)
	}
	got, err := st.GetClient(ctx, client.ID)
	if err != nil {
		t.Fatalf("GetClient() error = %v", err)
	}
	if got.CreatedAt.IsZero() || got.Name != client.Name {
		t.Fatalf("GetClient() = %+v, want populated record", got)
	}
	got.RedirectURIs[0] = "mutated"
	again, err := st.GetClient(ctx, client.ID)
	if err != nil {
		t.Fatalf("second GetClient() error = %v", err)
	}
	if again.RedirectURIs[0] != "https://client.example/cb" {
		t.Fatal("GetClient returned aliased redirect slice")
	}
	if _, err := st.GetClient(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetClient(missing) error = %v, want ErrNotFound", err)
	}
	if err := st.CreateClient(ctx, store.Client{}); err == nil {
		t.Fatal("CreateClient(empty ID) error = nil, want error")
	}
}

func TestAuthCodeConsumeReplayAndExpiry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := New()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	hash := testHash(1)
	code := store.AuthCode{
		CodeHash:            hash,
		ClientID:            "client-1",
		AgentID:             "support-triage",
		RedirectURI:         "https://client.example/cb",
		Audience:            "https://gateway.example/mcp",
		Scopes:              []string{"mcp:tools:read"},
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		CreatedAt:           now,
		ExpiresAt:           now.Add(5 * time.Minute),
	}
	if err := st.CreateAuthCode(ctx, code); err != nil {
		t.Fatalf("CreateAuthCode() error = %v", err)
	}
	if err := st.CreateAuthCode(ctx, code); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateAuthCode() error = %v, want ErrAlreadyExists", err)
	}
	got, err := st.GetAuthCode(ctx, hash)
	if err != nil || got.ClientID != "client-1" {
		t.Fatalf("GetAuthCode() = %+v, %v", got, err)
	}
	consumed, err := st.ConsumeAuthCode(ctx, hash, firstToken("family-1"), now)
	if err != nil {
		t.Fatalf("ConsumeAuthCode() error = %v", err)
	}
	if consumed.ConsumedAt == nil || consumed.FamilyID != "family-1" {
		t.Fatalf("ConsumeAuthCode() = %+v, want consumed with family", consumed)
	}
	replayed, err := st.ConsumeAuthCode(ctx, hash, firstToken("family-2"), now)
	if !errors.Is(err, store.ErrAuthCodeReplayed) {
		t.Fatalf("replay ConsumeAuthCode() error = %v, want ErrAuthCodeReplayed", err)
	}
	if replayed.FamilyID != "family-1" {
		t.Fatalf("replayed family = %q, want original family-1", replayed.FamilyID)
	}
	for family, want := range map[string]bool{"family-1": true, "family-2": false} {
		if active, err := st.IsTokenFamilyActive(ctx, family, now); err != nil || active != want {
			t.Errorf("IsTokenFamilyActive(%s) = %v, %v, want %v", family, active, err, want)
		}
	}

	expiredHash := testHash(2)
	expired := code
	expired.CodeHash = expiredHash
	expired.ExpiresAt = now.Add(-time.Second)
	if err := st.CreateAuthCode(ctx, expired); err != nil {
		t.Fatalf("CreateAuthCode(expired) error = %v", err)
	}
	if _, err := st.ConsumeAuthCode(ctx, expiredHash, firstToken("family-3"), now); !errors.Is(err, store.ErrAuthCodeExpired) {
		t.Fatalf("ConsumeAuthCode(expired) error = %v, want ErrAuthCodeExpired", err)
	}
	if _, err := st.ConsumeAuthCode(ctx, testHash(9), firstToken("family-x"), now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ConsumeAuthCode(missing) error = %v, want ErrNotFound", err)
	}
	if err := st.CreateAuthCode(ctx, store.AuthCode{}); err == nil {
		t.Fatal("CreateAuthCode(empty hash) error = nil, want error")
	}
	if _, err := st.GetAuthCode(ctx, testHash(9)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetAuthCode(missing) error = %v, want ErrNotFound", err)
	}
}

func TestRefreshTokenRotationReuseAndRevocation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := New()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	oldHash := testHash(10)
	token := store.RefreshToken{
		TokenHash: oldHash,
		FamilyID:  "family-1",
		ClientID:  "client-1",
		AgentID:   "support-triage",
		Subject:   "agent:support-triage",
		Audience:  "https://gateway.example/mcp",
		Scopes:    []string{"mcp:tools:read"},
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := st.CreateRefreshToken(ctx, token); err != nil {
		t.Fatalf("CreateRefreshToken() error = %v", err)
	}
	if err := st.CreateRefreshToken(ctx, token); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateRefreshToken() error = %v, want ErrAlreadyExists", err)
	}
	if err := st.CreateRefreshToken(ctx, store.RefreshToken{}); err == nil {
		t.Fatal("CreateRefreshToken(empty) error = nil, want error")
	}

	active, err := st.IsTokenFamilyActive(ctx, "family-1", now)
	if err != nil || !active {
		t.Fatalf("IsTokenFamilyActive() = %v, %v, want true", active, err)
	}

	newHash := testHash(11)
	rotated, err := st.RotateRefreshToken(ctx, oldHash, newHash, []string{"mcp:tools:read"}, "", "", now.Add(2*time.Hour), now)
	if err != nil {
		t.Fatalf("RotateRefreshToken() error = %v", err)
	}
	if rotated.FamilyID != "family-1" || len(rotated.ReplacedByHash) != 0 {
		t.Fatalf("rotated = %+v, want fresh token in family", rotated)
	}
	oldRecord, err := st.GetRefreshToken(ctx, oldHash)
	if err != nil || len(oldRecord.ReplacedByHash) == 0 {
		t.Fatalf("GetRefreshToken(old) = %+v, %v, want replaced_by_hash set", oldRecord, err)
	}

	reused, err := st.RotateRefreshToken(ctx, oldHash, testHash(12), []string{"mcp:tools:read"}, "", "", now.Add(2*time.Hour), now)
	if !errors.Is(err, store.ErrRefreshTokenReuse) {
		t.Fatalf("reuse RotateRefreshToken() error = %v, want ErrRefreshTokenReuse", err)
	}
	if reused.FamilyID != "family-1" {
		t.Fatalf("reuse record family = %q, want family-1", reused.FamilyID)
	}

	if err := st.RevokeTokenFamily(ctx, "family-1", now); err != nil {
		t.Fatalf("RevokeTokenFamily() error = %v", err)
	}
	if err := st.RevokeTokenFamily(ctx, "family-1", now); err != nil {
		t.Fatalf("idempotent RevokeTokenFamily() error = %v", err)
	}
	active, err = st.IsTokenFamilyActive(ctx, "family-1", now)
	if err != nil || active {
		t.Fatalf("IsTokenFamilyActive() after revoke = %v, %v, want false", active, err)
	}
	if _, err := st.RotateRefreshToken(ctx, newHash, testHash(13), []string{"mcp:tools:read"}, "", "", now.Add(2*time.Hour), now); !errors.Is(err, store.ErrRefreshTokenReuse) {
		t.Fatalf("RotateRefreshToken(revoked) error = %v, want ErrRefreshTokenReuse", err)
	}
	if _, err := st.RotateRefreshToken(ctx, testHash(99), testHash(14), nil, "", "", now, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RotateRefreshToken(missing) error = %v, want ErrNotFound", err)
	}

	expiredHash := testHash(20)
	if err := st.CreateRefreshToken(ctx, store.RefreshToken{
		TokenHash: expiredHash, FamilyID: "family-expired", CreatedAt: now, ExpiresAt: now.Add(-time.Second),
	}); err != nil {
		t.Fatalf("CreateRefreshToken(expired) error = %v", err)
	}
	if _, err := st.RotateRefreshToken(ctx, expiredHash, testHash(21), nil, "", "", now, now); !errors.Is(err, store.ErrRefreshTokenExpired) {
		t.Fatalf("RotateRefreshToken(expired) error = %v, want ErrRefreshTokenExpired", err)
	}
}

func TestRotateDuplicateNewHash(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := New()
	now := time.Now().UTC()
	base := store.RefreshToken{
		FamilyID: "family", ClientID: "client", AgentID: "agent", Subject: "agent:agent",
		Audience: "aud", Scopes: []string{"scope"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	first := base
	first.TokenHash = testHash(30)
	second := base
	second.TokenHash = testHash(31)
	if err := st.CreateRefreshToken(ctx, first); err != nil {
		t.Fatalf("CreateRefreshToken(first) error = %v", err)
	}
	if err := st.CreateRefreshToken(ctx, second); err != nil {
		t.Fatalf("CreateRefreshToken(second) error = %v", err)
	}
	if _, err := st.RotateRefreshToken(ctx, first.TokenHash, second.TokenHash, []string{"scope"}, "", "", now.Add(time.Hour), now); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("RotateRefreshToken(duplicate new hash) error = %v, want ErrAlreadyExists", err)
	}
}

func TestAuditEventsAndContextCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := New()

	event := store.AuditEvent{
		EventID:    "event-1",
		AgentID:    "support-triage",
		EventType:  "mcp.tool.completed",
		OccurredAt: time.Now().UTC(),
		KeyID:      "local-dev-v1",
		WrappedDEK: []byte("wrapped"),
		Nonce:      bytes.Repeat([]byte{1}, 12),
		Ciphertext: []byte("ciphertext"),
	}
	if err := st.AppendAuditEvents(ctx, event); err != nil {
		t.Fatalf("AppendAuditEvents() error = %v", err)
	}
	if err := st.AppendAuditEvents(ctx, event); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate AppendAuditEvents() error = %v, want ErrAlreadyExists", err)
	}
	if err := st.AppendAuditEvents(ctx, store.AuditEvent{}); err == nil {
		t.Fatal("AppendAuditEvents(empty) error = nil, want error")
	}
	got, err := st.GetAuditEvent(ctx, event.EventID)
	if err != nil {
		t.Fatalf("GetAuditEvent() error = %v", err)
	}
	got.Ciphertext[0] = 'X'
	again, err := st.GetAuditEvent(ctx, event.EventID)
	if err != nil || again.Ciphertext[0] == 'X' {
		t.Fatalf("GetAuditEvent returned aliased ciphertext: %+v, %v", again, err)
	}
	if _, err := st.GetAuditEvent(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetAuditEvent(missing) error = %v, want ErrNotFound", err)
	}

	ctxCanceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := st.CreateClient(ctxCanceled, store.Client{ID: "c"}); !errors.Is(err, context.Canceled) {
		t.Errorf("CreateClient canceled ctx error = %v, want context.Canceled", err)
	}
	if err := st.Ping(ctx); err != nil {
		t.Errorf("Ping() error = %v", err)
	}
	if err := st.Ping(ctxCanceled); !errors.Is(err, context.Canceled) {
		t.Errorf("Ping canceled error = %v, want context.Canceled", err)
	}
	st.Close()
}
