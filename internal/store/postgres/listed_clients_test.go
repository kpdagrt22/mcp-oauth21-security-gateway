package postgres

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// TestSessionsWithoutClientRow stores a session of a client that is only in
// GATEWAY_CLIENTS, next to one that has a row, and goes back to the schema
// before.
func TestSessionsWithoutClientRow(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.MigrateDown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.MigrateDown(ctx) }()

	const listed, registered = "https://client.example.test/client.json", "registered-client"
	if err := st.CreateClient(ctx, store.Client{
		ID: registered, Name: "Client", AgentID: "support-triage", Enabled: true,
		RedirectURIs: []string{"https://client.example.test/callback"}, AllowedAudiences: []string{"a"}, AllowedScopes: []string{"s"},
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tokens := make(map[string][]byte)
	for i, clientID := range []string{listed, registered} {
		code, token := bytes.Repeat([]byte{byte(i + 1)}, 32), bytes.Repeat([]byte{byte(i + 11)}, 32)
		tokens[clientID] = token
		if err := st.CreateAuthCode(ctx, store.AuthCode{
			CodeHash: code, ClientID: clientID, AgentID: "support-triage", RedirectURI: "https://client.example.test/callback",
			Audience: "a", Scopes: []string{"s"}, CodeChallenge: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", CodeChallengeMethod: "S256",
			CreatedAt: now, ExpiresAt: now.Add(time.Minute),
		}); err != nil {
			t.Fatalf("CreateAuthCode(%s) error = %v", clientID, err)
		}
		if _, err := st.ConsumeAuthCode(ctx, code, store.RefreshToken{
			TokenHash: token, FamilyID: "0123456789abcde" + string(rune('0'+i)), ClientID: clientID, AgentID: "support-triage",
			Subject: "agent:support-triage", Audience: "a", Scopes: []string{"s"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		}, now); err != nil {
			t.Fatalf("ConsumeAuthCode(%s) error = %v", clientID, err)
		}
	}

	// The schema before needs a row for each client.
	statement, err := loadMigrationSQL("down", 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, statement); err != nil {
		t.Fatalf("down migration: %v", err)
	}
	if _, err := st.GetRefreshToken(ctx, tokens[listed]); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("session without a row: error = %v, want ErrNotFound", err)
	}
	if _, err := st.GetRefreshToken(ctx, tokens[registered]); err != nil {
		t.Errorf("session with a row: error = %v", err)
	}
	if statement, err = loadMigrationSQL("up", 5); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, statement); err != nil {
		t.Fatalf("up migration: %v", err)
	}
}
