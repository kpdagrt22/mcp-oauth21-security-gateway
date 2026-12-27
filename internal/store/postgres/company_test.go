package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

// TestCompanySessions runs against both stores, because they have to behave the same.
func TestCompanySessions(t *testing.T) {
	t.Run("memory", func(t *testing.T) { testCompanySessions(t, memory.New()) })
	t.Run("postgres", func(t *testing.T) {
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
		testCompanySessions(t, st)

		sessions, err := st.ListSessions(ctx, store.SessionFilter{AgentID: "listed"}, time.Now())
		if err != nil || len(sessions) != 1 || sessions[0].ApprovedBy != "alice@example.test" || !sessions[0].CompanyAccess {
			t.Fatalf("ListSessions() = %+v, %v", sessions, err)
		}
		ended, _, err := st.EndSessions(ctx, store.SessionFilter{AgentID: "listed"}, time.Now())
		if err != nil || len(ended) != 1 || !ended[0].CompanyAccess {
			t.Errorf("EndSessions() = %+v, %v", ended, err)
		}

		// Each use removes some that expired.
		var left int
		now := time.Now().Add(24 * time.Hour)
		if _, err := st.UseOnce(ctx, randomHash(), now.Add(time.Minute), now); err != nil {
			t.Fatal(err)
		}
		if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM oauth_used_statements`).Scan(&left); err != nil || left != 1 {
			t.Errorf("%d statements are left, want only the new one (%v)", left, err)
		}
	})
}

func randomHash() []byte {
	hash := make([]byte, 32)
	_, _ = rand.Read(hash)
	return hash
}

func testCompanySessions(t *testing.T, st store.OAuthStore) {
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Microsecond)
	save := func(person []byte, changes func(*store.RefreshToken)) string {
		t.Helper()
		id, err := store.NewID()
		if err != nil {
			t.Fatal(err)
		}
		session := store.RefreshToken{
			TokenHash: randomHash(), FamilyID: id, ClientID: "vscode", AgentID: "support", Subject: "agent:support",
			Audience: "https://gateway.example.test/mcp", Scopes: []string{"mcp:tools:read"}, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			ApprovedBy: "alice@example.test", ApprovedAt: now, PersonHash: person,
		}
		if changes != nil {
			changes(&session)
		}
		saved, err := st.SaveCompanySession(ctx, session)
		if err != nil {
			t.Fatalf("SaveCompanySession() error = %v", err)
		}
		return saved
	}
	alice, bob := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	first := save(alice, nil)
	for name, other := range map[string]string{
		"person": save(bob, nil),
		"client": save(alice, func(s *store.RefreshToken) { s.ClientID = "claude" }),
		"agent":  save(alice, func(s *store.RefreshToken) { s.AgentID = "listed" }),
		"server": save(alice, func(s *store.RefreshToken) { s.Audience = "https://gateway.example.test/mcp/other" }),
	} {
		if other == first {
			t.Errorf("another %s has the same session", name)
		}
	}

	// It goes on after the last token expired, and a shorter one does not shorten it.
	later := now.Add(time.Hour)
	if active, err := st.IsTokenFamilyActive(ctx, first, later); err != nil || active {
		t.Errorf("active after an hour = %v, %v", active, err)
	}
	for _, life := range []time.Duration{30 * time.Minute, time.Minute} {
		if id := save(alice, func(s *store.RefreshToken) { s.CreatedAt, s.ExpiresAt = later, later.Add(life) }); id != first {
			t.Error("the session did not continue")
		}
	}
	if active, err := st.IsTokenFamilyActive(ctx, first, later.Add(20*time.Minute)); err != nil || !active {
		t.Errorf("active = %v, %v", active, err)
	}
	if err := st.RevokeTokenFamily(ctx, first, later); err != nil {
		t.Fatal(err)
	}
	if save(alice, nil) == first {
		t.Error("a session continued after somebody ended it")
	}

	// Many tabs at the same time get the same session, and one statement gets one token.
	var group sync.WaitGroup
	var firsts atomic.Int32
	ids := make([]string, 20)
	statement := randomHash()
	for i := range ids {
		group.Go(func() {
			ids[i] = save(bytes.Repeat([]byte{3}, 32), nil)
			ok, err := st.UseOnce(ctx, statement, now.Add(time.Minute), now)
			if err != nil {
				t.Errorf("UseOnce() error = %v", err)
			}
			if ok {
				firsts.Add(1)
			}
		})
	}
	group.Wait()
	for _, id := range ids {
		if id != ids[0] {
			t.Errorf("sessions %s and %s belong to the same person", id, ids[0])
		}
	}
	if got := firsts.Load(); got != 1 {
		t.Errorf("a statement worked %d times, want once", got)
	}
}
