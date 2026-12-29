package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// sessionEnv has two clients of agent-a and one of agent-b.
type sessionEnv struct {
	*Store
	t   *testing.T
	ctx context.Context
	now time.Time
}

func newSessionEnv(t *testing.T) *sessionEnv {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := errors.Join(st.MigrateDown(ctx), st.MigrateUp(ctx)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.MigrateDown(ctx) })
	env := &sessionEnv{Store: st, t: t, ctx: ctx, now: time.Now().UTC().Truncate(time.Second)}
	for client, agent := range map[string]string{"client-1": "agent-a", "client-2": "agent-a", "client-3": "agent-b"} {
		if err := st.CreateClient(ctx, store.Client{
			ID: client, Name: client, AgentID: agent, Enabled: true,
			RedirectURIs: []string{"https://client.test"}, AllowedAudiences: []string{"aud"}, AllowedScopes: []string{"s"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func hashOf(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func familyOf(name string) string { return "family-" + name + "-0123456789abcdef" }

func (e *sessionEnv) approve(name, agent, client string, at time.Time) {
	e.t.Helper()
	if err := e.CreateAuthCode(e.ctx, store.AuthCode{
		CodeHash: hashOf("code " + name), ClientID: client, AgentID: agent, RedirectURI: "https://client.test",
		Audience: "aud", Scopes: []string{"s"}, CodeChallenge: strings.Repeat("A", 43), CodeChallengeMethod: "S256",
		ApprovedBy: "approver of " + name, CreatedAt: at, ExpiresAt: at.Add(5 * time.Minute),
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *sessionEnv) firstToken(name, agent, client string, at time.Time) store.RefreshToken {
	return store.RefreshToken{
		TokenHash: hashOf(name + " 0"), FamilyID: familyOf(name), ClientID: client, AgentID: agent, Subject: "agent:" + agent,
		Audience: "aud", Scopes: []string{"s"}, CreatedAt: at.Add(time.Minute), ExpiresAt: at.Add(time.Hour),
		ApprovedBy: "approver of " + name, ApprovedAt: at,
	}
}

// start approves a session and refreshes its token a number of times, every 10
// minutes.
func (e *sessionEnv) start(name, agent, client string, at time.Time, refreshes int) {
	e.t.Helper()
	e.approve(name, agent, client, at)
	if _, err := e.ConsumeAuthCode(e.ctx, hashOf("code "+name), e.firstToken(name, agent, client, at), at.Add(time.Minute)); err != nil {
		e.t.Fatal(err)
	}
	for i := range refreshes {
		if err := e.refresh(e.ctx, name, i, at.Add(time.Duration(i+1)*10*time.Minute)); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *sessionEnv) refresh(ctx context.Context, name string, i int, at time.Time) error {
	_, err := e.RotateRefreshToken(ctx, hashOf(fmt.Sprint(name, " ", i)), hashOf(fmt.Sprint(name, " ", i+1)), []string{"s"}, "", "", at.Add(time.Hour), at)
	return err
}

func (e *sessionEnv) active(name string) bool {
	e.t.Helper()
	active, err := e.IsTokenFamilyActive(e.ctx, familyOf(name), e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	return active
}

func names(sessions []store.Session) []string {
	var out []string
	for _, session := range sessions {
		name, _, _ := strings.Cut(strings.TrimPrefix(session.ID, "family-"), "-")
		out = append(out, strings.TrimSpace(name+" "+session.AgentID+" "+session.ClientID+", "+session.ApprovedBy))
	}
	return out
}

func TestListAndEndSessions(t *testing.T) {
	env := newSessionEnv(t)
	hourAgo := env.now.Add(-time.Hour)
	env.start("first", "agent-a", "client-1", hourAgo, 3)
	env.start("second", "agent-a", "client-2", hourAgo.Add(time.Minute), 2)
	env.start("other", "agent-b", "client-3", hourAgo.Add(2*time.Minute), 2)
	env.start("expired", "agent-a", "client-1", env.now.Add(-5*time.Hour), 0)
	env.approve("unused", "agent-a", "client-1", env.now.Add(-time.Minute))
	env.approve("unused2", "agent-b", "client-3", env.now.Add(-time.Minute))
	env.approve("late", "agent-a", "client-1", hourAgo)

	first := "first agent-a client-1, approver of first"
	second := "second agent-a client-2, approver of second"
	other := "other agent-b client-3, approver of other"
	for filter, want := range map[store.SessionFilter][]string{
		{}:                        {first, second, other},
		{AgentID: "agent-a"}:      {first, second},
		{ClientID: "client-2"}:    {second},
		{ID: familyOf("other")}:   {other},
		{ID: familyOf("expired")}: nil,
		{AgentID: "agent-b", ClientID: "client-1"}: nil,
	} {
		got, err := env.ListSessions(env.ctx, filter, env.now)
		if err != nil || !slices.Equal(names(got), want) {
			t.Errorf("ListSessions(%+v) = %q, %v, want %q", filter, names(got), err, want)
		}
	}
	list, err := env.ListSessions(env.ctx, store.SessionFilter{ID: familyOf("first")}, env.now)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListSessions() = %v, %v", list, err)
	}
	if got := list[0]; !got.Since.Equal(hourAgo) || !got.LastRefresh.Equal(hourAgo.Add(30*time.Minute)) || !got.ExpiresAt.Equal(hourAgo.Add(90*time.Minute)) {
		t.Errorf("times of the session = %+v", got)
	}

	newest, err := env.GetRefreshToken(env.ctx, hashOf("first 3"))
	if err != nil || newest.ApprovedBy != "approver of first" || !newest.ApprovedAt.Equal(hourAgo) {
		t.Errorf("approval of the newest token = %q at %s, %v", newest.ApprovedBy, newest.ApprovedAt, err)
	}

	// One session
	ended, canceled, err := env.EndSessions(env.ctx, store.SessionFilter{ID: familyOf("second")}, env.now)
	if err != nil || !slices.Equal(names(ended), []string{second}) || len(canceled) > 0 {
		t.Fatalf("EndSessions(second) = %q, %q, %v", names(ended), names(canceled), err)
	}
	if !env.active("first") || env.active("second") {
		t.Error("ending one session ended the wrong one")
	}

	// All sessions of an agent, with an approval that nobody has used yet
	ended, canceled, err = env.EndSessions(env.ctx, store.SessionFilter{AgentID: "agent-a"}, env.now)
	if err != nil || !slices.Equal(names(ended), []string{first}) || !slices.Equal(names(canceled), []string{"agent-a client-1, approver of unused"}) {
		t.Fatalf("EndSessions(agent-a) = %q, %q, %v", names(ended), names(canceled), err)
	}
	if env.active("first") || !env.active("other") {
		t.Error("ending the sessions of an agent ended the wrong ones")
	}
	if _, err := env.ConsumeAuthCode(env.ctx, hashOf("code unused"), env.firstToken("unused", "agent-a", "client-1", env.now), env.now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a canceled approval gives %v, want ErrNotFound", err)
	}
	if err := env.refresh(env.ctx, "first", 3, env.now); !errors.Is(err, store.ErrRefreshTokenReuse) {
		t.Errorf("refresh after the end = %v, want ErrRefreshTokenReuse", err)
	}

	// Again, and then everything
	ended, canceled, err = env.EndSessions(env.ctx, store.SessionFilter{AgentID: "agent-a"}, env.now)
	if err != nil || len(ended)+len(canceled) > 0 {
		t.Errorf("second EndSessions(agent-a) = %q, %q, %v, want nothing", names(ended), names(canceled), err)
	}
	ended, canceled, err = env.EndSessions(env.ctx, store.SessionFilter{}, env.now)
	if err != nil || !slices.Equal(names(ended), []string{other}) || len(canceled) != 1 {
		t.Errorf("EndSessions(all) = %q, %q, %v", names(ended), names(canceled), err)
	}
}

// Sessions from before the upgrade have no approver, and old and new gateways
// work side by side during an upgrade.
func TestSessionsFromBeforeTheUpgrade(t *testing.T) {
	env := newSessionEnv(t)
	at := env.now.Add(-time.Hour)
	env.start("old", "agent-a", "client-1", at, 2)
	env.start("mixed", "agent-a", "client-2", at.Add(2*time.Minute), 2)
	for _, statement := range []string{
		`UPDATE oauth_refresh_tokens SET approved_by = NULL, approved_at = NULL WHERE client_id = 'client-1'`,
		`UPDATE oauth_refresh_tokens SET approved_by = NULL, approved_at = NULL WHERE client_id = 'client-2' AND replaced_by_hash IS NULL`,
	} {
		if _, err := env.pool.Exec(env.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	sessions, err := env.ListSessions(env.ctx, store.SessionFilter{}, env.now)
	want := []string{"old agent-a client-1,", "mixed agent-a client-2, approver of mixed"}
	if err != nil || !slices.Equal(names(sessions), want) {
		t.Fatalf("ListSessions() = %q, %v, want %q", names(sessions), err, want)
	}
	if !sessions[0].Since.Equal(at.Add(time.Minute)) {
		t.Errorf("start of the old session = %s, want its first token", sessions[0].Since)
	}
	if err := env.refresh(env.ctx, "old", 2, env.now); err != nil {
		t.Errorf("refresh of an old session: %v", err)
	}
}

// A client must not escape because it gets a new token in the same moment.
func TestEndSessionsCatchesClientsInTheMiddleOfARequest(t *testing.T) {
	end := map[string]func(*sessionEnv) error{
		"end the sessions of the agent": func(env *sessionEnv) error {
			_, _, err := env.EndSessions(env.ctx, store.SessionFilter{AgentID: "agent-a"}, env.now)
			return err
		},
		"revoke the session": func(env *sessionEnv) error {
			return env.RevokeTokenFamily(env.ctx, familyOf("busy"), env.now)
		},
	}
	for name, stop := range end {
		t.Run(name+" during a refresh", func(t *testing.T) {
			env := newSessionEnv(t)
			env.start("busy", "agent-a", "client-1", env.now.Add(-10*time.Minute), 0)
			env.whileWaiting(func(tx pgx.Tx) error {
				// The same steps as in RotateRefreshToken
				next := env.firstToken("busy", "agent-a", "client-1", env.now)
				next.TokenHash = hashOf("busy 1")
				if _, err := tx.Exec(env.ctx, `SELECT 1 FROM oauth_refresh_tokens WHERE token_hash = $1 FOR UPDATE`, hashOf("busy 0")); err != nil {
					return err
				}
				if err := insertRefreshToken(env.ctx, tx, next); err != nil {
					return err
				}
				_, err := tx.Exec(env.ctx, `UPDATE oauth_refresh_tokens SET replaced_by_hash = $2 WHERE token_hash = $1`, hashOf("busy 0"), hashOf("busy 1"))
				return err
			}, stop)
			if env.active("busy") {
				t.Error("the session survived")
			}
		})
	}
	t.Run("end the sessions of the agent during the first token request", func(t *testing.T) {
		env := newSessionEnv(t)
		env.approve("busy", "agent-a", "client-1", env.now)
		env.whileWaiting(func(tx pgx.Tx) error {
			// The same steps as in ConsumeAuthCode
			if _, err := tx.Exec(env.ctx, `UPDATE oauth_auth_codes SET consumed_at = $2, family_id = $3 WHERE code_hash = $1`,
				hashOf("code busy"), env.now, familyOf("busy")); err != nil {
				return err
			}
			return insertRefreshToken(env.ctx, tx, env.firstToken("busy", "agent-a", "client-1", env.now))
		}, end["end the sessions of the agent"])
		if env.active("busy") {
			t.Error("the session survived")
		}
	})
}

// whileWaiting runs request in a transaction and commits it only when stop waits
// for its locks.
func (e *sessionEnv) whileWaiting(request func(pgx.Tx) error, stop func(*sessionEnv) error) {
	e.t.Helper()
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(e.ctx) }()
	if err := request(tx); err != nil {
		e.t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- stop(e) }()
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		if err := e.pool.QueryRow(e.ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%oauth_%')`).Scan(&waiting); err != nil {
			e.t.Fatal(err)
		}
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	if err := <-stopped; err != nil {
		e.t.Fatal(err)
	}
}

// The code and the first token belong together: if the token cannot be stored,
// the client can try again.
func TestFailedExchangeKeepsTheCode(t *testing.T) {
	env := newSessionEnv(t)
	env.approve("retry", "agent-a", "client-1", env.now)
	token := env.firstToken("retry", "agent-a", "client-1", env.now)
	broken := token
	broken.Scopes = nil
	if _, err := env.ConsumeAuthCode(env.ctx, hashOf("code retry"), broken, env.now); err == nil {
		t.Fatal("ConsumeAuthCode() with a token that cannot be stored: error = nil")
	}
	if _, err := env.ConsumeAuthCode(env.ctx, hashOf("code retry"), token, env.now); err != nil {
		t.Errorf("second try: %v", err)
	}
}

// The clocks of two pods are never exactly the same.
func TestRevokeATokenFromTheFuture(t *testing.T) {
	env := newSessionEnv(t)
	env.start("ahead", "agent-a", "client-1", env.now.Add(2*time.Second), 0)
	if err := env.RevokeTokenFamily(env.ctx, familyOf("ahead"), env.now); err != nil {
		t.Fatal(err)
	}
	if env.active("ahead") {
		t.Error("the session is still active")
	}
}
