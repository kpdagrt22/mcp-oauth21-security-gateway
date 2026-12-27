package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// TestVerifyFindsManipulatedRecords plays a database administrator who switches
// off the triggers, but does not have the key of the gateway.
func TestVerifyFindsManipulatedRecords(t *testing.T) {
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
	exec := func(statements ...string) {
		t.Helper()
		for _, statement := range statements {
			if _, err := st.pool.Exec(ctx, statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
	}
	if err := st.MigrateDown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = st.pool.Exec(ctx, `DROP TABLE IF EXISTS audit_backup`)
		_ = st.MigrateDown(ctx)
	}()

	wrapper, err := envelope.NewAESGCMKeyWrapper("key", bytes.Repeat([]byte{7}, envelope.DEKSize))
	if err != nil {
		t.Fatal(err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	gateway := func() *audit.Recorder {
		t.Helper()
		recorder, err := audit.NewRecorder(st, encryptor)
		if err != nil {
			t.Fatal(err)
		}
		return recorder
	}
	record := func(recorder *audit.Recorder, count int) {
		for range count {
			if err := recorder.Record(ctx, "mcp.tool.completed", "agent", map[string]any{"tool": "tickets.read"}); err != nil {
				t.Error(err)
			}
		}
	}

	// A record from before the upgrade.
	migrate := func(direction string) {
		t.Helper()
		statement, err := loadMigrationSQL(direction, 3)
		if err != nil {
			t.Fatal(err)
		}
		exec(statement)
	}
	migrate("down")
	createdAt := time.Now().UTC()
	content := fmt.Appendf(nil, `{"event_type":"old","occurred_at":%q,"trace":{}}`, createdAt.Format(time.RFC3339Nano))
	old, err := encryptor.Encrypt(ctx, content, "old-record-000000", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `
		INSERT INTO audit_events (event_id, agent_id, event_type, occurred_at, key_id, wrapped_dek, nonce, ciphertext)
		VALUES ('old-record-000000', 'agent', 'old', $1, $2, $3, $4, $5)`,
		createdAt, old.KeyID, old.WrappedDEK, old.Nonce, old.Ciphertext); err != nil {
		t.Fatal(err)
	}
	migrate("up")

	verify := func(logged map[string]int64) (audit.Summary, string) {
		t.Helper()
		var problems []string
		summary, err := gateway().Verify(ctx, logged, nil, func(problem string) { problems = append(problems, problem) })
		if err != nil {
			t.Fatal(err)
		}
		return summary, strings.Join(problems, "\n")
	}

	record(gateway(), 6)
	ends, err := st.AuditChainEnds(ctx, time.Time{})
	if err != nil || len(ends) != 1 {
		t.Fatalf("AuditChainEnds() = %v, %v", ends, err)
	}
	first := slices.Collect(maps.Keys(ends))[0]
	record(gateway(), 3)
	if ends, err = st.AuditChainEnds(ctx, time.Time{}); err != nil || len(ends) != 2 {
		t.Fatalf("AuditChainEnds() = %v, %v", ends, err)
	}
	second := ""
	for chain := range ends {
		if chain != first {
			second = chain
		}
	}
	if recent, err := st.AuditChainEnds(ctx, time.Now().Add(time.Hour)); err != nil || len(recent) != 0 {
		t.Errorf("AuditChainEnds(future) = %v, %v", recent, err)
	}
	if summary, problems := verify(ends); problems != "" || summary != (audit.Summary{Records: 10, Chains: 2, Unprotected: 1}) {
		t.Fatalf("before the manipulation: %+v, %s", summary, problems)
	}
	eventID := func(position int) string {
		t.Helper()
		var id string
		if err := st.pool.QueryRow(ctx, `SELECT event_id FROM audit_events WHERE chain_id = $1 AND chain_position = $2`, first, position).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	exec(`ALTER TABLE audit_events DISABLE TRIGGER USER`, `CREATE TABLE audit_backup AS TABLE audit_events`)
	const altered = "differs from the encrypted record"
	at := func(position string) string {
		return ` WHERE chain_id = '` + first + `' AND chain_position ` + position
	}
	for _, test := range []struct {
		name       string
		statements []string
		logged     map[string]int64
		want       []string
	}{
		{"delete one", []string{`DELETE FROM audit_events` + at(`= 3`)}, nil, []string{"chain " + first + ": record 3 is missing"}},
		{"delete the first two", []string{`DELETE FROM audit_events` + at(`<= 2`)}, nil, []string{"chain " + first + ": records 1 to 2 are missing"}},
		{"close the gap", []string{
			`DELETE FROM audit_events` + at(`= 5`), `UPDATE audit_events SET chain_position = 5` + at(`= 6`),
		}, nil, []string{eventID(6), altered, "record 6 is missing"}},
		{"cut off the end", []string{`DELETE FROM audit_events` + at(`>= 5`)}, nil, []string{"chain " + first + ": records 5 to 6 are missing"}},
		{"delete a whole chain", []string{`DELETE FROM audit_events` + at(`> 0`)}, nil, []string{"chain " + first + ": records 1 to 6 are missing"}},
		{"cut off the newest", []string{`DELETE FROM audit_events WHERE chain_id = '` + second + `' AND chain_position = 3`}, ends, []string{"chain " + second + ": record 3 is missing"}},
		{"delete everything", []string{`DELETE FROM audit_events`}, ends, []string{first, second}},
		{"change the content", []string{`UPDATE audit_events SET ciphertext = '\x00'` + at(`= 2`)}, nil, []string{eventID(2), "decrypt"}},
		{"change the time", []string{`UPDATE audit_events SET occurred_at = occurred_at - interval '1 day'` + at(`= 2`)}, nil, []string{eventID(2), altered}},
		{"change the type", []string{`UPDATE audit_events SET event_type = 'mcp.tool.denied'` + at(`= 2`)}, nil, []string{eventID(2), altered}},
		{"swap two positions", []string{
			`UPDATE audit_events SET chain_position = 99` + at(`= 2`), `UPDATE audit_events SET chain_position = 2` + at(`= 3`),
			`UPDATE audit_events SET chain_position = 3` + at(`= 99`),
		}, nil, []string{eventID(2), eventID(3), altered}},
		{"swap two contents", []string{
			`UPDATE audit_events a SET ciphertext = b.ciphertext, nonce = b.nonce, wrapped_dek = b.wrapped_dek FROM audit_backup b
			 WHERE a.chain_id = b.chain_id AND a.chain_id = '` + first + `' AND a.chain_position = 5 - b.chain_position AND a.chain_position IN (2, 3)`,
		}, nil, []string{eventID(2), eventID(3), "decrypt"}},
		{"pretend that a record is old", []string{`UPDATE audit_events SET chain_id = NULL, chain_position = NULL` + at(`= 2`)}, nil, []string{eventID(2), altered, "record 2 is missing"}},
		{"add a copy", []string{`INSERT INTO audit_events SELECT 'copy-000000000000', agent_id, event_type, occurred_at, key_id, wrapped_dek, nonce, ciphertext, NULL, NULL FROM audit_backup` + at(`= 2`)}, nil, []string{"copy-000000000000", "decrypt"}},
	} {
		exec(test.statements...)
		_, problems := verify(test.logged)
		for _, want := range test.want {
			if !strings.Contains(problems, want) {
				t.Errorf("%s: problems = %q, want %q", test.name, problems, want)
			}
		}
		exec(`TRUNCATE audit_events`, `INSERT INTO audit_events SELECT * FROM audit_backup`)
		if _, problems := verify(ends); problems != "" {
			t.Fatalf("%s: problems after the repair = %s", test.name, problems)
		}
	}
	exec(`ALTER TABLE audit_events ENABLE TRIGGER USER`)

	// Several gateways write at the same time.
	var wait sync.WaitGroup
	for range 3 {
		recorder := gateway()
		for range 10 {
			wait.Go(func() { record(recorder, 5) })
		}
	}
	wait.Wait()
	if ends, err = st.AuditChainEnds(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if summary, problems := verify(ends); problems != "" || summary.Records != 160 {
		t.Errorf("after parallel writes: %+v, %s", summary, problems)
	}

	// The database refuses to store a position twice or half of it.
	event := store.AuditEvent{
		EventID: "forged-000000000", AgentID: "agent", EventType: "x", OccurredAt: time.Now(), KeyID: "key",
		WrappedDEK: []byte{1}, Nonce: make([]byte, 12), Ciphertext: []byte{1}, Chain: first, Position: 1,
	}
	if err := st.AppendAuditEvents(ctx, event); err == nil {
		t.Error("the database stored a position twice")
	}
	event.Position = 0
	if err := st.AppendAuditEvents(ctx, event); err == nil {
		t.Error("the database stored position 0")
	}
	// If it refuses one record, it must not store those next to it, because the gateway
	// writes to the log that all of them are missing.
	good := event
	good.EventID, good.Chain, good.Position = "good-00000000000", "chain-00000000000", 1
	if err := st.AppendAuditEvents(ctx, good, event); err == nil {
		t.Error("the database stored position 0 together with another record")
	}
	if _, err := st.GetAuditEvent(ctx, good.EventID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("record next to a refused one: error = %v, want ErrNotFound", err)
	}
	event.EventID, event.Chain, event.Position = "good-00000000001", good.Chain, 2
	if err := st.AppendAuditEvents(ctx, good, event); err != nil {
		t.Errorf("two good records: %v", err)
	}
	if ends, err = st.AuditChainEnds(ctx, time.Time{}); err != nil || ends[good.Chain] != 2 {
		t.Errorf("end of the chain = %d, %v, want 2", ends[good.Chain], err)
	}
}
